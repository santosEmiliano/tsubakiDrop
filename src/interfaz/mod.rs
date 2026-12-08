//! Ventana principal de tsubakiDrop: la barra de arriba con las pestañas
//! (Enviar, Recibir, Llaves, Bitácora) y debajo la pantalla elegida.
//!
//! Regla del contrato: la interfaz no hace criptografía ni red. Solo llama a la
//! librería (`tsubakidrop::...`) desde otro hilo y muestra lo que le avisan.
//! Así la ventana nunca se congela aunque se esté cifrando un archivo de 2 GB.

pub mod bitacora; // Pantalla Bitácora
pub mod camelia; // La flor de la pantalla Recibir y el escudo del modo defensa
pub mod cercanos; // Equipos que se anuncian en la red
pub mod confianza; // Emisores aprobados, guardados en disco
pub mod emparejar; // Emparejamiento del emisor: habla con el receptor en otro hilo
pub mod enviar; // Pantalla Enviar
pub mod envio; // Envío en curso: cifra en otro hilo
pub mod mac; // La MAC del equipo elegido, buscada en otro hilo
pub mod identidad; // Carga de las llaves RSA en otro hilo
pub mod llaves; // Pantalla Llaves
pub mod piezas; // Encabezado, tarjetas y rótulos compartidos
pub mod recibir; // Pantalla Recibir
pub mod receptor; // Hilo del receptor: procesa los envíos lejos de la ventana
pub mod tema; // Colores y fuentes

use eframe::egui::{self, Frame, Margin, RichText, Sense};
use std::time::{Duration, Instant};

/// Las cuatro pantallas de la ventana.
// Clone + Copy: se copia como un número (es pequeño); PartialEq + Eq: se compara con ==
// Debug: se puede imprimir con {:?} (lo usan las pruebas)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seccion {
    Enviar,
    Recibir,
    Llaves,
    Bitacora,
}

impl Seccion {
    /// Todas en el orden en que aparecen en la barra.
    pub const TODAS: [Seccion; 4] = [Seccion::Enviar, Seccion::Recibir, Seccion::Llaves, Seccion::Bitacora];

    /// Texto de la pestaña.
    pub fn titulo(self) -> &'static str {
        // `match` revisa cada caso posible; Rust obliga a cubrirlos todos
        match self {
            Seccion::Enviar => "Enviar",
            Seccion::Recibir => "Recibir",
            Seccion::Llaves => "Llaves",
            Seccion::Bitacora => "Bitácora",
        }
    }
}

/// Estado de toda la ventana. egui la vuelve a dibujar completa en cada cuadro
/// (unas 60 veces por segundo mientras algo cambia), leyendo de aquí qué mostrar.
pub struct App {
    seccion: Seccion, // Pestaña abierta
    equipo: String,   // Nombre de esta computadora, para la barra de arriba
    identidad: identidad::CargaIdentidad, // Las llaves RSA de este equipo (se cargan en otro hilo)
    llaves: llaves::PantallaLlaves, // Lo que recuerda la pantalla Llaves
    cercanos: cercanos::Cercanos,   // Equipos que se anuncian en la red (escuchados en otro hilo)
    enviar: enviar::PantallaEnviar, // Lo que recuerda la pantalla Enviar
    recibir: recibir::PantallaRecibir, // Lo que recuerda la pantalla Recibir (y su hilo)
    bitacora: bitacora::PantallaBitacora, // El filtro de la pantalla Bitácora
    confirmar_cierre: bool, // Se pidió cerrar a mitad de un envío: se pregunta antes
    cerrar_ya: bool,        // La persona confirmó: el siguiente cierre ya no se detiene
}

impl App {
    /// Crea la ventana. `cc` trae el contexto de egui ya listo para configurarlo.
    pub fn nueva(cc: &eframe::CreationContext<'_>) -> Self {
        tema::aplicar(&cc.egui_ctx); // Fuentes y colores
        // Copia del contexto para el hilo: al terminar le pide a egui que redibuje,
        // porque si nadie mueve el mouse egui no vuelve a pintar la ventana por su cuenta
        let ctx = cc.egui_ctx.clone();
        let identidad = identidad::CargaIdentidad::iniciar(
            identidad::DIR_LLAVES.into(), // `.into()` convierte el &str en PathBuf
            move || ctx.request_repaint(),
        );
        Self {
            seccion: Seccion::Enviar,
            equipo: nombre_equipo(),
            identidad,
            llaves: Default::default(), // Valor inicial de PantallaLlaves (nada copiado)
            // Escucha los anuncios en el puerto UDP del contrato (7879)
            cercanos: cercanos::Cercanos::iniciar(tsubakidrop::red::PUERTO_DESCUBRIMIENTO),
            enviar: {
                // Paquetes que quedaron a medias si la app se cerró en pleno envío
                envio::limpiar_viejos(&envio::carpeta_paquetes(), envio::EDAD_ABANDONADO);
                Default::default()
            },
            recibir: Default::default(), // El hilo arranca cuando estén las llaves
            bitacora: Default::default(), // Empieza mostrando todo
            confirmar_cierre: false,
            cerrar_ya: false,
        }
    }

    /// Barra de arriba: nombre de la app, pestañas y el nombre del equipo a la derecha.
    fn barra(&mut self, ui: &mut egui::Ui) {
        // `horizontal` acomoda lo de adentro en una fila
        ui.horizontal(|ui| {
            ui.label(tema::titulo("tsubakiDrop", 26.0));
            ui.add_space(28.0);
            // Recorremos las cuatro pestañas; si le dan clic a una, la abrimos
            for s in Seccion::TODAS {
                if pestana(ui, s.titulo(), s == self.seccion) {
                    self.seccion = s;
                }
            }
            // `right_to_left` acomoda desde la orilla derecha hacia la izquierda
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(format!("Este equipo: {}", self.equipo)).color(tema::TEXTO_MEDIO));
            });
        });
    }
}

impl App {
    /// Si se pide cerrar la ventana a mitad de un envío, se detiene el cierre y se pregunta.
    /// Cerrar en ese momento cortaría el envío y dejaría el paquete en la carpeta temporal.
    fn revisar_cierre(&mut self, ctx: &egui::Context) {
        let pidio_cerrar = ctx.input(|i| i.viewport().close_requested());
        if pidio_cerrar && self.enviar.enviando() && !self.cerrar_ya {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose); // Todavía no
            self.confirmar_cierre = true;
        }
        if !self.confirmar_cierre {
            return;
        }
        // Ventanita encima de todo, sin barra de título ni forma de moverla.
        // La barra de título de egui usa el estilo de encabezado del tema (letra muy grande)
        // y la recortaba, así que la quitamos y dibujamos nuestro propio título adentro.
        egui::Window::new("Hay un envío en curso")
            .title_bar(false) // Sin la barra: el título va dentro, con nuestro tamaño
            .collapsible(false)
            .resizable(false)
            .fixed_size([380.0, 0.0]) // Ancho fijo; el alto lo decide el contenido
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(tema::titulo("Hay un envío en curso", 24.0));
                ui.add_space(6.0);
                ui.label("Si cierras ahora, el envío se corta y el receptor no recibe nada.");
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if piezas::boton_contorno(ui, "Seguir enviando").clicked() {
                        self.confirmar_cierre = false;
                    }
                    if piezas::boton_principal(ui, "Cerrar de todos modos", true).clicked() {
                        self.cerrar_ya = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
    }
}

/// Dibuja una pestaña y regresa `true` si le dieron clic.
/// La activa va en crema con un punto rosa a la izquierda; las demás, en gris verdoso.
fn pestana(ui: &mut egui::Ui, texto: &str, activa: bool) -> bool {
    // Elegimos letra y color según si está activa (if como expresión: regresa un valor)
    let rich = if activa {
        tema::fuerte(texto, 15.5).color(tema::TEXTO)
    } else {
        RichText::new(texto).size(15.5).color(tema::TEXTO_MEDIO)
    };
    ui.add_space(14.0); // Espacio donde va el punto
    // Label con `Sense::click()` = una etiqueta a la que se le puede dar clic
    let resp = ui.add(egui::Label::new(rich).sense(Sense::click()));
    if activa {
        // Pintamos el punto a mano: un círculo relleno a 9 puntos a la izquierda del texto
        let centro = egui::pos2(resp.rect.left() - 9.0, resp.rect.center().y);
        ui.painter().circle_filled(centro, 3.5, tema::ROSA);
    }
    // Manita al pasar el mouse, para que se note que se puede dar clic
    resp.clone().on_hover_cursor(egui::CursorIcon::PointingHand);
    resp.clicked()
}

/// Nombre de la computadora: En Windows viene en COMPUTERNAME; en macOS y Linux se le pregunta al sistema.
fn nombre_equipo() -> String {
    std::env::var("COMPUTERNAME")
        .ok() // Result a Option: None si no existe la variable
        .or_else(nombre_del_sistema) // Solo si no había, se prueba lo otro
        .unwrap_or_else(|| "sin nombre".into()) // Si las dos fallan, un texto fijo
}

// macOS y Linux no pasan la variable HOSTNAME a los programas: Se ejecuta el comando `hostname`
fn nombre_del_sistema() -> Option<String> {
    let salida = std::process::Command::new("hostname").output().ok()?;
    limpiar_nombre(&String::from_utf8_lossy(&salida.stdout))
}

// "MacBook-Air.local\n" → "MacBook-Air". None si no queda nada
fn limpiar_nombre(texto: &str) -> Option<String> {
    let nombre = texto.trim(); // Quita el salto de línea del final
    let nombre = nombre.strip_suffix(".local").unwrap_or(nombre); // Quita ".local" si lo trae
    (!nombre.is_empty()).then(|| nombre.to_string()) // then: Some solo si la condición es cierta
}

// `impl eframe::App for App` = "App cumple con lo que eframe pide de una aplicación".
// eframe llama `ui` en cada cuadro que dibuja.
impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.identidad.revisar(); // ¿Ya terminó de cargar las llaves?
        self.cercanos.revisar(Instant::now()); // Recoge anuncios nuevos y quita a los que se fueron
        if let identidad::EstadoIdentidad::Lista { huella, .. } = &self.identidad.estado {
            self.cercanos.quitar_propio(huella); // Este equipo no es un destino
        }
        self.recibir.revisar(ui.ctx(), &self.identidad.estado, &self.equipo); // Arranca el receptor y suelta sus avisos
        // Los anuncios llegan por la red sin que nadie mueva el mouse, y egui solo redibuja
        // cuando pasa algo. Mientras se ve Enviar, pedimos un redibujo cada medio segundo
        if self.seccion == Seccion::Enviar {
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }

        self.revisar_cierre(ui.ctx());

        // Panel fijo arriba con la barra. El `_` de `_frame` le dice a Rust que no lo usamos
        egui::Panel::top("barra")
            .show_separator_line(false) // Sin la línea que egui pone debajo del panel
            .frame(Frame::new().fill(tema::FONDO).inner_margin(Margin { left: 40, right: 40, top: 22, bottom: 8 }))
            .show(ui, |ui| self.barra(ui));

        // El resto de la ventana: la pantalla de la sección elegida, con barra de
        // desplazamiento por si no cabe
        egui::CentralPanel::default()
            .frame(Frame::new().fill(tema::FONDO).inner_margin(Margin { left: 40, right: 40, top: 14, bottom: 24 }))
            .show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| match self.seccion {
                    Seccion::Enviar => enviar::mostrar(ui, &mut self.enviar, &self.cercanos, &self.identidad.estado),
                    Seccion::Recibir => recibir::mostrar(ui, &mut self.recibir, &self.equipo, &self.identidad.estado),
                    Seccion::Llaves => {
                        let confianza = &self.recibir.confianza; // La lista que lleva el hilo del receptor
                        if let Some(huella) = llaves::mostrar(ui, &self.identidad.estado, &mut self.llaves, confianza, &self.cercanos.lista) {
                            self.recibir.quitar_confianza(huella); // Quitarlo de verdad le toca al hilo
                        }
                    }
                    Seccion::Bitacora => bitacora::mostrar(ui, &mut self.bitacora, &self.recibir.bitacora),
                });
            });
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn las_pestanas_van_en_el_orden_del_diseno() {
        // `.map(..)` aplica la función a cada elemento y arma un arreglo nuevo
        let titulos = Seccion::TODAS.map(Seccion::titulo);
        assert_eq!(titulos, ["Enviar", "Recibir", "Llaves", "Bitácora"]);
    }

    #[test]
    fn el_nombre_del_equipo_nunca_queda_vacio() {
        assert!(!nombre_equipo().is_empty());
        assert_ne!(nombre_equipo(), "sin nombre"); // En una computadora normal sí se puede averiguar
        assert_eq!(limpiar_nombre("MacBook-Air.local\n").as_deref(), Some("MacBook-Air"));
        assert_eq!(limpiar_nombre("pc-sala\n").as_deref(), Some("pc-sala"));
        assert_eq!(limpiar_nombre("  \n"), None);
    }
}
