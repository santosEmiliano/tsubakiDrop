//! Pantalla Recibir: La camelia a la izquierda y, a la derecha, lo que pasa con cada envío
//! (la solicitud, las validaciones paso por paso y cómo terminó).
//!
//! Los avisos del hilo se guardan en una cola y se sueltan con pausa: `procesar` termina en
//! menos de un segundo y, sin la pausa, no se alcanzaría a ver cada pétalo.

use super::bitacora::Linea; // Una fila de la bitácora
use super::camelia::{self, Camelia, Petalo}; // La flor y sus estados
use super::enviar::tamano_legible; // "18.4 MB", la misma función que usa Enviar
use super::identidad::EstadoIdentidad; // Las llaves que carga la pantalla Llaves
use super::confianza::Confiable; // Un emisor aprobado
use super::receptor::{self, Aviso, Escenario, Orden, Receptor}; // El hilo del receptor
use super::{piezas, tema}; // Piezas compartidas y colores
use eframe::egui::{self, vec2, Color32, CornerRadius, Frame, Margin, RichText, Sense, Stroke};
use std::collections::VecDeque; // Cola: Se mete por atrás y se saca por adelante
use std::path::PathBuf; // Ruta del archivo recibido
use std::time::Duration; // Para pedir el siguiente cuadro más tarde
use tsubakidrop::cripto::rsa_llaves::Identidad; // Para darle al hilo su copia de las llaves
use tsubakidrop::evento::{Avance, Evento, PASOS_RECEPTOR}; // Los avisos de procesar y los 7 pasos
use tsubakidrop::red::PUERTO_SERVIDOR; // 7878, el puerto del contrato

/// Tiempo mínimo entre un pétalo y el siguiente, en segundos.
const PAUSA: f64 = 0.6;

/// Cuánto se espera después de un fallo antes de mostrar el aviso (lo que tarda en caer la flor).
const PAUSA_FALLO: f64 = 1.7;

/// Nombre de cada paso en la lista, en el mismo orden que PASOS_RECEPTOR.
const NOMBRES: [&str; 7] = [
    "Anti-repetición",
    "Firma del emisor",
    "Blake2 de la contraseña cifrada",
    "Extracción de la llave",
    "SHA-512 del mensaje cifrado",
    "Descifrado Camellia-GCM",
    "SHA-384 del mensaje original",
];

/// En qué va la pantalla.
enum Estado {
    Reposo, // Esperando envíos
    Armando, // La demo está armando el paquete
    Registro { huella: String }, // Un emisor pide que confíen en su llave
    Solicitud { ip: String, huella: String, tamano: u64 }, // «¿Aceptar envío?»
    Validando { ip: String, tamano: u64 }, // Corren las validaciones
    Listo { ruta: Option<PathBuf>, pasos: usize }, // Pasó todo y quedó guardado
    Fallo { clave: String, detalle: String }, // Falló un paso y se borró todo
    // Un emisor se empareja. `confirmar` es true cuando ya tecleó el código y toca decidir
    Emparejando { ip: String, huella: String, codigo: String, confirmar: bool },
    Emparejado { huella: String }, // Su llave quedó aprobada
}

/// Cómo va un paso en la lista de la derecha.
#[derive(Clone, Copy, PartialEq, Debug)] // Se copia como un número, se compara con == y se imprime en las pruebas
enum Fila {
    Omitido, // A y B con el modo defensa apagado
    EnEspera, // Todavía no le toca
    EnCurso, // Le toca ahora
    Paso, // Salió bien
    Fallo, // Aquí falló
    SinSenal, // Venía después del que falló: Ya no corrió
}

/// Lo que pidió la persona en este cuadro. Se aplica al final, cuando ya no se está leyendo la pantalla.
enum Accion {
    Defensa(bool), // Movió el interruptor
    Escenario(Escenario), // Eligió un chip de la demo
    Simular, // "Simular envío entrante"
    Registro(bool), // Aprobó o rechazó el registro
    Responder(bool), // Aceptó o rechazó el envío
    Emparejamiento(bool), // El código coincide o no
    Terminar, // "Listo": De vuelta al reposo
    Servidor(bool), // "Encender servidor" o "Apagar servidor"
}

/// Lo que la pantalla Recibir recuerda entre un cuadro y el siguiente.
pub struct PantallaRecibir {
    receptor: Option<Receptor>, // El hilo, None hasta que Llaves termine de cargar la identidad
    camelia: Camelia, // La flor y el escudo
    estado: Estado, // En qué va
    defensa: bool, // Si el modo defensa está encendido
    escenario: Escenario, // El chip elegido en el panel de la demo
    cola: VecDeque<Aviso>, // Avisos que llegaron y todavía no se muestran
    siguiente: f64, // Antes de este segundo no se suelta el siguiente paso
    filas: [Fila; 7], // Cómo va cada paso
    fallo: Option<(String, String)>, // Clave y detalle del paso que falló, mientras cae la flor
    caer_en: Option<f64>, // Segundo en que la flor empieza a caer
    bytes: Option<(u64, u64)>, // Avance en bytes del paso que lee el contenido
    error: Option<String>, // Un error fuera de las validaciones (disco, la demo)
    servidor: Option<String>, // Dónde escucha el servidor, None si está apagado
    equipo: String, // Nombre con el que este equipo se anuncia en la red
    pub bitacora: Vec<Linea>, // Cada paso de cada envío, la lee la pantalla Bitácora
    pub confianza: Vec<Confiable>, // Emisores aprobados, los muestra la pantalla Llaves
}

// Default a mano: Camelia no tiene Default, se crea con nueva()
impl Default for PantallaRecibir {
    fn default() -> Self {
        Self {
            receptor: None,
            camelia: Camelia::nueva(), // Flor completa y escudo cerrado
            estado: Estado::Reposo,
            defensa: true, // El hilo también arranca con el modo encendido
            escenario: Escenario::SinAlteracion,
            cola: VecDeque::new(),
            siguiente: 0.0,
            filas: [Fila::EnEspera; 7],
            fallo: None,
            caer_en: None,
            bytes: None,
            error: None,
            servidor: None,
            equipo: String::new(),
            bitacora: Vec::new(),
            confianza: Vec::new(), // Llega del hilo en cuanto arranca
        }
    }
}

impl PantallaRecibir {
    /// Se llama en cada cuadro, se vea o no la pantalla: Arranca el hilo y suelta los avisos.
    pub fn revisar(&mut self, ctx: &egui::Context, identidad: &EstadoIdentidad, equipo: &str) {
        // El hilo arranca en cuanto Llaves termina de cargar la identidad, para usar la misma huella
        if self.receptor.is_none() {
            if let EstadoIdentidad::Lista { identidad, .. } = identidad {
                // El hilo necesita sus propias llaves, RsaPrivateKey sí se puede clonar
                let copia = Identidad { privada: identidad.privada.clone(), publica: identidad.publica.clone() };
                let (datos, recibidos) = receptor::carpetas();
                self.receptor = Some(Receptor::iniciar(copia, datos, recibidos, ctx.clone()));
                self.equipo = equipo.to_string();
                self.ordenar(self.encender()); // El servidor arranca encendido, como en el diseño
            }
        }
        if let Some(r) = &self.receptor {
            for aviso in r.avisos() {
                // La bitácora anota cada paso con la hora en que llegó, no con la de la pausa de la pantalla
                if let Aviso::Avance(Avance::Paso(evento)) = &aviso {
                    self.bitacora.push(Linea::del_receptor(evento));
                }
                self.cola.push_back(aviso); // Lo nuevo se forma al final de la cola
            }
        }

        let ahora = ctx.input(|i| i.time); // Segundos desde que se abrió la app
        // La flor cae medio segundo después de marchitarse el pétalo
        if let Some(t) = self.caer_en {
            if ahora >= t {
                self.camelia.caer(ahora);
                self.caer_en = None;
            } else {
                ctx.request_repaint_after(Duration::from_secs_f64(t - ahora));
            }
        }

        // pop_front saca el primero de la cola. Un paso o el final esperan su turno
        while let Some(aviso) = self.cola.pop_front() {
            let espera = matches!(aviso, Aviso::Avance(Avance::Paso(_)) | Aviso::Terminado { .. });
            if espera && ahora < self.siguiente {
                self.cola.push_front(aviso); // Todavía no: Regresa a su lugar
                ctx.request_repaint_after(Duration::from_secs_f64(self.siguiente - ahora));
                break;
            }
            self.aplicar(aviso, ahora);
        }
    }

    // Cambia la pantalla según un aviso del hilo
    fn aplicar(&mut self, aviso: Aviso, ahora: f64) {
        match aviso {
            Aviso::Listo => {}
            Aviso::Confianza(lista) => self.confianza = lista,
            Aviso::Servidor(direccion) => {
                // Solo si cambió de encendido a apagado (o al revés) arrancan las animaciones
                if direccion.is_some() != self.servidor.is_some() {
                    self.camelia.senal(direccion.is_some(), ahora);
                }
                self.servidor = direccion;
            }
            // Por la red puede llegar algo mientras se ve el final del envío anterior: Primero se levanta la flor
            Aviso::RegistroPendiente { huella } => {
                self.reposo(ahora);
                self.estado = Estado::Registro { huella };
            }
            Aviso::Solicitud { ip, huella_emisor, tamano } => {
                self.reposo(ahora);
                self.estado = Estado::Solicitud { ip, huella: huella_emisor, tamano };
            }
            Aviso::Avance(Avance::Bytes { hechos, total }) => self.bytes = Some((hechos, total)),
            Aviso::Avance(Avance::Paso(evento)) => self.paso(evento, ahora),
            Aviso::Terminado { acuse, ruta } => {
                if acuse.ok {
                    let pasos = self.filas.iter().filter(|f| **f == Fila::Paso).count(); // 5 o 7, según el modo
                    self.estado = Estado::Listo { ruta, pasos };
                } else {
                    // take() saca el valor y deja None, siempre llega antes el aviso del paso que falló
                    let (clave, detalle) = self.fallo.take().unwrap_or_else(|| (acuse.paso_fallido.unwrap_or_default(), String::new()));
                    self.estado = Estado::Fallo { clave, detalle };
                }
            }
            Aviso::Codigo { ip, huella, codigo } => {
                self.reposo(ahora);
                self.error = None;
                self.estado = Estado::Emparejando { ip, huella, codigo, confirmar: false };
            }
            Aviso::ConfirmarCodigo { ip, huella, codigo } => {
                self.reposo(ahora);
                self.estado = Estado::Emparejando { ip, huella, codigo, confirmar: true };
            }
            Aviso::Emparejado { huella } => {
                self.reposo(ahora);
                self.estado = Estado::Emparejado { huella };
            }
            Aviso::Error(e) => {
                self.error = Some(e);
                self.reposo(ahora);
            }
        }
    }

    // Un paso terminó: Llena su pétalo y late el siguiente, o lo marchita y deja caer la flor
    fn paso(&mut self, evento: Evento, ahora: f64) {
        // position da el índice del paso en la lista, o None si no es uno de los 7 (el formato)
        let indice = PASOS_RECEPTOR.iter().position(|p| *p == evento.paso);
        if evento.ok {
            if let Some(i) = indice {
                self.filas[i] = Fila::Paso;
                self.camelia.petalo(i, Petalo::Lleno, ahora);
                if i + 1 < self.filas.len() {
                    self.filas[i + 1] = Fila::EnCurso;
                    self.camelia.petalo(i + 1, Petalo::EnCurso, ahora);
                }
            }
            self.siguiente = ahora + PAUSA;
            return;
        }
        match indice {
            Some(i) => {
                self.filas[i] = Fila::Fallo;
                self.camelia.petalo(i, Petalo::Marchito, ahora);
                // iter_mut().skip(n) recorre, pudiendo modificar, los que vienen después del que falló
                for fila in self.filas.iter_mut().skip(i + 1) {
                    *fila = Fila::SinSenal;
                }
                self.caer_en = Some(ahora + 0.5); // Primero se ve el pétalo marchito, luego cae
            }
            None => self.camelia.caer(ahora), // Falló antes de los pasos: Cae de una vez
        }
        let clave = evento.paso.split_whitespace().next().unwrap_or("").to_string(); // "9 Blake2" → "9"
        self.fallo = Some((clave, evento.detalle));
        self.siguiente = ahora + PAUSA_FALLO;
    }

    // De vuelta a esperar envíos: La flor se levanta y se llena otra vez
    fn reposo(&mut self, ahora: f64) {
        self.estado = Estado::Reposo;
        self.camelia.levantar();
        for i in 0..self.filas.len() {
            self.camelia.petalo(i, self.petalo_en_reposo(i), ahora);
        }
        self.fallo = None;
        self.caer_en = None;
        self.bytes = None;
    }

    // En reposo todos los pétalos van llenos, menos A y B si el modo defensa está apagado
    fn petalo_en_reposo(&self, i: usize) -> Petalo {
        if i < 2 && !self.defensa { Petalo::Dormido } else { Petalo::Lleno }
    }

    // La persona aceptó el envío: Todo en espera y late el primer paso que corre
    fn aceptar(&mut self, ip: String, tamano: u64, ahora: f64) {
        self.ordenar(Orden::Responder(true));
        for i in 0..self.filas.len() {
            let omitido = i < 2 && !self.defensa;
            self.filas[i] = if omitido { Fila::Omitido } else { Fila::EnEspera };
            self.camelia.petalo(i, if omitido { Petalo::Dormido } else { Petalo::Vacio }, ahora);
        }
        let primero = if self.defensa { 0 } else { 2 }; // Sin modo defensa se empieza en el 9
        self.filas[primero] = Fila::EnCurso;
        self.camelia.petalo(primero, Petalo::EnCurso, ahora);
        self.siguiente = ahora + PAUSA; // El primer pétalo late al menos una pausa
        self.bytes = None;
        self.error = None;
        self.estado = Estado::Validando { ip, tamano };
    }

    // La orden de encender: En todas las tarjetas de red (0.0.0.0), en el puerto del contrato, y anunciándose
    fn encender(&self) -> Orden {
        Orden::Encender { direccion: format!("0.0.0.0:{PUERTO_SERVIDOR}"), anuncio: Some(self.equipo.clone()) }
    }

    // Manda una orden al hilo, si ya existe
    fn ordenar(&self, orden: Orden) {
        if let Some(r) = &self.receptor {
            r.ordenar(orden);
        }
    }

    /// Quita a un emisor de la lista de confianza (lo pide la pantalla Llaves).
    /// La lista que se ve se actualiza cuando el hilo avisa cómo quedó.
    pub fn quitar_confianza(&self, huella: String) {
        self.ordenar(Orden::Quitar { huella });
    }

    // Aplica lo que pidió la persona en este cuadro
    fn hacer(&mut self, accion: Accion, ahora: f64) {
        match accion {
            Accion::Defensa(encendido) => {
                self.defensa = encendido;
                self.ordenar(Orden::ModoDefensa(encendido));
                self.camelia.escudo(encendido, ahora); // Los anillos se traban o se sueltan
                for i in 0..2 {
                    self.camelia.petalo(i, self.petalo_en_reposo(i), ahora);
                }
            }
            Accion::Escenario(e) => self.escenario = e,
            Accion::Simular => {
                self.error = None;
                self.ordenar(Orden::Simular(self.escenario));
                self.estado = Estado::Armando;
            }
            Accion::Registro(aprobar) => {
                self.ordenar(Orden::Registro { aprobar });
                self.estado = Estado::Armando; // Después del registro, la demo arma el envío
            }
            Accion::Responder(true) => {
                // Los datos de la solicitud se sacan del estado, mem::replace deja Reposo en su lugar
                if let Estado::Solicitud { ip, tamano, .. } = std::mem::replace(&mut self.estado, Estado::Reposo) {
                    self.aceptar(ip, tamano, ahora);
                }
            }
            Accion::Responder(false) => {
                self.ordenar(Orden::Responder(false)); // El hilo lo borra sin abrirlo
                self.reposo(ahora);
            }
            Accion::Emparejamiento(aprobar) => {
                self.ordenar(Orden::Emparejamiento { aprobar });
                self.reposo(ahora); // Si se aprobó, el hilo avisa Emparejado enseguida
            }
            Accion::Terminar => self.reposo(ahora),
            Accion::Servidor(true) => self.ordenar(self.encender()),
            Accion::Servidor(false) => self.ordenar(Orden::Apagar),
        }
    }
}

/// Dibuja la pantalla: La flor a la izquierda y el panel a la derecha.
pub fn mostrar(ui: &mut egui::Ui, pantalla: &mut PantallaRecibir, equipo: &str, identidad: &EstadoIdentidad) {
    let ahora = ui.input(|i| i.time);
    let mut accion = None;
    // Dos columnas iguales, como el paso Elegir de Enviar
    ui.columns(2, |col| {
        col[0].vertical_centered(|ui| {
            let lado = ui.available_width().min(500.0); // La flor llena su columna, hasta 500
            if pantalla.camelia.dibujar(ui, lado) {
                ui.ctx().request_repaint(); // Algo se mueve: Hace falta el siguiente cuadro
            }
        });
        let ui = &mut col[1];
        ui.add_space(30.0);
        accion = panel(ui, pantalla, equipo, identidad);
    });
    if let Some(a) = accion {
        pantalla.hacer(a, ahora);
    }
}

// El panel de la derecha. Regresa lo que haya pedido la persona
fn panel(ui: &mut egui::Ui, p: &PantallaRecibir, equipo: &str, identidad: &EstadoIdentidad) -> Option<Accion> {
    let mut accion = None;
    // Arriba del título: Un punto dorado (encendido) o gris (apagado) y dónde escucha el servidor.
    // Quieto a propósito: La animación del servidor la cuenta la flor
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
        let color = if p.servidor.is_some() { tema::DORADO } else { tema::TEXTO_SUAVE };
        ui.painter().circle_filled(rect.center(), 4.0, color);
        let texto = match &p.servidor {
            // rsplit(':') corta desde la derecha: Lo primero que sale es el puerto
            Some(d) => format!("En la red, puerto {}", d.rsplit(':').next().unwrap_or("")),
            None => "Servidor apagado".to_string(),
        };
        ui.label(RichText::new(texto).size(13.0).color(tema::TEXTO_MEDIO));
    });
    let (titulo, descripcion) = textos(&p.estado, equipo, p.servidor.is_some());
    piezas::encabezado(ui, &titulo, &descripcion);
    if let Some(e) = &p.error {
        // Los mensajes llegan en minúscula (del hilo, del servidor o de Windows): Se pone mayúscula a la primera letra
        let mut letras = e.chars();
        let mensaje: String = letras.next().map(|c| c.to_uppercase().chain(letras).collect()).unwrap_or_default();
        ui.label(RichText::new(format!("Algo falló: {mensaje}")).color(tema::ROSA));
    }

    // Sin llaves todavía no hay receptor
    if p.receptor.is_none() {
        match identidad {
            EstadoIdentidad::Error(e) => {
                ui.label(RichText::new(format!("No se pudieron cargar tus llaves: {e}")).color(tema::ROSA));
            }
            _ => {
                ui.horizontal(|ui| {
                    ui.spinner(); // Ruedita, como en Llaves
                    ui.label(RichText::new("Preparando tus llaves…").color(tema::TEXTO_MEDIO));
                });
            }
        }
        return None;
    }

    match &p.estado {
        Estado::Reposo => {
            piezas::tarjeta(ui, |ui| {
                piezas::rotulo(ui, "Código de emparejamiento");
                ui.label(tema::mono("Aparece al emparejar", 18.0).color(tema::TEXTO_SUAVE));
                ui.label(RichText::new("Díctaselo a quien te envía y confirma cuando te diga que coincide.").size(13.0).color(tema::TEXTO_MEDIO));
            });
        }
        Estado::Armando => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new("El emisor de la demo está armando el paquete…").color(tema::TEXTO_MEDIO));
            });
        }
        Estado::Registro { huella } => {
            piezas::tarjeta(ui, |ui| {
                huella_sin_verificar(ui, huella);
                ui.horizontal(|ui| {
                    if piezas::boton_principal(ui, "Aprobar", true).clicked() {
                        accion = Some(Accion::Registro(true));
                    }
                    if piezas::boton_contorno(ui, "Rechazar").clicked() {
                        accion = Some(Accion::Registro(false));
                    }
                });
            });
        }
        Estado::Solicitud { huella, .. } => {
            piezas::tarjeta(ui, |ui| {
                huella_sin_verificar(ui, huella);
                ui.horizontal(|ui| {
                    if piezas::boton_principal(ui, "Aceptar", true).clicked() {
                        accion = Some(Accion::Responder(true));
                    }
                    if piezas::boton_contorno(ui, "Rechazar").clicked() {
                        accion = Some(Accion::Responder(false));
                    }
                });
            });
        }
        Estado::Emparejando { huella, codigo, confirmar, .. } => {
            piezas::tarjeta(ui, |ui| {
                piezas::rotulo(ui, "Código de emparejamiento");
                ui.label(tema::mono(en_dos_grupos(codigo), 38.0).color(tema::TEXTO)); // Grande: Se compara a ojo
                ui.label(RichText::new("Díctaselo a quien te envía y confirma cuando te diga que coincide.").size(13.0).color(tema::TEXTO_MEDIO));
                ui.add_space(8.0);
                piezas::rotulo(ui, "Huella de su llave pública");
                ui.label(tema::mono(huella, 14.0).color(tema::TEXTO));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if *confirmar {
                        if piezas::boton_principal(ui, "Coincide, confirmar", true).clicked() {
                            accion = Some(Accion::Emparejamiento(true));
                        }
                        if piezas::boton_contorno(ui, "No coincide").clicked() {
                            accion = Some(Accion::Emparejamiento(false));
                        }
                    } else {
                        ui.spinner();
                        ui.label(RichText::new("Esperando a que teclee el código…").color(tema::TEXTO_MEDIO));
                        // Si nunca lo teclea bien, esto cierra la tarjeta
                        if piezas::boton_contorno(ui, "Cerrar").clicked() {
                            accion = Some(Accion::Terminar);
                        }
                    }
                });
            });
        }
        Estado::Emparejado { huella } => {
            piezas::tarjeta(ui, |ui| {
                piezas::rotulo(ui, "Huella de la llave aprobada");
                ui.label(tema::mono(huella, 14.0).color(tema::TEXTO));
                ui.add_space(6.0);
                if piezas::boton_contorno(ui, "Listo").clicked() {
                    accion = Some(Accion::Terminar);
                }
            });
        }
        Estado::Validando { .. } | Estado::Listo { .. } | Estado::Fallo { .. } => {
            piezas::tarjeta(ui, |ui| {
                lista_pasos(ui, &p.filas);
                // La barra solo mientras corre, con los bytes del paso que lee el contenido
                if let (Estado::Validando { .. }, Some((hechos, total))) = (&p.estado, p.bytes) {
                    ui.add_space(6.0);
                    let avance = if total == 0 { 0.0 } else { hechos as f32 / total as f32 };
                    ui.add(egui::ProgressBar::new(avance).fill(tema::ROJO).desired_height(8.0));
                    let texto = format!("{} de {}", tamano_legible(hechos), tamano_legible(total));
                    ui.label(tema::mono(texto, 12.5).color(tema::TEXTO_SUAVE));
                }
            });
            ui.add_space(4.0);
            if let Some(a) = final_del_envio(ui, &p.estado) {
                accion = Some(a);
            }
        }
    }
    ui.add_space(10.0);

    // El interruptor solo se mueve en reposo: A media validación cambiaría las reglas
    let activo = matches!(p.estado, Estado::Reposo);
    ui.horizontal(|ui| {
        if interruptor(ui, p.defensa, activo).clicked() {
            accion = Some(Accion::Defensa(!p.defensa));
        }
        ui.vertical(|ui| {
            ui.label(tema::fuerte("Modo defensa", 15.0).color(tema::TEXTO));
            let texto = if p.defensa {
                "Revisa repetición y firma antes de los pasos de la rúbrica."
            } else {
                "Apagado: La revisión empieza en el paso 9."
            };
            ui.label(RichText::new(texto).size(12.5).color(tema::TEXTO_MEDIO));
        });
        // El botón del servidor va pegado a la derecha, solo en reposo, como en el diseño
        if activo {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let encendido = p.servidor.is_some();
                if piezas::boton_contorno(ui, if encendido { "Apagar servidor" } else { "Encender servidor" }).clicked() {
                    accion = Some(Accion::Servidor(!encendido));
                }
            });
        }
    });
    // Los chips de los pasos que se revisan: A y B desaparecen con el modo apagado
    ui.horizontal(|ui| {
        for paso in PASOS_RECEPTOR {
            let clave = paso.split_whitespace().next().unwrap_or("");
            let es_defensa = clave == "A" || clave == "B";
            if !es_defensa || p.defensa {
                chip_paso(ui, clave, es_defensa);
            }
        }
    });

    if matches!(p.estado, Estado::Reposo) {
        ui.add_space(10.0);
        if let Some(a) = panel_demo(ui, p.escenario) {
            accion = Some(a);
        }
    }
    accion
}

// Título y descripción de cada estado
fn textos(estado: &Estado, equipo: &str, encendido: bool) -> (String, String) {
    match estado {
        Estado::Reposo | Estado::Armando if encendido => (
            "Listo para recibir".into(),
            format!("Visible en la red como {equipo}. Cuando alguien te mande algo, te preguntaremos antes de recibirlo."),
        ),
        Estado::Reposo | Estado::Armando => (
            "Servidor apagado".into(),
            "Nadie en la red te puede enviar nada. La demostración de abajo sigue funcionando.".into(),
        ),
        Estado::Registro { .. } => (
            "Un equipo pide registrarse".into(),
            "Si lo apruebas, este equipo usará su llave para comprobar sus firmas (paso B).".into(),
        ),
        Estado::Solicitud { ip, tamano, .. } => (
            "Alguien quiere enviarte un archivo".into(),
            format!("{} desde {ip}. Elige si lo aceptas.", tamano_legible(*tamano)),
        ),
        Estado::Validando { ip, tamano } => ("Te están enviando un archivo".into(), format!("{} desde {ip}.", tamano_legible(*tamano))),
        Estado::Listo { pasos, .. } => (
            "Archivo recibido".into(),
            format!("Pasaron las {pasos} validaciones. El archivo es idéntico al que se envió."),
        ),
        Estado::Emparejando { ip, confirmar: false, .. } => (
            "Un equipo quiere emparejarse".into(),
            format!("Desde {ip}. Que escriba en su pantalla el código que ves aquí."),
        ),
        Estado::Emparejando { ip, confirmar: true, .. } => (
            "¿Coincide el código?".into(),
            format!("{ip} ya lo tecleó. Confirma solo si es la persona que esperas."),
        ),
        Estado::Emparejado { .. } => (
            "Equipo emparejado".into(),
            "Desde ahora sus firmas se comprueban con esta llave (paso B).".into(),
        ),
        Estado::Fallo { clave, .. } => (
            "Mensaje descartado y borrado".into(),
            format!("Pétalo {clave} marchito: La flor cayó entera y el mensaje se borró."),
        ),
    }
}

// "482913" → "482 913", más fácil de dictar. get(..3) regresa None en vez de tronar si el texto es corto
fn en_dos_grupos(codigo: &str) -> String {
    match (codigo.get(..3), codigo.get(3..)) {
        (Some(primero), Some(segundo)) => format!("{primero} {segundo}"),
        _ => codigo.to_string(),
    }
}

// La huella que declara el emisor, con el aviso de que todavía no se comprueba
fn huella_sin_verificar(ui: &mut egui::Ui, huella: &str) {
    piezas::rotulo(ui, "Huella de su llave pública");
    ui.label(tema::mono(huella, 14.0).color(tema::TEXTO));
    ui.add_space(4.0);
    Frame::new()
        .fill(Color32::from_rgba_unmultiplied(0xe2, 0xb5, 0x4d, 20)) // Dorado casi transparente
        .stroke(Stroke::new(1.0, tema::DORADO.gamma_multiply(0.45))) // gamma_multiply lo vuelve más tenue
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            let texto = "Sin verificar: Estos datos los declara el emisor y se comprueban al validar el paquete.";
            ui.add(egui::Label::new(RichText::new(texto).size(13.0).color(tema::DORADO_CLARO)).wrap());
        });
    ui.add_space(6.0);
}

// Las siete filas: Punto, clave, nombre y cómo va
fn lista_pasos(ui: &mut egui::Ui, filas: &[Fila; 7]) {
    for (i, fila) in filas.iter().enumerate() {
        if i > 0 {
            ui.separator(); // Línea entre fila y fila
        }
        let clave = PASOS_RECEPTOR[i].split_whitespace().next().unwrap_or("");
        let es_hash = i == 2 || i == 4 || i == 6; // 9, 11 y 13 comparan un hash
        // (texto, color del texto, color del punto, color del nombre, color de la clave)
        let (estado, color, punto, nombre, color_clave) = match fila {
            Fila::Omitido => ("omitido", tema::TEXTO_SUAVE, tema::REJILLA, tema::TEXTO_SUAVE, tema::TEXTO_SUAVE),
            Fila::EnEspera => ("en espera", tema::TEXTO_SUAVE, tema::REJILLA, tema::TEXTO, tema::DORADO),
            Fila::EnCurso => ("en curso", tema::DORADO, tema::DORADO, tema::TEXTO, tema::DORADO),
            Fila::Paso => (if es_hash { "coincide" } else { "listo" }, tema::ROSA, tema::ROJO, tema::TEXTO, tema::DORADO),
            Fila::Fallo => ("falló", camelia::NARANJA, camelia::NARANJA, tema::TEXTO, camelia::NARANJA),
            Fila::SinSenal => ("sin señal", tema::TEXTO_SUAVE, tema::REJILLA, tema::TEXTO_SUAVE, tema::DORADO),
        };
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(9.0, 9.0), Sense::hover()); // Lugar para el punto
            ui.painter().circle_filled(rect.center(), 4.5, punto);
            ui.add_sized([26.0, 18.0], egui::Label::new(tema::mono(clave, 13.0).color(color_clave))); // Ancho fijo: Alinea los nombres
            ui.label(RichText::new(NOMBRES[i]).size(14.0).color(nombre));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(estado).size(13.0).color(color));
            });
        });
    }
}

// Abre la carpeta con el archivo marcado. `let _` = si no se pudo abrir, no pasa nada grave
// `#[cfg(windows)]` = esta versión solo se compila en Windows, como un #ifdef de C++
#[cfg(windows)]
fn mostrar_en_carpeta(ruta: &std::path::Path) {
    use std::os::windows::process::CommandExt; // Da acceso a raw_arg
    // raw_arg pasa el texto tal cual: Explorer necesita las comillas solo alrededor de la ruta. Con arg, si la
    // ruta tenía espacios se encerraba todo (también /select,) y Explorer abría otra carpeta
    let _ = std::process::Command::new("explorer").raw_arg(format!("/select,\"{}\"", ruta.display())).spawn();
}

#[cfg(not(windows))]
fn mostrar_en_carpeta(ruta: &std::path::Path) {
    let _ = std::process::Command::new("open").arg("-R").arg(ruta).spawn(); // -R = mostrarlo en Finder
}

// Lo que va debajo de la lista según cómo terminó. Regresa lo que pidió la persona
fn final_del_envio(ui: &mut egui::Ui, estado: &Estado) -> Option<Accion> {
    let mut accion = None;
    match estado {
        Estado::Listo { ruta, .. } => {
            ui.horizontal(|ui| {
                if piezas::boton_principal(ui, "Abrir carpeta", ruta.is_some()).clicked() {
                    if let Some(r) = ruta {
                        mostrar_en_carpeta(r);
                    }
                }
                if piezas::boton_contorno(ui, "Listo").clicked() {
                    accion = Some(Accion::Terminar);
                }
            });
            if let Some(r) = ruta {
                ui.label(tema::mono(r.display().to_string(), 12.5).color(tema::TEXTO_SUAVE));
            }
        }
        Estado::Fallo { clave, detalle } => {
            Frame::new()
                .fill(camelia::NARANJA.gamma_multiply(0.08))
                .stroke(Stroke::new(1.0, camelia::NARANJA))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::symmetric(16, 14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let texto = format!("Falló la validación {clave}: {detalle}. No quedó ningún archivo en este equipo.");
                    ui.add(egui::Label::new(RichText::new(texto).size(14.0).color(camelia::NARANJA)).wrap());
                    if piezas::boton_contorno(ui, "Listo").clicked() {
                        accion = Some(Accion::Terminar);
                    }
                });
        }
        _ => {}
    }
    accion
}

/// El interruptor del modo defensa: Una pastilla que se pone roja y una perilla que se desliza.
fn interruptor(ui: &mut egui::Ui, encendido: bool, activo: bool) -> egui::Response {
    let sentido = if activo { Sense::click() } else { Sense::hover() }; // Apagado no responde al clic
    let (rect, resp) = ui.allocate_exact_size(vec2(46.0, 26.0), sentido);
    let t = ui.ctx().animate_bool(resp.id, encendido); // Va de 0 a 1 en un instante: La perilla se desliza
    let tenue = if activo { 1.0 } else { 0.55 }; // Más tenue cuando no se puede mover
    let fondo = camelia::mezcla(tema::REJILLA, tema::ROJO, t).gamma_multiply(tenue);
    ui.painter().rect_filled(rect, CornerRadius::same(13), fondo);
    let perilla = egui::pos2(rect.left() + 13.0 + 20.0 * t, rect.center().y);
    ui.painter().circle_filled(perilla, 9.0, tema::TEXTO.gamma_multiply(tenue));
    if activo {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

// Un chip con la clave de un paso, los del modo defensa van con orilla roja
fn chip_paso(ui: &mut egui::Ui, clave: &str, es_defensa: bool) {
    let (orilla, color) = if es_defensa { (tema::ROJO, tema::ROSA) } else { (tema::REJILLA, tema::TEXTO_SUAVE) };
    Frame::new()
        .stroke(Stroke::new(1.0, orilla))
        .corner_radius(CornerRadius::same(tema::RADIO_CAJA))
        .inner_margin(Margin::symmetric(9, 4))
        .show(ui, |ui| {
            ui.label(tema::mono(clave, 12.0).color(color));
        });
}

// El panel de la demo: Qué altera el atacante y el botón para simular un envío
fn panel_demo(ui: &mut egui::Ui, elegido: Escenario) -> Option<Accion> {
    let mut accion = None;
    Frame::new()
        .stroke(Stroke::new(1.0, tema::REJILLA))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::symmetric(18, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            // CollapsingHeader se abre y se cierra con la flechita, egui recuerda si está abierto
            egui::CollapsingHeader::new(tema::fuerte("Solo para la demo: Qué altera el atacante", 14.0).color(tema::TEXTO))
                .default_open(true)
                .show(ui, |ui| {
                    // horizontal_wrapped baja los chips de renglón si no caben
                    ui.horizontal_wrapped(|ui| {
                        for escenario in Escenario::TODOS {
                            let on = escenario == elegido;
                            let boton = egui::Button::new(RichText::new(escenario.titulo()).size(12.5).color(if on { tema::TEXTO } else { tema::TEXTO_MEDIO }))
                                .fill(if on { tema::BORDE } else { Color32::TRANSPARENT })
                                .stroke(Stroke::new(1.0, if on { tema::ROSA } else { tema::REJILLA }))
                                .corner_radius(CornerRadius::same(255));
                            if ui.add(boton).clicked() {
                                accion = Some(Accion::Escenario(escenario));
                            }
                        }
                    });
                    ui.add_space(6.0);
                    if piezas::boton_contorno(ui, "Simular envío entrante").clicked() {
                        accion = Some(Accion::Simular);
                    }
                });
        });
    accion
}

#[cfg(test)] // Las pruebas solo se compilan al correr cargo test
#[path = "../pruebas/interfaz_recibir.rs"] // Viven en src/pruebas, como las demás
mod pruebas;
