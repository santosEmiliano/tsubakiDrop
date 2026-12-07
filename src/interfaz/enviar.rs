//! Pantalla Enviar. Va por pasos: primero se elige a quién (de la lista de equipos
//! cercanos, del radar o escribiendo su IP) y luego qué se le envía.

use super::cercanos::{self, Cercanos};
use super::{piezas, tema};
use eframe::egui::{self, RichText, Sense, Stroke};
use std::net::Ipv4Addr;
use tsubakidrop::red::{descubrimiento::Vecino, PUERTO_SERVIDOR};

/// A quién se le va a enviar.
#[derive(Clone, Debug, PartialEq)]
pub struct Destino {
    pub nombre: String,
    pub ip: Ipv4Addr,
    pub puerto: u16,
    /// La huella que anunció. `None` si se escribió la IP a mano (todavía no la conocemos).
    pub huella: Option<String>,
}

impl Destino {
    /// Destino a partir de un equipo que se anunció en la red.
    pub fn desde_vecino(v: &Vecino) -> Self {
        Self {
            nombre: v.anuncio.nombre.clone(), // `clone` porque el Vecino sigue en la lista
            ip: v.ip,                         // Ipv4Addr es Copy: se copia solo
            puerto: v.anuncio.puerto,         // El puerto donde dijo que escucha su servidor
            huella: Some(v.anuncio.huella.clone()),
        }
    }
}

/// En qué paso va la pantalla.
#[derive(Debug, PartialEq)]
pub enum Paso {
    /// Eligiendo a quién enviar.
    Elegir,
    /// Ya hay destino; falta decir qué se envía.
    Componer(Destino),
}

/// Lo que la pantalla Enviar recuerda entre cuadros.
pub struct PantallaEnviar {
    pub paso: Paso,
    ip_texto: String,                 // Lo escrito en la caja "Dirección IP"
    error_ip: Option<&'static str>,   // Por qué no se aceptó esa IP
}

impl Default for PantallaEnviar {
    fn default() -> Self {
        Self { paso: Paso::Elegir, ip_texto: String::new(), error_ip: None }
    }
}

impl PantallaEnviar {
    /// Intenta usar la IP escrita como destino. Si no sirve, deja el mensaje de error.
    pub fn conectar_por_ip(&mut self) {
        match cercanos::leer_ip(&self.ip_texto) {
            Ok(ip) => {
                self.error_ip = None;
                // Sin anuncio no sabemos su nombre ni su huella: usamos la IP como nombre
                // y el puerto que fija el contrato
                self.paso = Paso::Componer(Destino { nombre: ip.to_string(), ip, puerto: PUERTO_SERVIDOR, huella: None });
            }
            Err(mensaje) => self.error_ip = Some(mensaje), // Nos quedamos en Elegir con el aviso
        }
    }
}

/// Dibuja la pantalla Enviar según el paso en que va.
pub fn mostrar(ui: &mut egui::Ui, pantalla: &mut PantallaEnviar, cercanos: &Cercanos) {
    // Si en este cuadro se eligió destino o se pidió volver, lo guardamos aquí y lo aplicamos
    // al final: no se puede cambiar `pantalla.paso` mientras lo estamos leyendo en el `match`
    let mut nuevo_paso: Option<Paso> = None;
    match &pantalla.paso {
        Paso::Elegir => {
            if let Some(d) = elegir(ui, pantalla, cercanos) {
                nuevo_paso = Some(Paso::Componer(d));
            }
        }
        Paso::Componer(destino) => {
            // Por ahora solo el destino elegido; lo que se envía va en el siguiente commit
            piezas::encabezado(ui, "Qué quieres enviar", &format!("Destino: {} ({}).", destino.nombre, destino.ip));
            if piezas::boton_contorno(ui, "Elegir otro equipo").clicked() {
                nuevo_paso = Some(Paso::Elegir);
            }
        }
    }
    if let Some(p) = nuevo_paso {
        pantalla.paso = p;
    }
}

/// Paso 1: radar a la izquierda; lista y caja de IP a la derecha.
/// Regresa `Some(destino)` en el cuadro en que se eligió uno.
fn elegir(ui: &mut egui::Ui, pantalla: &mut PantallaEnviar, cercanos: &Cercanos) -> Option<Destino> {
    let mut elegido = None;
    // `columns(2, ..)` parte el ancho en dos columnas iguales; `col` es un arreglo con sus dos Ui
    ui.columns(2, |col| {
        // `vertical_centered` pone el radar a la mitad de su columna
        col[0].vertical_centered(|ui| {
            if let Some(d) = radar(ui, cercanos) {
                elegido = Some(d);
            }
        });
        let ui = &mut col[1];
        ui.add_space(30.0);
        piezas::encabezado(
            ui,
            "Equipos cercanos",
            "Cada flor es un equipo que se anuncia en tu red. Toca una para empezar. Si no aparece, escribe su IP.",
        );

        // Si no se pudo abrir el puerto, se explica en lugar de mostrar una lista vacía para siempre
        if let Some(e) = &cercanos.error {
            ui.label(RichText::new(format!("No se puede buscar equipos: {e}")).color(tema::ROSA));
        } else if cercanos.lista.is_empty() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    RichText::new("Buscando… cuando otro equipo abra tsubakiDrop para recibir, aparecerá aquí.")
                        .color(tema::TEXTO_SUAVE),
                );
            });
        }
        for v in &cercanos.lista {
            if fila_equipo(ui, v) {
                elegido = Some(Destino::desde_vecino(v));
            }
        }

        ui.add_space(14.0);
        piezas::rotulo(ui, "Dirección IP");
        ui.horizontal(|ui| {
            let caja = ui.add(
                egui::TextEdit::singleline(&mut pantalla.ip_texto)
                    .hint_text("192.168.100.20") // Texto gris de ejemplo mientras está vacía
                    .desired_width(230.0)
                    .margin(egui::vec2(10.0, 8.0)),
            );
            // Se conecta con el botón o con Enter dentro de la caja
            let enter = caja.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if piezas::boton_contorno(ui, "Conectar por IP").clicked() || enter {
                pantalla.conectar_por_ip();
            }
        });
        if let Some(e) = pantalla.error_ip {
            ui.label(RichText::new(e).color(tema::ROSA));
        }
    });
    // Si se eligió de la lista o del radar, el texto de la IP ya no aplica
    if elegido.is_some() {
        pantalla.error_ip = None;
    }
    elegido
}

/// Una fila de la lista de equipos. Regresa `true` si le dieron clic a "Elegir".
fn fila_equipo(ui: &mut egui::Ui, v: &Vecino) -> bool {
    let mut clic = false;
    egui::Frame::new()
        .fill(tema::TARJETA)
        .stroke(Stroke::new(1.0, tema::BORDE))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                piezas::flor(ui, 12.0);
                ui.vertical(|ui| {
                    ui.label(tema::fuerte(&v.anuncio.nombre, 15.0));
                    let datos = format!("{} · {}", v.ip, huella_corta(&v.anuncio.huella));
                    ui.label(tema::mono(datos, 12.0).color(tema::TEXTO_SUAVE));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let boton = egui::Label::new(tema::fuerte("Elegir", 14.0).color(tema::ROSA)).sense(Sense::click());
                    clic = ui.add(boton).on_hover_cursor(egui::CursorIcon::PointingHand).clicked();
                });
            });
        });
    ui.add_space(2.0);
    clic
}

/// El radar: aros y rayos tenues, "Tu equipo" en el centro y una flor por equipo.
/// Regresa `Some(destino)` si le dieron clic a una flor.
fn radar(ui: &mut egui::Ui, cercanos: &Cercanos) -> Option<Destino> {
    // Cuadrado del ancho de la columna, sin pasar de 440 puntos
    let lado = ui.available_width().min(460.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(lado, lado), Sense::hover());
    let centro = rect.center();
    let r = lado / 2.0 - 4.0; // Radio del aro exterior (4 puntos de margen para su grosor)
    let pintor = ui.painter();
    let tenue = Stroke::new(1.0, tema::REJILLA);

    // 24 rayos desde el centro hasta la orilla
    for i in 0..24 {
        let a = i as f32 * std::f32::consts::TAU / 24.0;
        pintor.line_segment([centro, centro + egui::vec2(a.cos(), a.sin()) * r], tenue);
    }
    // Aros concéntricos: los de adentro tenues, uno rosado alrededor de "Tu equipo"
    for f in [0.55, 0.78] {
        pintor.circle_stroke(centro, r * f, tenue);
    }
    pintor.circle_stroke(centro, r * 0.3, Stroke::new(1.0, tema::ROJO_OSCURO));
    pintor.circle_stroke(centro, r, Stroke::new(2.0, tema::ROSA)); // Aro exterior

    // "Tu equipo": círculo dorado con el centro más oscuro
    pintor.circle_filled(centro, 12.0, tema::DORADO_CLARO);
    pintor.circle_filled(centro, 6.0, egui::Color32::from_rgb(0x9b, 0x7b, 0x3a));
    let fuente_rotulo = egui::FontId::new(12.0, egui::FontFamily::Name(tema::FAMILIA_FUERTE.into()));
    pintor.text(centro + egui::vec2(0.0, 18.0), egui::Align2::CENTER_TOP, "Tu equipo", fuente_rotulo.clone(), tema::TEXTO_MEDIO);

    // Una flor por equipo, en el lugar fijo que le toca según su huella
    let mut elegido = None;
    for v in &cercanos.lista {
        let (angulo, distancia) = cercanos::posicion_en_radar(&v.anuncio.huella);
        let p = centro + egui::vec2(angulo.cos(), angulo.sin()) * r * distancia;
        // Zona de clic alrededor de la flor; el id distingue a cada equipo por IP y puerto
        let zona = egui::Rect::from_center_size(p, egui::vec2(36.0, 36.0));
        let resp = ui
            .interact(zona, ui.scope_id().with((v.ip, v.anuncio.puerto)), Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        // La flor crece un poco al pasar el mouse
        let tam = if resp.hovered() { 17.0 } else { 14.0 };
        piezas::pintar_flor(ui.painter(), p, tam);
        ui.painter().text(p + egui::vec2(0.0, tam + 4.0), egui::Align2::CENTER_TOP, &v.anuncio.nombre, fuente_rotulo.clone(), tema::TEXTO);
        if resp.clicked() {
            elegido = Some(Destino::desde_vecino(v));
        }
    }
    elegido
}



/// Los primeros 4 grupos de la huella, para las filas de la lista (la completa no cabe).
pub fn huella_corta(huella: &str) -> String {
    // `take(4)` se queda con los primeros 4 grupos; `join` los vuelve a unir con espacios
    huella.split_whitespace().take(4).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::time::Instant;
    use tsubakidrop::red::descubrimiento::{Anuncio, APP};

    const HUELLA: &str = "0072 4806 87EF 17FF 7520 6A09 FFB9 F91C";

    #[test]
    fn el_destino_toma_los_datos_del_anuncio() {
        let vecino = Vecino {
            ip: Ipv4Addr::new(192, 168, 100, 15),
            anuncio: Anuncio { app: APP.into(), nombre: "MacBook Air".into(), puerto: 9000, huella: HUELLA.into() },
            visto: Instant::now(),
        };
        let d = Destino::desde_vecino(&vecino);
        assert_eq!(d.nombre, "MacBook Air");
        assert_eq!(d.ip, Ipv4Addr::new(192, 168, 100, 15));
        assert_eq!(d.puerto, 9000); // El puerto que anunció, no el de fábrica
        assert_eq!(d.huella.as_deref(), Some(HUELLA));
    }

    #[test]
    fn una_ip_valida_pasa_a_componer_con_el_puerto_del_contrato() {
        let mut p = PantallaEnviar { ip_texto: "192.168.100.20".into(), ..Default::default() };
        p.conectar_por_ip();
        assert_eq!(
            p.paso,
            Paso::Componer(Destino {
                nombre: "192.168.100.20".into(),
                ip: Ipv4Addr::new(192, 168, 100, 20),
                puerto: PUERTO_SERVIDOR,
                huella: None,
            })
        );
        assert!(p.error_ip.is_none());
    }

    #[test]
    fn una_ip_invalida_deja_el_error_y_no_avanza() {
        let mut p = PantallaEnviar { ip_texto: "192.168".into(), ..Default::default() };
        p.conectar_por_ip();
        assert_eq!(p.paso, Paso::Elegir);
        assert!(p.error_ip.is_some());
    }

    #[test]
    fn la_huella_corta_son_los_primeros_cuatro_grupos() {
        assert_eq!(huella_corta(HUELLA), "0072 4806 87EF 17FF");
    }
}
