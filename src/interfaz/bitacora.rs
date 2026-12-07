//! Pantalla Bitácora: cada paso de cada envío con la hora en que pasó y su resultado,
//! con un filtro para ver solo los fallos.
//!
//! Vive solo en memoria mientras la app está abierta: no se escribe en disco un registro
//! con nombres de archivos ni direcciones.

use super::{camelia, piezas, tema}; // El naranja del pétalo marchito, piezas compartidas y colores
use chrono::Local; // La hora de esta computadora
use eframe::egui::{self, vec2, Color32, CornerRadius, RichText, Sense, Stroke};
use tsubakidrop::evento::Evento; // Un paso de las validaciones

/// Una fila de la bitácora.
#[derive(Clone, Debug, PartialEq)] // Se copia, se imprime y se compara en las pruebas
pub struct Linea {
    pub hora: String, // "18:44:30"
    pub origen: &'static str, // Quién hizo el paso; por ahora siempre "Receptor"
    pub clave: String, // "9", "A"… o "—" si falló antes de los pasos (el formato)
    pub paso: String, // "Blake2"
    pub detalle: String, // Lo que reportó el paso
    pub ok: bool, // Si pasó
}

impl Linea {
    /// Una fila con un paso del receptor, con la hora de este momento.
    pub fn del_receptor(evento: &Evento) -> Self {
        // split_once corta en el primer espacio: "9 Blake2" → ("9", "Blake2"). "Formato" no tiene espacio
        let (clave, paso) = evento.paso.split_once(' ').unwrap_or(("—", &evento.paso));
        Self {
            hora: Local::now().format("%H:%M:%S").to_string(),
            origen: "Receptor",
            clave: clave.to_string(),
            paso: paso.to_string(),
            detalle: evento.detalle.clone(),
            ok: evento.ok,
        }
    }
}

/// Lo que la pantalla Bitácora recuerda entre un cuadro y el siguiente.
#[derive(Default)] // Arranca con solo_fallos en false: se ve todo
pub struct PantallaBitacora {
    solo_fallos: bool, // El filtro elegido
}

/// Las filas que se ven con el filtro elegido, en el orden en que pasaron.
pub fn filtrar(lineas: &[Linea], solo_fallos: bool) -> Vec<&Linea> {
    lineas.iter().filter(|l| !solo_fallos || !l.ok).collect()
}

/// Dibuja la pantalla con las filas que anotó la pantalla Recibir.
pub fn mostrar(ui: &mut egui::Ui, pantalla: &mut PantallaBitacora, lineas: &[Linea]) {
    piezas::encabezado(ui, "Bitácora", "Cada paso de cada envío, con su resultado.");
    ui.horizontal(|ui| {
        if filtro(ui, "Todo", !pantalla.solo_fallos).clicked() {
            pantalla.solo_fallos = false;
        }
        if filtro(ui, "Solo fallos", pantalla.solo_fallos).clicked() {
            pantalla.solo_fallos = true;
        }
    });
    ui.add_space(12.0);

    let visibles = filtrar(lineas, pantalla.solo_fallos);
    piezas::tarjeta(ui, |ui| {
        // Vacía: en vez de dejar el hueco, se explica qué va a aparecer
        if visibles.is_empty() {
            let texto = if pantalla.solo_fallos {
                "Ningún envío ha fallado."
            } else {
                "Todavía no llega ningún envío. Aquí aparecerá cada paso de las validaciones."
            };
            ui.label(RichText::new(texto).color(tema::TEXTO_SUAVE));
            return;
        }
        for (i, linea) in visibles.iter().enumerate() {
            if i > 0 {
                ui.separator(); // Línea entre fila y fila
            }
            fila(ui, linea);
        }
    });
}

// Botón de filtro: relleno rojo el elegido, solo orilla el otro
fn filtro(ui: &mut egui::Ui, texto: &str, elegido: bool) -> egui::Response {
    let boton = egui::Button::new(tema::fuerte(texto, 14.0).color(tema::TEXTO))
        .fill(if elegido { tema::ROJO } else { Color32::TRANSPARENT })
        .stroke(Stroke::new(1.0, if elegido { tema::ROJO } else { tema::BORDE }))
        .corner_radius(CornerRadius::same(255)); // Orillas completamente redondas
    ui.add(boton).on_hover_cursor(egui::CursorIcon::PointingHand)
}

// Una fila: marca de fallo, hora, origen, clave, paso, detalle y resultado
fn fila(ui: &mut egui::Ui, l: &Linea) {
    ui.horizontal(|ui| {
        // La marca naranja a la izquierda solo en los fallos, para encontrarlos de un vistazo
        let (marca, _) = ui.allocate_exact_size(vec2(3.0, 20.0), Sense::hover());
        if !l.ok {
            ui.painter().rect_filled(marca, CornerRadius::same(2), camelia::NARANJA);
        }
        celda(ui, 90.0, tema::mono(&l.hora, 12.5).color(tema::TEXTO_SUAVE));
        celda(ui, 90.0, tema::fuerte(l.origen, 14.0).color(tema::TEXTO));
        celda(ui, 30.0, tema::mono(&l.clave, 13.0).color(tema::DORADO));
        celda(ui, 170.0, tema::fuerte(&l.paso, 14.5).color(tema::TEXTO));
        let ancho = (ui.available_width() - 60.0).max(80.0); // Lo que sobra, menos el lugar del resultado
        celda(ui, ancho, RichText::new(&l.detalle).size(13.5).color(tema::TEXTO_MEDIO));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let (texto, color) = if l.ok { ("listo", tema::ROSA) } else { ("falló", camelia::NARANJA) };
            ui.label(tema::fuerte(texto, 13.5).color(color));
        });
    });
}

// Un texto en un espacio de ancho fijo, pegado a la izquierda; si no cabe, se corta con "…"
fn celda(ui: &mut egui::Ui, ancho: f32, texto: RichText) {
    ui.allocate_ui_with_layout(vec2(ancho, 20.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.set_width(ancho); // Ocupa el ancho completo aunque el texto sea corto: así se alinean las columnas
        ui.add(egui::Label::new(texto).truncate());
    });
}

#[cfg(test)] // Las pruebas solo se compilan al correr cargo test
#[path = "../pruebas/interfaz_bitacora.rs"] // Viven en src/pruebas, como las demás
mod pruebas;
