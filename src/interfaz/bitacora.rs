// [Tsubaki-RKC9L9]

use super::{camelia, piezas, tema};
use chrono::Local;
use eframe::egui::{self, vec2, Color32, CornerRadius, RichText, Sense, Stroke};
use tsubakidrop::evento::Evento;

// [Tsubaki-8LNEWG]
#[derive(Clone, Debug, PartialEq)]
pub struct Linea {
    pub hora: String,
    pub origen: &'static str,
    pub clave: String,
    pub paso: String,
    pub detalle: String,
    pub ok: bool,
}

impl Linea {
    // [Tsubaki-4GFPC4]
    pub fn del_receptor(evento: &Evento) -> Self {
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

// [Tsubaki-WVFLG3]
#[derive(Default)]
pub struct PantallaBitacora {
    solo_fallos: bool,
}

// [Tsubaki-3LZ5H7]
pub fn filtrar(lineas: &[Linea], solo_fallos: bool) -> Vec<&Linea> {
    lineas.iter().filter(|l| !solo_fallos || !l.ok).collect()
}

// [Tsubaki-VXJD38]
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
                ui.separator();
            }
            fila(ui, linea);
        }
    });
}

// [Tsubaki-BFCVZY]
fn filtro(ui: &mut egui::Ui, texto: &str, elegido: bool) -> egui::Response {
    let boton = egui::Button::new(tema::fuerte(texto, 14.0).color(tema::TEXTO))
        .fill(if elegido { tema::ROJO } else { Color32::TRANSPARENT })
        .stroke(Stroke::new(1.0, if elegido { tema::ROJO } else { tema::BORDE }))
        .corner_radius(CornerRadius::same(255));
    ui.add(boton).on_hover_cursor(egui::CursorIcon::PointingHand)
}

// [Tsubaki-UEVWX2]
fn fila(ui: &mut egui::Ui, l: &Linea) {
    ui.horizontal(|ui| {
        let (marca, _) = ui.allocate_exact_size(vec2(3.0, 20.0), Sense::hover());
        if !l.ok {
            ui.painter().rect_filled(marca, CornerRadius::same(2), camelia::NARANJA);
        }
        celda(ui, 90.0, tema::mono(&l.hora, 12.5).color(tema::TEXTO_SUAVE));
        celda(ui, 90.0, tema::fuerte(l.origen, 14.0).color(tema::TEXTO));
        celda(ui, 30.0, tema::mono(&l.clave, 13.0).color(tema::DORADO));
        celda(ui, 170.0, tema::fuerte(&l.paso, 14.5).color(tema::TEXTO));
        let ancho = (ui.available_width() - 60.0).max(80.0);
        celda(ui, ancho, RichText::new(&l.detalle).size(13.5).color(tema::TEXTO_MEDIO));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let (texto, color) = if l.ok { ("listo", tema::ROSA) } else { ("falló", camelia::NARANJA) };
            ui.label(tema::fuerte(texto, 13.5).color(color));
        });
    });
}

// [Tsubaki-EP8QK5]
fn celda(ui: &mut egui::Ui, ancho: f32, texto: RichText) {
    ui.allocate_ui_with_layout(vec2(ancho, 20.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.set_width(ancho);
        ui.add(egui::Label::new(texto).truncate());
    });
}

#[cfg(test)]
#[path = "../pruebas/interfaz_bitacora.rs"]
mod pruebas;
