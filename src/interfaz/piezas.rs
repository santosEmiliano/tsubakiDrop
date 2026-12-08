// [Tsubaki-5GXNLH]

use super::tema;
use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Stroke};

// [Tsubaki-8TRMMF]
pub fn encabezado(ui: &mut egui::Ui, titulo: &str, descripcion: &str) {
    ui.label(tema::titulo(titulo, 46.0));
    ui.add_space(2.0);
    ui.add(egui::Label::new(RichText::new(descripcion).size(16.0).color(tema::TEXTO_MEDIO)).wrap());
    ui.add_space(18.0);
}

// [Tsubaki-3BG8DK]
pub fn tarjeta<R>(ui: &mut egui::Ui, contenido: impl FnOnce(&mut egui::Ui) -> R) -> R {
    Frame::new()
        .fill(tema::TARJETA)
        .stroke(Stroke::new(1.0, tema::BORDE))
        .corner_radius(CornerRadius::same(tema::RADIO_TARJETA))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            contenido(ui)
        })
        .inner
}

// [Tsubaki-LW96PN]
pub fn rotulo(ui: &mut egui::Ui, texto: &str) {
    ui.label(tema::fuerte(texto.to_uppercase(), 11.5).color(tema::TEXTO_SUAVE));
}

// [Tsubaki-ZHRWUC]
pub fn chip(ui: &mut egui::Ui, texto: &str) {
    Frame::new()
        .fill(tema::CHIP)
        .corner_radius(CornerRadius::same(255))
        .inner_margin(Margin::symmetric(11, 4))
        .show(ui, |ui| {
            ui.label(tema::fuerte(texto, 12.0).color(tema::DORADO));
        });
}

// [Tsubaki-KWDSYD]
pub fn boton_contorno(ui: &mut egui::Ui, texto: &str) -> egui::Response {
    ui.add(
        egui::Button::new(tema::fuerte(texto, 14.0).color(tema::ROSA))
            .fill(egui::Color32::TRANSPARENT)
            .stroke(Stroke::new(1.2, tema::ROSA))
            .corner_radius(CornerRadius::same(255)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
}

// [Tsubaki-4PKSTC]
pub fn boton_principal(ui: &mut egui::Ui, texto: &str, activo: bool) -> egui::Response {
    let boton = egui::Button::new(tema::fuerte(texto, 15.0).color(tema::TEXTO))
        .fill(tema::ROJO)
        .stroke(Stroke::NONE)
        .corner_radius(CornerRadius::same(255))
        .min_size(egui::vec2(180.0, 40.0));
    let resp = ui.add_enabled(activo, boton);
    if activo {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

// [Tsubaki-XFSMSL]
pub fn flor(ui: &mut egui::Ui, radio: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(radio * 2.0, radio * 2.0), egui::Sense::hover());
    pintar_flor(ui.painter(), rect.center(), radio);
}

// [Tsubaki-FAWFB3]
pub fn flor_avance(ui: &mut egui::Ui, radio: f32, avance: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(radio * 2.0, radio * 2.0), egui::Sense::hover());
    let pintor = ui.painter();
    let centro = rect.center();
    let llenos = (avance.clamp(0.0, 1.0) * 5.0).floor() as usize;
    for i in 0..5 {
        let angulo = i as f32 * std::f32::consts::TAU / 5.0 - std::f32::consts::FRAC_PI_2;
        let p = centro + egui::vec2(angulo.cos(), angulo.sin()) * radio * 0.58;
        let color = if i < llenos { tema::ROJO } else { tema::BORDE };
        pintor.circle_filled(p, radio * 0.42, color);
    }
    pintor.circle_filled(centro, radio * 0.22, tema::DORADO_CLARO);
}

// [Tsubaki-NQN7KY]
pub fn pintar_flor(pintor: &egui::Painter, centro: egui::Pos2, radio: f32) {
    for i in 0..5 {
        let angulo = i as f32 * std::f32::consts::TAU / 5.0 - std::f32::consts::FRAC_PI_2;
        let p = centro + egui::vec2(angulo.cos(), angulo.sin()) * radio * 0.58;
        pintor.circle_filled(p, radio * 0.42, tema::ROJO);
    }
    pintor.circle_filled(centro, radio * 0.22, tema::DORADO_CLARO);
}
