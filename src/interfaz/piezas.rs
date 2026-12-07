//! Piezas que se repiten en varias pantallas: el encabezado grande y las tarjetas.
//! Así las cuatro pantallas se ven iguales sin copiar el mismo código.

use super::tema; // `super` = el módulo de arriba (interfaz), de donde sacamos `tema`
use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Stroke};

/// Título grande en serif con una descripción corta debajo, como en el diseño.
pub fn encabezado(ui: &mut egui::Ui, titulo: &str, descripcion: &str) {
    ui.label(tema::titulo(titulo, 46.0)); // Título en Libre Caslon
    ui.add_space(2.0); // Un poco de aire entre título y descripción
    // `.wrap()` hace que la descripción baje de renglón en vez de salirse de la pantalla
    ui.add(egui::Label::new(RichText::new(descripcion).size(16.0).color(tema::TEXTO_MEDIO)).wrap());
    ui.add_space(18.0);
}

/// Dibuja una tarjeta (rectángulo redondeado con orilla) y pone adentro lo que mande
/// `contenido`.
///
/// `contenido` es un closure: un pedazo de código que se pasa como parámetro.
/// `impl FnOnce(&mut egui::Ui) -> R` significa "cualquier función que reciba un Ui
/// y regrese algo de tipo R". Se llama una sola vez (por eso FnOnce).
pub fn tarjeta<R>(ui: &mut egui::Ui, contenido: impl FnOnce(&mut egui::Ui) -> R) -> R {
    Frame::new()
        .fill(tema::TARJETA) // Color de la cara
        .stroke(Stroke::new(1.0, tema::BORDE)) // Orilla de 1 punto
        .corner_radius(CornerRadius::same(tema::RADIO_TARJETA)) // Esquinas redondeadas
        .inner_margin(Margin::same(18)) // Relleno interno
        .show(ui, |ui| {
            ui.set_width(ui.available_width()); // Que ocupe todo el ancho disponible
            contenido(ui) // Dibuja lo de adentro
        })
        .inner // `show` regresa una respuesta; `.inner` es lo que regresó el closure
}

/// Rótulo pequeño en mayúsculas encima de una sección ("HUELLA DE MI LLAVE PÚBLICA").
pub fn rotulo(ui: &mut egui::Ui, texto: &str) {
    // `to_uppercase` regresa un String nuevo con todo en mayúsculas
    ui.label(tema::fuerte(texto.to_uppercase(), 11.5).color(tema::TEXTO_SUAVE));
}

/// Pastilla con texto dorado sobre fondo oliva ("RSA 3072").
pub fn chip(ui: &mut egui::Ui, texto: &str) {
    Frame::new()
        .fill(tema::CHIP)
        .corner_radius(CornerRadius::same(255)) // Radio enorme = orillas completamente redondas
        .inner_margin(Margin::symmetric(11, 4))
        .show(ui, |ui| {
            ui.label(tema::fuerte(texto, 12.0).color(tema::DORADO));
        });
}

/// Botón secundario: solo contorno rosa y texto rosa, con orillas redondas ("Copiar huella").
/// Regresa la respuesta de egui para que quien lo use pregunte `.clicked()`.
pub fn boton_contorno(ui: &mut egui::Ui, texto: &str) -> egui::Response {
    ui.add(
        egui::Button::new(tema::fuerte(texto, 14.0).color(tema::ROSA))
            .fill(egui::Color32::TRANSPARENT) // Sin relleno: se ve el fondo de la tarjeta
            .stroke(Stroke::new(1.2, tema::ROSA))
            .corner_radius(CornerRadius::same(255)),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand) // Manita al pasar el mouse
}

/// Botón principal: relleno rojo y texto crema ("Cifrar y enviar"). Va uno por pantalla.
/// Si `activo` es false se ve apagado y no responde al clic.
pub fn boton_principal(ui: &mut egui::Ui, texto: &str, activo: bool) -> egui::Response {
    let boton = egui::Button::new(tema::fuerte(texto, 15.0).color(tema::TEXTO))
        .fill(tema::ROJO)
        .stroke(Stroke::NONE) // Sin orilla: el relleno basta
        .corner_radius(CornerRadius::same(255))
        .min_size(egui::vec2(180.0, 40.0)); // Más grande que los secundarios
    // `add_enabled` dibuja el botón apagado (más tenue y sin clic) cuando `activo` es false
    let resp = ui.add_enabled(activo, boton);
    if activo {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

/// Iconito de camelia: cinco pétalos rojos alrededor de un centro dorado.
/// `radio` es el tamaño total de la flor, en puntos.
pub fn flor(ui: &mut egui::Ui, radio: f32) {
    // Reservamos un cuadrito del tamaño de la flor; `Sense::hover()` = no se le da clic
    let (rect, _) = ui.allocate_exact_size(egui::vec2(radio * 2.0, radio * 2.0), egui::Sense::hover());
    pintar_flor(ui.painter(), rect.center(), radio);
}

/// Flor grande de la pantalla Enviando: los pétalos se van pintando de rojo según
/// `avance` (de 0 a 1); los que faltan se ven apagados.
pub fn flor_avance(ui: &mut egui::Ui, radio: f32, avance: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(radio * 2.0, radio * 2.0), egui::Sense::hover());
    let pintor = ui.painter();
    let centro = rect.center();
    // Cuántos pétalos completos (5 en total). `floor` redondea hacia abajo
    let llenos = (avance.clamp(0.0, 1.0) * 5.0).floor() as usize;
    for i in 0..5 {
        let angulo = i as f32 * std::f32::consts::TAU / 5.0 - std::f32::consts::FRAC_PI_2;
        let p = centro + egui::vec2(angulo.cos(), angulo.sin()) * radio * 0.58;
        let color = if i < llenos { tema::ROJO } else { tema::BORDE };
        pintor.circle_filled(p, radio * 0.42, color);
    }
    pintor.circle_filled(centro, radio * 0.22, tema::DORADO_CLARO);
}

/// Pinta la flor en un punto exacto, sin reservar espacio en la fila (la usa el radar,
/// que acomoda las flores a mano).
pub fn pintar_flor(pintor: &egui::Painter, centro: egui::Pos2, radio: f32) {
    // `0..5` = 0, 1, 2, 3, 4: un pétalo por vuelta
    for i in 0..5 {
        // Ángulo de cada pétalo: una vuelta completa (TAU = 2π) entre 5, empezando arriba
        let angulo = i as f32 * std::f32::consts::TAU / 5.0 - std::f32::consts::FRAC_PI_2;
        // Posición del pétalo: a poco más de media distancia del centro, en esa dirección.
        // Los pétalos se enciman solo un poco, así se notan las muescas entre ellos
        let p = centro + egui::vec2(angulo.cos(), angulo.sin()) * radio * 0.58;
        pintor.circle_filled(p, radio * 0.42, tema::ROJO);
    }
    pintor.circle_filled(centro, radio * 0.22, tema::DORADO_CLARO); // El centro
}
