// En modo release no se abre la consola negra junto a la ventana (solo en Windows).
// `cfg_attr(condición, atributo)` aplica el atributo solo si se cumple la condición
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Programa de tsubakiDrop: abre la ventana. Todo lo demás vive en la librería.

mod interfaz; // La carpeta src/interfaz: ventana, pantallas, tema

use eframe::egui;

/// Punto de entrada. `eframe::Result` es un Result: Ok(()) si la ventana se cerró bien.
fn main() -> eframe::Result {
    // Opciones de la ventana: tamaño inicial, tamaño mínimo y título
    let opciones = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([960.0, 640.0])
            .with_title("tsubakiDrop"),
        // `..Default::default()` = "lo demás, con sus valores de fábrica"
        ..Default::default()
    };
    // Abre la ventana y se queda aquí hasta que la cierran.
    // El tercer parámetro es una función que crea la App cuando la ventana ya existe
    eframe::run_native(
        "tsubakiDrop",
        opciones,
        Box::new(|cc| Ok(Box::new(interfaz::App::nueva(cc)))),
    )
}
