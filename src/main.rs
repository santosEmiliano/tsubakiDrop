// [Tsubaki-XST94Y]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod interfaz;

use eframe::egui;

// [Tsubaki-2EQEPL]
fn main() -> eframe::Result {
    let opciones = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 760.0])
            .with_min_inner_size([960.0, 640.0])
            .with_title("tsubakiDrop"),
        ..Default::default()
    };
    eframe::run_native(
        "tsubakiDrop",
        opciones,
        Box::new(|cc| Ok(Box::new(interfaz::App::nueva(cc)))),
    )
}
