//! Pantalla Llaves: la identidad de este equipo (la huella de su llave pública).

use super::identidad::EstadoIdentidad;
use super::{piezas, tema};
use eframe::egui::{self, RichText};

/// Dibuja la pantalla según en qué va la carga de las llaves.
pub fn mostrar(ui: &mut egui::Ui, estado: &EstadoIdentidad) {
    piezas::encabezado(ui, "Llaves", "Tu identidad en la red y los equipos en los que confías.");
    piezas::tarjeta(ui, |ui| match estado {
        // Mientras el hilo trabaja: ruedita girando y un texto
        EstadoIdentidad::Cargando => {
            ui.horizontal(|ui| {
                ui.spinner(); // Ruedita animada de egui
                ui.label(RichText::new("Preparando tu llave RSA 3072…").color(tema::TEXTO_MEDIO));
            });
        }
        // Ya hay llave: por ahora la huella como texto (el diseño con cajas va en el siguiente commit)
        // `huella, ..` = de los campos solo nos interesa `huella`; `..` ignora el resto
        EstadoIdentidad::Lista { huella, .. } => {
            ui.label(RichText::new(huella).monospace().size(18.0));
        }
        // Falló: el mensaje en rosa y qué puede hacer la persona
        EstadoIdentidad::Error(mensaje) => {
            ui.label(RichText::new(format!("No se pudieron cargar tus llaves: {mensaje}")).color(tema::ROSA));
            ui.label(
                RichText::new("Revisa la carpeta «llaves». Si la llave privada está dañada no se reemplaza sola.")
                    .color(tema::TEXTO_SUAVE),
            );
        }
    });
}
