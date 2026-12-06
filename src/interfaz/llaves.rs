//! Pantalla Llaves: la identidad de este equipo (la huella de su llave pública).

use super::identidad::EstadoIdentidad;
use super::{piezas, tema};
use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Stroke};
use tsubakidrop::cripto::rsa_llaves;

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
        // Ya hay llave: la huella en cajas, los chips y la nota
        // `huella, ..` = de los campos solo nos interesa `huella`; `..` ignora el resto
        EstadoIdentidad::Lista { huella, .. } => tarjeta_huella(ui, huella),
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

/// Contenido de la tarjeta cuando la llave ya está lista.
fn tarjeta_huella(ui: &mut egui::Ui, huella: &str) {
    piezas::rotulo(ui, "Huella de mi llave pública");
    ui.add_space(2.0);

    // Las 8 cajas en fila. `horizontal_wrapped` las baja de renglón si la ventana es angosta
    ui.horizontal_wrapped(|ui| {
        for grupo in grupos_huella(huella) {
            Frame::new()
                .fill(tema::HUNDIDO) // Caja hundida, más oscura que la tarjeta
                .stroke(Stroke::new(1.0, tema::BORDE_HUNDIDO))
                .corner_radius(CornerRadius::same(tema::RADIO_CAJA))
                .inner_margin(Margin::symmetric(10, 7)) // 10 a los lados, 7 arriba y abajo
                .show(ui, |ui| {
                    ui.label(tema::mono(grupo, 20.0).color(tema::TEXTO));
                });
        }
    });
    ui.add_space(8.0);

    // Los tres chips de algoritmos en otra fila
    ui.horizontal(|ui| {
        // `&chips()` = recorremos el arreglo prestado, sin moverlo
        for texto in &chips() {
            piezas::chip(ui, texto);
        }
    });
    ui.add_space(8.0);

    ui.label(
        RichText::new("La llave privada vive solo en este equipo. Nunca se comparte ni se envía.")
            .size(13.5)
            .color(tema::TEXTO_MEDIO),
    );
}

/// Parte la huella ("0359 3F8A ...") en sus grupos de 4, uno por caja.
// El `&str` que regresa vive lo mismo que `huella`: son pedazos del mismo texto, sin copiarlo
pub fn grupos_huella(huella: &str) -> Vec<&str> {
    // `split_whitespace` corta en cada espacio y se salta los espacios repetidos,
    // así nunca salen grupos vacíos. `collect` junta los pedazos en un Vec
    huella.split_whitespace().collect()
}

/// Texto de los chips con los algoritmos de la identidad.
pub fn chips() -> [String; 3] {
    [
        // El tamaño sale de la constante de la librería, no está escrito a mano
        format!("RSA {}", rsa_llaves::BITS),
        "OAEP-SHA256".to_string(), // Con esto se cifra la llave de Camellia
        "PSS-SHA256".to_string(),  // Con esto se firma el paquete
    ]
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use tsubakidrop::cripto::rsa_llaves;

    #[test]
    fn la_huella_se_parte_en_ocho_grupos_de_cuatro() {
        let grupos = grupos_huella("0359 3F8A E38E 277E 0D02 960C B1FF 1DEA");
        assert_eq!(grupos, ["0359", "3F8A", "E38E", "277E", "0D02", "960C", "B1FF", "1DEA"]);
    }

    #[test]
    fn espacios_de_mas_no_crean_cajas_vacias() {
        assert_eq!(grupos_huella("  AB12   CD34 "), ["AB12", "CD34"]);
    }

    #[test]
    fn el_chip_de_rsa_usa_el_tamano_real_de_la_llave() {
        // Si algún día cambian BITS en la librería, el chip cambia solo
        assert_eq!(chips()[0], format!("RSA {}", rsa_llaves::BITS));
        assert_eq!(chips()[1..], ["OAEP-SHA256".to_string(), "PSS-SHA256".to_string()]);
    }
}
