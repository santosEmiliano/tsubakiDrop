//! Pantalla Llaves: la identidad de este equipo (la huella de su llave pública).

use super::confianza::Confiable; // Un emisor aprobado (la lista la lleva el hilo del receptor)
use super::identidad::EstadoIdentidad;
use super::{piezas, tema};
use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Stroke};
use tsubakidrop::cripto::rsa_llaves;
use tsubakidrop::red::descubrimiento::Vecino; // Equipos que se anuncian: de ahí sale el nombre

/// Lo que la pantalla Llaves recuerda entre un cuadro y el siguiente.
// `Default` crea el valor inicial con todo vacío (aquí, `copiada_en: None`)
#[derive(Default)]
pub struct PantallaLlaves {
    copiada_en: Option<f64>, // Segundo en que se dio clic en "Copiar huella", si se dio
}

/// Dibuja la pantalla según en qué va la carga de las llaves.
/// `confianza` son los emisores aprobados y `cercanos` los equipos que se anuncian ahora.
/// Regresa la huella del equipo al que le dieron «Quitar», si se lo dieron en este cuadro.
pub fn mostrar(
    ui: &mut egui::Ui,
    estado: &EstadoIdentidad,
    pantalla: &mut PantallaLlaves,
    confianza: &[Confiable],
    cercanos: &[Vecino],
) -> Option<String> {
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
        EstadoIdentidad::Lista { huella, .. } => tarjeta_huella(ui, huella, pantalla),
        // Falló: el mensaje en rosa y qué puede hacer la persona
        EstadoIdentidad::Error(mensaje) => {
            ui.label(RichText::new(format!("No se pudieron cargar tus llaves: {mensaje}")).color(tema::ROSA));
            ui.label(
                RichText::new("Revisa la carpeta «llaves». Si la llave privada está dañada no se reemplaza sola.")
                    .color(tema::TEXTO_SUAVE),
            );
        }
    });
    ui.add_space(14.0);
    tarjeta_confianza(ui, confianza, cercanos)
}

/// Segunda tarjeta: los emisores en los que se confía, cada uno con su botón Quitar.
/// Solo dice cuál se quiere quitar; quitarlo de verdad le toca al hilo del receptor.
fn tarjeta_confianza(ui: &mut egui::Ui, lista: &[Confiable], cercanos: &[Vecino]) -> Option<String> {
    let mut por_quitar: Option<String> = None;
    piezas::tarjeta(ui, |ui| {
        ui.label(tema::titulo("Equipos de confianza", 22.0));
        ui.separator(); // Línea delgada debajo del título

        ui.label(
            RichText::new("Los equipos que pueden enviarte archivos con el modo defensa encendido.")
                .size(13.5)
                .color(tema::TEXTO_MEDIO),
        );
        ui.add_space(4.0);

        // Lista vacía: en vez de dejar el hueco, se explica cómo se llena
        if lista.is_empty() {
            ui.label(
                RichText::new(
                    "Todavía no apruebas ningún equipo. Aparecerán aquí cuando aceptes un registro o un                      emparejamiento en Recibir.",
                )
                .color(tema::TEXTO_SUAVE),
            );
            return; // Ya no hay nada más que dibujar
        }

        // `.iter().enumerate()` da cada equipo junto con su posición (0, 1, 2...)
        for (i, equipo) in lista.iter().enumerate() {
            if i > 0 {
                ui.separator(); // Línea entre fila y fila, no antes de la primera
            }
            ui.horizontal(|ui| {
                piezas::flor(ui, 14.0); // Iconito de camelia
                // Nombre arriba y huella abajo, en una columna
                ui.vertical(|ui| {
                    ui.label(tema::fuerte(nombre_equipo(&equipo.huella, cercanos), 15.0));
                    ui.label(tema::mono(&equipo.huella, 12.0).color(tema::TEXTO_SUAVE));
                    ui.label(RichText::new(&equipo.origen).size(13.0).color(tema::TEXTO_SUAVE));
                });
                // Botón y fecha pegados a la derecha
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if piezas::boton_contorno(ui, "Quitar").clicked() {
                        por_quitar = Some(equipo.huella.clone());
                    }
                    ui.label(
                        RichText::new(format!("Aprobado {}", equipo.aprobado)).size(13.0).color(tema::TEXTO_SUAVE),
                    );
                });
            });
        }
    });
    por_quitar
}

/// Nombre con el que se ve un emisor aprobado. La lista solo guarda su llave: El nombre se toma
/// del equipo que se anuncia con esa misma huella (cada app usa una sola llave para enviar y recibir).
pub fn nombre_equipo<'a>(huella: &str, cercanos: &'a [Vecino]) -> &'a str {
    // `find` da el primero que cumple; `map_or` saca su nombre, o un texto fijo si no hay
    cercanos.iter().find(|v| v.anuncio.huella == huella).map_or("Equipo fuera de la red", |v| v.anuncio.nombre.as_str())
}

/// Contenido de la tarjeta cuando la llave ya está lista.
fn tarjeta_huella(ui: &mut egui::Ui, huella: &str, pantalla: &mut PantallaLlaves) {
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

    // Los tres chips de algoritmos en otra fila, y el botón de copiar pegado a la derecha
    ui.horizontal(|ui| {
        // `&chips()` = recorremos el arreglo prestado, sin moverlo
        for texto in &chips() {
            piezas::chip(ui, texto);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // Hora actual de egui, en segundos desde que se abrió la ventana
            let ahora = ui.input(|i| i.time);
            if piezas::boton_contorno(ui, texto_copiar(pantalla.copiada_en, ahora)).clicked() {
                ui.ctx().copy_text(huella.to_string()); // Lo pone en el portapapeles de Windows
                pantalla.copiada_en = Some(ahora); // Recordamos cuándo, para mostrar "Copiada"
            }
            // Si dice "Copiada", pedimos un redibujo para cuando se cumplan los 2 s.
            // Sin esto el texto se quedaría así hasta que alguien mueva el mouse
            if let Some(t) = pantalla.copiada_en {
                let faltan = t + SEGUNDOS_COPIADA - ahora;
                if faltan > 0.0 {
                    ui.ctx().request_repaint_after(std::time::Duration::from_secs_f64(faltan));
                }
            }
        });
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

/// Cuántos segundos dice "Copiada" el botón después del clic.
pub const SEGUNDOS_COPIADA: f64 = 2.0;

/// Texto del botón según cuándo se copió por última vez (`None` = nunca) y la hora actual.
pub fn texto_copiar(copiada_en: Option<f64>, ahora: f64) -> &'static str {
    // `match` sobre el Option: si hay hora (`Some(t)`) y no han pasado los 2 s, "Copiada".
    // `if` después del patrón se llama "guarda": el caso solo aplica si se cumple
    match copiada_en {
        Some(t) if ahora - t < SEGUNDOS_COPIADA => "Copiada",
        _ => "Copiar huella", // `_` = cualquier otro caso (None, o ya pasó el tiempo)
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use tsubakidrop::cripto::rsa_llaves;
    use tsubakidrop::red::descubrimiento::{Anuncio, APP};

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
    fn el_boton_dice_copiada_solo_durante_dos_segundos() {
        assert_eq!(texto_copiar(None, 100.0), "Copiar huella"); // Nunca se ha copiado
        assert_eq!(texto_copiar(Some(100.0), 100.0), "Copiada"); // Justo al dar clic
        assert_eq!(texto_copiar(Some(100.0), 101.9), "Copiada"); // Antes de los 2 s
        assert_eq!(texto_copiar(Some(100.0), 102.0), "Copiar huella"); // Ya pasaron
    }

    /// Un equipo que se anuncia en la red con ese nombre y huella.
    fn vecino(nombre: &str, huella: &str) -> Vecino {
        let anuncio = Anuncio { app: APP.into(), nombre: nombre.into(), puerto: 7878, huella: huella.into() };
        Vecino { ip: std::net::Ipv4Addr::new(10, 0, 0, 2), anuncio, visto: std::time::Instant::now() }
    }

    #[test]
    fn el_nombre_sale_del_equipo_que_se_anuncia_con_esa_huella() {
        let cercanos = [vecino("PC sala", "BBBB"), vecino("MacBook Air", "AAAA")];
        assert_eq!(nombre_equipo("AAAA", &cercanos), "MacBook Air");
    }

    #[test]
    fn si_no_se_anuncia_se_dice_que_no_esta_en_la_red() {
        assert_eq!(nombre_equipo("AAAA", &[vecino("PC sala", "BBBB")]), "Equipo fuera de la red");
        assert_eq!(nombre_equipo("AAAA", &[]), "Equipo fuera de la red");
    }

    #[test]
    fn el_chip_de_rsa_usa_el_tamano_real_de_la_llave() {
        // Si algún día cambian BITS en la librería, el chip cambia solo
        assert_eq!(chips()[0], format!("RSA {}", rsa_llaves::BITS));
        assert_eq!(chips()[1..], ["OAEP-SHA256".to_string(), "PSS-SHA256".to_string()]);
    }
}
