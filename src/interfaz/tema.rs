//! Colores, fuentes y estilo de la ventana.
//!
//! Los colores se midieron pixel por pixel en las capturas del diseño final
//! (el prototipo en HTML que revisamos en Opera): verde muy oscuro de fondo,
//! rojo de camelia (tsubaki = camelia en japonés), dorado del centro de la flor
//! y rosa para los enlaces y botones secundarios.

// La paleta está completa desde el principio aunque cada pantalla use solo
// algunos colores; sin esto Rust avisa por cada color que todavía no se usa
#![allow(dead_code)]

// `use` trae nombres de otros módulos para no escribir la ruta completa cada vez
use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, RichText, Stroke,
    TextStyle,
};
// Arc = "contador de referencias compartido entre hilos". egui guarda cada fuente así
// para poder compartirla sin copiar los bytes
use std::sync::Arc;

// ── Fondos ──
// `pub const` = constante pública: se puede usar desde otros archivos con `tema::FONDO`
// Color32::from_rgb(rojo, verde, azul) recibe cada canal de 0 a 255 (aquí en hexadecimal)
pub const FONDO: Color32 = Color32::from_rgb(0x16, 0x23, 0x1d); // Fondo de toda la ventana
pub const TARJETA: Color32 = Color32::from_rgb(0x1d, 0x2e, 0x26); // Cara de las tarjetas
pub const BORDE: Color32 = Color32::from_rgb(0x29, 0x3e, 0x34); // Orilla de las tarjetas
pub const HUNDIDO: Color32 = Color32::from_rgb(0x12, 0x20, 0x19); // Cajas de texto y de la huella
pub const BORDE_HUNDIDO: Color32 = Color32::from_rgb(0x1f, 0x33, 0x2a); // Orilla de esas cajas
pub const REJILLA: Color32 = Color32::from_rgb(0x30, 0x48, 0x3c); // Líneas tenues (barra vacía, radar)

// ── Texto ──
pub const TEXTO: Color32 = Color32::from_rgb(0xef, 0xeb, 0xe1); // Crema: títulos y texto principal
pub const TEXTO_MEDIO: Color32 = Color32::from_rgb(0xc9, 0xcf, 0xc3); // Descripciones
pub const TEXTO_SUAVE: Color32 = Color32::from_rgb(0x8c, 0x9e, 0x94); // Rótulos y datos secundarios

// ── Acentos ──
pub const ROJO: Color32 = Color32::from_rgb(0xb5, 0x30, 0x3f); // Pétalos y botón principal
pub const ROJO_OSCURO: Color32 = Color32::from_rgb(0x9b, 0x24, 0x33); // Pétalos en sombra, botón al pasar el mouse
pub const ROSA: Color32 = Color32::from_rgb(0xe8, 0x66, 0x7a); // Enlaces, punto de la pestaña activa
pub const DORADO: Color32 = Color32::from_rgb(0xe2, 0xb5, 0x4d); // Texto de los chips
pub const DORADO_CLARO: Color32 = Color32::from_rgb(0xf1, 0xd5, 0x8a); // Centro de la flor
pub const CHIP: Color32 = Color32::from_rgb(0x3b, 0x43, 0x2e); // Fondo de los chips ("RSA 3072")

// Radio de las esquinas redondeadas (en puntos de pantalla)
pub const RADIO_TARJETA: u8 = 12;
pub const RADIO_CAJA: u8 = 8;

// Nombres de las familias de fuente extra. egui trae dos familias de fábrica
// (Proportional y Monospace); estas dos las agregamos nosotros
pub const FAMILIA_TITULO: &str = "titulo"; // Libre Caslon Text, la serif de los títulos
pub const FAMILIA_FUERTE: &str = "fuerte"; // Figtree SemiBold, para nombres y botones

/// Arma la lista de fuentes que usa la ventana.
///
/// Las fuentes van incluidas dentro del .exe con `include_bytes!`, así se ven igual
/// en cualquier computadora aunque no las tenga instaladas. Las tres tienen licencia
/// OFL (libre), que viene junto a ellas en `assets/fonts`.
pub fn fuentes() -> FontDefinitions {
    // Empezamos con las fuentes de fábrica de egui: si a la nuestra le falta un
    // carácter (un emoji, por ejemplo), egui lo busca en las siguientes de la lista
    let mut f = FontDefinitions::default(); // `mut` porque la vamos a modificar

    // `include_bytes!` es una macro: al compilar, mete el archivo completo dentro del
    // programa como una lista de bytes (&'static [u8], que vive todo el programa)
    f.font_data.insert(
        "caslon".into(), // Nombre interno con el que nos referimos a esta fuente
        Arc::new(FontData::from_static(include_bytes!(
            "../../assets/fonts/LibreCaslonText-Regular.ttf"
        ))),
    );
    f.font_data.insert(
        "figtree".into(),
        Arc::new(FontData::from_static(include_bytes!("../../assets/fonts/Figtree-Regular.ttf"))),
    );
    f.font_data.insert(
        "figtree-fuerte".into(),
        Arc::new(FontData::from_static(include_bytes!("../../assets/fonts/Figtree-SemiBold.ttf"))),
    );
    f.font_data.insert(
        "plex-mono".into(),
        Arc::new(FontData::from_static(include_bytes!("../../assets/fonts/IBMPlexMono-Regular.ttf"))),
    );

    // Texto normal: Figtree primero (posición 0 = la que se intenta antes que las demás)
    // `entry(..).or_default()` = "dame la lista de esta familia, o créala vacía si no existe"
    f.families.entry(FontFamily::Proportional).or_default().insert(0, "figtree".into());
    // Texto de ancho fijo (huellas, IPs): IBM Plex Mono
    f.families.entry(FontFamily::Monospace).or_default().insert(0, "plex-mono".into());

    // Copia de la lista normal, para usarla de respaldo en las familias nuevas
    // `.clone()` hace una copia independiente; sin él moveríamos la lista original
    let respaldo = f.families[&FontFamily::Proportional].clone();

    // Familia de títulos: Caslon, y si falta un carácter, las de texto normal
    let mut titulo = vec!["caslon".to_string()]; // vec![] crea un vector con esos elementos
    titulo.extend(respaldo.iter().cloned()); // Le pega al final una copia de cada fuente de respaldo
    f.families.insert(FontFamily::Name(FAMILIA_TITULO.into()), titulo);

    // Familia fuerte: Figtree SemiBold y luego el respaldo
    let mut fuerte = vec!["figtree-fuerte".to_string()];
    fuerte.extend(respaldo); // Aquí sí movemos `respaldo`, ya no lo vamos a usar
    f.families.insert(FontFamily::Name(FAMILIA_FUERTE.into()), fuerte);

    f // Sin `;` al final: esta expresión es lo que regresa la función
}

/// Texto con la letra de los títulos (Libre Caslon) en el tamaño dado.
pub fn titulo(texto: impl Into<String>, tam: f32) -> RichText {
    // `impl Into<String>` acepta &str o String, lo que sea que se pueda convertir
    RichText::new(texto).family(FontFamily::Name(FAMILIA_TITULO.into())).size(tam).color(TEXTO)
}

/// Texto en Figtree SemiBold, para nombres de equipos y rótulos fuertes.
pub fn fuerte(texto: impl Into<String>, tam: f32) -> RichText {
    RichText::new(texto).family(FontFamily::Name(FAMILIA_FUERTE.into())).size(tam)
}

/// Texto de ancho fijo (huellas, direcciones IP).
pub fn mono(texto: impl Into<String>, tam: f32) -> RichText {
    RichText::new(texto).family(FontFamily::Monospace).size(tam)
}

/// Instala las fuentes y el estilo oscuro en la ventana. Se llama una sola vez al arrancar.
pub fn aplicar(ctx: &egui::Context) {
    ctx.set_fonts(fuentes()); // Le pasamos la lista de fuentes que armamos arriba

    // Partimos del tema oscuro de egui y cambiamos solo lo que el diseño pide
    let mut v = egui::Visuals::dark();
    v.panel_fill = FONDO; // Fondo de los paneles
    v.window_fill = TARJETA; // Fondo de ventanas flotantes (menús, avisos)
    v.extreme_bg_color = HUNDIDO; // Fondo de las cajas de texto
    v.faint_bg_color = TARJETA; // Filas alternas de tablas
    v.override_text_color = Some(TEXTO); // `Some(..)`: sí hay color forzado (Option con valor)
    v.hyperlink_color = ROSA;
    v.selection.bg_fill = ROJO_OSCURO; // Texto seleccionado con el mouse
    v.selection.stroke = Stroke::new(1.0, TEXTO);
    v.text_cursor.stroke = Stroke::new(2.0, ROSA); // Cursor parpadeante al escribir
    v.window_corner_radius = CornerRadius::same(RADIO_TARJETA);
    v.window_stroke = Stroke::new(1.0, BORDE);

    // `widgets` tiene un estilo por estado: inactivo, al pasar el mouse, presionado...
    // Con `for` recorremos los tres de una vez. `&mut` = referencia que permite modificar
    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active] {
        w.corner_radius = CornerRadius::same(RADIO_CAJA);
        w.bg_stroke = Stroke::new(1.0, BORDE_HUNDIDO); // Orilla de botones y cajas
    }
    v.widgets.inactive.weak_bg_fill = TARJETA; // Fondo de botón normal
    v.widgets.hovered.weak_bg_fill = BORDE; // Fondo al pasar el mouse
    v.widgets.active.weak_bg_fill = BORDE_HUNDIDO; // Fondo al presionar
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, ROSA); // Orilla rosa al pasar el mouse
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDE); // Líneas separadoras
    ctx.set_visuals(v); // Se lo damos a egui

    // Tamaños de letra de cada estilo de texto, y espacios entre elementos
    // `all_styles_mut` recibe una función (closure) que modifica el estilo
    ctx.all_styles_mut(|estilo| {
        estilo.text_styles = [
            (TextStyle::Heading, FontId::new(44.0, FontFamily::Name(FAMILIA_TITULO.into()))),
            (TextStyle::Body, FontId::new(15.0, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(15.0, FontFamily::Name(FAMILIA_FUERTE.into()))),
            (TextStyle::Small, FontId::new(12.5, FontFamily::Proportional)),
            (TextStyle::Monospace, FontId::new(13.0, FontFamily::Monospace)),
        ]
        .into(); // Convierte la lista de pares en el mapa que egui espera
        estilo.spacing.item_spacing = egui::vec2(10.0, 10.0); // Separación entre elementos
        estilo.spacing.button_padding = egui::vec2(18.0, 9.0); // Relleno dentro de los botones
    });
}

// `#[cfg(test)]` = este bloque solo se compila al correr `cargo test`
#[cfg(test)]
mod pruebas {
    use super::*; // Trae todo lo del archivo de arriba

    #[test]
    fn las_cuatro_fuentes_quedan_registradas() {
        let f = fuentes();
        // Cada fuente que cargamos debe estar en la tabla de datos
        for nombre in ["caslon", "figtree", "figtree-fuerte", "plex-mono"] {
            assert!(f.font_data.contains_key(nombre), "falta la fuente {nombre}");
        }
    }

    #[test]
    fn cada_familia_empieza_con_su_fuente_y_tiene_respaldo() {
        let f = fuentes();
        // (familia, la fuente que debe ir primero)
        let casos = [
            (FontFamily::Proportional, "figtree"),
            (FontFamily::Monospace, "plex-mono"),
            (FontFamily::Name(FAMILIA_TITULO.into()), "caslon"),
            (FontFamily::Name(FAMILIA_FUERTE.into()), "figtree-fuerte"),
        ];
        for (familia, primera) in casos {
            let lista = &f.families[&familia];
            assert_eq!(lista[0], primera);
            // Si solo tuviera la nuestra, un carácter que le falte saldría como cuadrito
            assert!(lista.len() > 1, "{familia:?} no tiene fuentes de respaldo");
        }
    }

    #[test]
    fn los_archivos_de_fuente_son_ttf_validos() {
        // Todo .ttf empieza con la versión 1.0 (00 01 00 00). Si la descarga hubiera
        // guardado una página de error en lugar de la fuente, esto lo detecta
        let f = fuentes();
        for (nombre, datos) in &f.font_data {
            if ["caslon", "figtree", "figtree-fuerte", "plex-mono"].contains(&nombre.as_str()) {
                // `datos.font` guarda los bytes envueltos; `.as_ref()` los presta como &[u8]
                let bytes: &[u8] = (*datos.font).as_ref();
                assert_eq!(&bytes[..4], &[0, 1, 0, 0], "{nombre} no parece un .ttf");
            }
        }
    }
}
