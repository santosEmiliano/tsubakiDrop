// [Tsubaki-PQHFCB]

#![allow(dead_code)]

use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, RichText, Stroke,
    TextStyle,
};
use std::sync::Arc;

// [Tsubaki-KV43DU]
pub const FONDO: Color32 = Color32::from_rgb(0x16, 0x23, 0x1d);
// [Tsubaki-2EP9KN]
pub const TARJETA: Color32 = Color32::from_rgb(0x1d, 0x2e, 0x26);
// [Tsubaki-5PU86M]
pub const BORDE: Color32 = Color32::from_rgb(0x29, 0x3e, 0x34);
// [Tsubaki-WZLWMR]
pub const HUNDIDO: Color32 = Color32::from_rgb(0x12, 0x20, 0x19);
// [Tsubaki-7R6ESE]
pub const BORDE_HUNDIDO: Color32 = Color32::from_rgb(0x1f, 0x33, 0x2a);
// [Tsubaki-KKYBKN]
pub const REJILLA: Color32 = Color32::from_rgb(0x30, 0x48, 0x3c);

// [Tsubaki-RL85M4]
pub const TEXTO: Color32 = Color32::from_rgb(0xef, 0xeb, 0xe1);
// [Tsubaki-NWMKPW]
pub const TEXTO_MEDIO: Color32 = Color32::from_rgb(0xc9, 0xcf, 0xc3);
// [Tsubaki-WXRGNG]
pub const TEXTO_SUAVE: Color32 = Color32::from_rgb(0x8c, 0x9e, 0x94);

// [Tsubaki-NWZS67]
pub const ROJO: Color32 = Color32::from_rgb(0xb5, 0x30, 0x3f);
// [Tsubaki-9CPSEC]
pub const ROJO_OSCURO: Color32 = Color32::from_rgb(0x9b, 0x24, 0x33);
// [Tsubaki-PRGE2F]
pub const ROSA: Color32 = Color32::from_rgb(0xe8, 0x66, 0x7a);
// [Tsubaki-WCJ374]
pub const DORADO: Color32 = Color32::from_rgb(0xe2, 0xb5, 0x4d);
// [Tsubaki-FPU6Q7]
pub const DORADO_CLARO: Color32 = Color32::from_rgb(0xf1, 0xd5, 0x8a);
// [Tsubaki-SZ8GXS]
pub const CHIP: Color32 = Color32::from_rgb(0x3b, 0x43, 0x2e);

// [Tsubaki-TRJKLE]
pub const RADIO_TARJETA: u8 = 12;
// [Tsubaki-BPWLVC]
pub const RADIO_CAJA: u8 = 8;

// [Tsubaki-JHVJRM]
pub const FAMILIA_TITULO: &str = "titulo";
// [Tsubaki-ETQL3J]
pub const FAMILIA_FUERTE: &str = "fuerte";

// [Tsubaki-RXNFF8]
pub fn fuentes() -> FontDefinitions {
    let mut f = FontDefinitions::default();

    f.font_data.insert(
        "caslon".into(),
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

    f.families.entry(FontFamily::Proportional).or_default().insert(0, "figtree".into());
    f.families.entry(FontFamily::Monospace).or_default().insert(0, "plex-mono".into());

    let respaldo = f.families[&FontFamily::Proportional].clone();

    let mut titulo = vec!["caslon".to_string()];
    titulo.extend(respaldo.iter().cloned());
    f.families.insert(FontFamily::Name(FAMILIA_TITULO.into()), titulo);

    let mut fuerte = vec!["figtree-fuerte".to_string()];
    fuerte.extend(respaldo);
    f.families.insert(FontFamily::Name(FAMILIA_FUERTE.into()), fuerte);

    f
}

// [Tsubaki-WYL34H]
pub fn titulo(texto: impl Into<String>, tam: f32) -> RichText {
    RichText::new(texto).family(FontFamily::Name(FAMILIA_TITULO.into())).size(tam).color(TEXTO)
}

// [Tsubaki-NC8G65]
pub fn fuerte(texto: impl Into<String>, tam: f32) -> RichText {
    RichText::new(texto).family(FontFamily::Name(FAMILIA_FUERTE.into())).size(tam)
}

// [Tsubaki-SE8FR7]
pub fn mono(texto: impl Into<String>, tam: f32) -> RichText {
    RichText::new(texto).family(FontFamily::Monospace).size(tam)
}

// [Tsubaki-SJ9RNY]
pub fn aplicar(ctx: &egui::Context) {
    ctx.set_fonts(fuentes());

    let mut v = egui::Visuals::dark();
    v.panel_fill = FONDO;
    v.window_fill = TARJETA;
    v.extreme_bg_color = HUNDIDO;
    v.faint_bg_color = TARJETA;
    v.override_text_color = Some(TEXTO);
    v.hyperlink_color = ROSA;
    v.selection.bg_fill = ROJO_OSCURO;
    v.selection.stroke = Stroke::new(1.0, TEXTO);
    v.text_cursor.stroke = Stroke::new(2.0, ROSA);
    v.window_corner_radius = CornerRadius::same(RADIO_TARJETA);
    v.window_stroke = Stroke::new(1.0, BORDE);

    for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active] {
        w.corner_radius = CornerRadius::same(RADIO_CAJA);
        w.bg_stroke = Stroke::new(1.0, BORDE_HUNDIDO);
    }
    v.widgets.inactive.weak_bg_fill = TARJETA;
    v.widgets.hovered.weak_bg_fill = BORDE;
    v.widgets.active.weak_bg_fill = BORDE_HUNDIDO;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, ROSA);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDE);
    ctx.set_visuals(v);

    ctx.all_styles_mut(|estilo| {
        estilo.text_styles = [
            (TextStyle::Heading, FontId::new(44.0, FontFamily::Name(FAMILIA_TITULO.into()))),
            (TextStyle::Body, FontId::new(15.0, FontFamily::Proportional)),
            (TextStyle::Button, FontId::new(15.0, FontFamily::Name(FAMILIA_FUERTE.into()))),
            (TextStyle::Small, FontId::new(12.5, FontFamily::Proportional)),
            (TextStyle::Monospace, FontId::new(13.0, FontFamily::Monospace)),
        ]
        .into();
        estilo.spacing.item_spacing = egui::vec2(10.0, 10.0);
        estilo.spacing.button_padding = egui::vec2(18.0, 9.0);
    });
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn las_cuatro_fuentes_quedan_registradas() {
        let f = fuentes();
        for nombre in ["caslon", "figtree", "figtree-fuerte", "plex-mono"] {
            assert!(f.font_data.contains_key(nombre), "falta la fuente {nombre}");
        }
    }

    #[test]
    fn cada_familia_empieza_con_su_fuente_y_tiene_respaldo() {
        let f = fuentes();
        let casos = [
            (FontFamily::Proportional, "figtree"),
            (FontFamily::Monospace, "plex-mono"),
            (FontFamily::Name(FAMILIA_TITULO.into()), "caslon"),
            (FontFamily::Name(FAMILIA_FUERTE.into()), "figtree-fuerte"),
        ];
        for (familia, primera) in casos {
            let lista = &f.families[&familia];
            assert_eq!(lista[0], primera);
            assert!(lista.len() > 1, "{familia:?} no tiene fuentes de respaldo");
        }
    }

    #[test]
    fn los_archivos_de_fuente_son_ttf_validos() {
        let f = fuentes();
        for (nombre, datos) in &f.font_data {
            if ["caslon", "figtree", "figtree-fuerte", "plex-mono"].contains(&nombre.as_str()) {
                let bytes: &[u8] = (*datos.font).as_ref();
                assert_eq!(&bytes[..4], &[0, 1, 0, 0], "{nombre} no parece un .ttf");
            }
        }
    }
}
