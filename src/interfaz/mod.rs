// [Tsubaki-EEFNS4]

pub mod bitacora;
pub mod camelia;
pub mod cercanos;
pub mod confianza;
pub mod emparejar;
pub mod enviar;
pub mod envio;
pub mod mac;
pub mod identidad;
pub mod llaves;
pub mod piezas;
pub mod recibir;
pub mod receptor;
pub mod tema;

use eframe::egui::{self, Frame, Margin, RichText, Sense};
use std::time::{Duration, Instant};

// [Tsubaki-UKSDQ3]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Seccion {
    Enviar,
    Recibir,
    Llaves,
    Bitacora,
}

impl Seccion {
    // [Tsubaki-99WGRJ]
    pub const TODAS: [Seccion; 4] = [Seccion::Enviar, Seccion::Recibir, Seccion::Llaves, Seccion::Bitacora];

    // [Tsubaki-HKLUR9]
    pub fn titulo(self) -> &'static str {
        match self {
            Seccion::Enviar => "Enviar",
            Seccion::Recibir => "Recibir",
            Seccion::Llaves => "Llaves",
            Seccion::Bitacora => "Bitácora",
        }
    }
}

// [Tsubaki-QDZUEN]
pub struct App {
    seccion: Seccion,
    equipo: String,
    identidad: identidad::CargaIdentidad,
    llaves: llaves::PantallaLlaves,
    cercanos: cercanos::Cercanos,
    enviar: enviar::PantallaEnviar,
    recibir: recibir::PantallaRecibir,
    bitacora: bitacora::PantallaBitacora,
    confirmar_cierre: bool,
    cerrar_ya: bool,
}

impl App {
    // [Tsubaki-NEPGVH]
    pub fn nueva(cc: &eframe::CreationContext<'_>) -> Self {
        tema::aplicar(&cc.egui_ctx);
        let ctx = cc.egui_ctx.clone();
        let identidad = identidad::CargaIdentidad::iniciar(
            identidad::DIR_LLAVES.into(),
            move || ctx.request_repaint(),
        );
        Self {
            seccion: Seccion::Enviar,
            equipo: nombre_equipo(),
            identidad,
            llaves: Default::default(),
            cercanos: cercanos::Cercanos::iniciar(tsubakidrop::red::PUERTO_DESCUBRIMIENTO),
            enviar: {
                envio::limpiar_viejos(&envio::carpeta_paquetes(), envio::EDAD_ABANDONADO);
                Default::default()
            },
            recibir: Default::default(),
            bitacora: Default::default(),
            confirmar_cierre: false,
            cerrar_ya: false,
        }
    }

    // [Tsubaki-Z8GXG8]
    fn barra(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(tema::titulo("tsubakiDrop", 26.0));
            ui.add_space(28.0);
            for s in Seccion::TODAS {
                if pestana(ui, s.titulo(), s == self.seccion) {
                    self.seccion = s;
                }
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(format!("Este equipo: {}", self.equipo)).color(tema::TEXTO_MEDIO));
            });
        });
    }
}

impl App {
    // [Tsubaki-V5G42K]
    fn revisar_cierre(&mut self, ctx: &egui::Context) {
        let pidio_cerrar = ctx.input(|i| i.viewport().close_requested());
        if pidio_cerrar && self.enviar.enviando() && !self.cerrar_ya {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.confirmar_cierre = true;
        }
        if !self.confirmar_cierre {
            return;
        }
        egui::Window::new("Hay un envío en curso")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .fixed_size([380.0, 0.0])
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(tema::titulo("Hay un envío en curso", 24.0));
                ui.add_space(6.0);
                ui.label("Si cierras ahora, el envío se corta y el receptor no recibe nada.");
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if piezas::boton_contorno(ui, "Seguir enviando").clicked() {
                        self.confirmar_cierre = false;
                    }
                    if piezas::boton_principal(ui, "Cerrar de todos modos", true).clicked() {
                        self.cerrar_ya = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
    }
}

// [Tsubaki-HJJ9G4]
fn pestana(ui: &mut egui::Ui, texto: &str, activa: bool) -> bool {
    let rich = if activa {
        tema::fuerte(texto, 15.5).color(tema::TEXTO)
    } else {
        RichText::new(texto).size(15.5).color(tema::TEXTO_MEDIO)
    };
    ui.add_space(14.0);
    let resp = ui.add(egui::Label::new(rich).sense(Sense::click()));
    if activa {
        let centro = egui::pos2(resp.rect.left() - 9.0, resp.rect.center().y);
        ui.painter().circle_filled(centro, 3.5, tema::ROSA);
    }
    resp.clone().on_hover_cursor(egui::CursorIcon::PointingHand);
    resp.clicked()
}

// [Tsubaki-N58JP3]
fn nombre_equipo() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .or_else(nombre_del_sistema)
        .unwrap_or_else(|| "sin nombre".into())
}

// [Tsubaki-WGAFSJ]
fn nombre_del_sistema() -> Option<String> {
    let salida = std::process::Command::new("hostname").output().ok()?;
    limpiar_nombre(&String::from_utf8_lossy(&salida.stdout))
}

// [Tsubaki-7VUL5L]
fn limpiar_nombre(texto: &str) -> Option<String> {
    let nombre = texto.trim();
    let nombre = nombre.strip_suffix(".local").unwrap_or(nombre);
    (!nombre.is_empty()).then(|| nombre.to_string())
}

impl eframe::App for App {
    // [Tsubaki-FJ6QDF]
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.identidad.revisar();
        self.cercanos.revisar(Instant::now());
        if let identidad::EstadoIdentidad::Lista { huella, .. } = &self.identidad.estado {
            self.cercanos.quitar_propio(huella);
        }
        self.recibir.revisar(ui.ctx(), &self.identidad.estado, &self.equipo);
        if self.seccion == Seccion::Enviar {
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }

        self.revisar_cierre(ui.ctx());

        egui::Panel::top("barra")
            .show_separator_line(false)
            .frame(Frame::new().fill(tema::FONDO).inner_margin(Margin { left: 40, right: 40, top: 22, bottom: 8 }))
            .show(ui, |ui| self.barra(ui));

        egui::CentralPanel::default()
            .frame(Frame::new().fill(tema::FONDO).inner_margin(Margin { left: 40, right: 40, top: 14, bottom: 24 }))
            .show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| match self.seccion {
                    Seccion::Enviar => enviar::mostrar(ui, &mut self.enviar, &self.cercanos, &self.identidad.estado),
                    Seccion::Recibir => recibir::mostrar(ui, &mut self.recibir, &self.equipo, &self.identidad.estado),
                    Seccion::Llaves => {
                        let confianza = &self.recibir.confianza;
                        if let Some(huella) = llaves::mostrar(ui, &self.identidad.estado, &mut self.llaves, confianza, &self.cercanos.lista) {
                            self.recibir.quitar_confianza(huella);
                        }
                    }
                    Seccion::Bitacora => bitacora::mostrar(ui, &mut self.bitacora, &self.recibir.bitacora),
                });
            });
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn las_pestanas_van_en_el_orden_del_diseno() {
        let titulos = Seccion::TODAS.map(Seccion::titulo);
        assert_eq!(titulos, ["Enviar", "Recibir", "Llaves", "Bitácora"]);
    }

    #[test]
    fn el_nombre_del_equipo_nunca_queda_vacio() {
        assert!(!nombre_equipo().is_empty());
        assert_ne!(nombre_equipo(), "sin nombre");
        assert_eq!(limpiar_nombre("MacBook-Air.local\n").as_deref(), Some("MacBook-Air"));
        assert_eq!(limpiar_nombre("pc-sala\n").as_deref(), Some("pc-sala"));
        assert_eq!(limpiar_nombre("  \n"), None);
    }
}
