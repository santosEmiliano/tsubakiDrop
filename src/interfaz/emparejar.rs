// [Tsubaki-DFVYCL]

use super::enviar::Destino;
use super::{camelia, piezas, tema};
use eframe::egui::{self, RichText};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread;
use tsubakidrop::cripto::rsa_llaves::{self, Identidad};
use tsubakidrop::error::ErrorCanal;
use tsubakidrop::red::cliente::{Cliente, EmparejamientoPendiente};

// [Tsubaki-K9LGHC]
#[derive(Debug, PartialEq)]
pub enum Fase {
    Conectando,
    Teclear { no_coincide: bool },
    Confirmando,
    Emparejado,
    Fallo(String),
}

// [Tsubaki-FWWQ4C]
enum Mensaje {
    Iniciado(Result<(Cliente, EmparejamientoPendiente), String>),
    Confirmado(Result<(), String>),
}

// [Tsubaki-XG7XRA]
pub struct Emparejamiento {
    pub destino: Destino,
    pub fase: Fase,
    pub tecleado: String,
    identidad: Arc<Identidad>,
    conexion: Option<(Cliente, EmparejamientoPendiente)>,
    pem_receptor: Option<String>,
    rx: Receiver<Mensaje>,
}

// [Tsubaki-W235AQ]
fn direccion(destino: &Destino) -> String {
    format!("{}:{}", destino.ip, destino.puerto)
}

impl Emparejamiento {
    // [Tsubaki-8QLMBH]
    pub fn iniciar(destino: Destino, identidad: Arc<Identidad>, proxy: Option<String>, ventana: egui::Context) -> Self {
        let (tx, rx) = mpsc::channel();
        let a_donde = direccion(&destino);
        let llaves = Arc::clone(&identidad);
        thread::spawn(move || {
            let intentar = || -> Result<(Cliente, EmparejamientoPendiente), ErrorCanal> {
                let cliente = Cliente::nuevo(proxy.as_deref())?;
                let mi_pem = rsa_llaves::publica_a_pem(&llaves.publica)?;
                let pendiente = cliente.iniciar_emparejamiento(&a_donde, &mi_pem)?;
                Ok((cliente, pendiente))
            };
            let _ = tx.send(Mensaje::Iniciado(intentar().map_err(|e| e.to_string())));
            ventana.request_repaint();
        });
        Self { destino, fase: Fase::Conectando, tecleado: String::new(), identidad, conexion: None, pem_receptor: None, rx }
    }

    // [Tsubaki-SL737V]
    pub fn pem_receptor(&self) -> Option<&str> {
        if self.fase == Fase::Emparejado { self.pem_receptor.as_deref() } else { None }
    }

    // [Tsubaki-GNHMCX]
    pub fn revisar(&mut self) {
        match self.rx.try_recv() {
            Ok(Mensaje::Iniciado(Ok((cliente, pendiente)))) => {
                self.pem_receptor = Some(pendiente.pem_receptor.clone());
                self.conexion = Some((cliente, pendiente));
                self.fase = Fase::Teclear { no_coincide: false };
            }
            Ok(Mensaje::Confirmado(Ok(()))) => self.fase = Fase::Emparejado,
            Ok(Mensaje::Iniciado(Err(e))) | Ok(Mensaje::Confirmado(Err(e))) => self.fase = Fase::Fallo(e),
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                if matches!(self.fase, Fase::Conectando | Fase::Confirmando) {
                    self.fase = Fase::Fallo("el emparejamiento se interrumpió".to_string());
                }
            }
        }
    }

    // [Tsubaki-ZJDUQT]
    pub fn confirmar(&mut self, ventana: egui::Context) {
        let Some((_, pendiente)) = &self.conexion else { return };
        if !pendiente.codigo_coincide(&self.tecleado) {
            self.fase = Fase::Teclear { no_coincide: true };
            return;
        }
        let Some((cliente, pendiente)) = self.conexion.take() else { return };
        let (tx, rx) = mpsc::channel();
        self.rx = rx;
        self.fase = Fase::Confirmando;
        let a_donde = direccion(&self.destino);
        let llaves = Arc::clone(&self.identidad);
        thread::spawn(move || {
            let resultado = rsa_llaves::firmar_pss(&llaves.privada, pendiente.texto_a_firmar())
                .and_then(|firma| cliente.confirmar_emparejamiento(&a_donde, &pendiente, &firma));
            let _ = tx.send(Mensaje::Confirmado(resultado.map_err(|e| e.to_string())));
            ventana.request_repaint();
        });
    }
}

// [Tsubaki-F5ALUK]
#[derive(Debug, PartialEq)]
pub enum Accion {
    Nada,
    Confirmar,
    Reintentar,
    Volver,
    Omitir,
}

// [Tsubaki-JKDBF7]
fn solo_digitos(texto: &mut String) {
    texto.retain(|c| c.is_ascii_digit());
    texto.truncate(6);
}

// [Tsubaki-XX6HYW]
pub fn mostrar(ui: &mut egui::Ui, destino: &Destino, mac: &str, actual: Option<&mut Emparejamiento>) -> Accion {
    let mut accion = Accion::Nada;
    if piezas::boton_contorno(ui, "‹  Elegir otro equipo").clicked() {
        accion = Accion::Volver;
    }
    ui.add_space(10.0);
    piezas::encabezado(ui, "Emparejar", "Para asegurarnos de que hablas con el equipo correcto, escribe el código que aparece en su pantalla.");

    ui.scope(|ui| {
        ui.set_max_width(680.0);
        piezas::tarjeta(ui, |ui| {
            ui.horizontal(|ui| {
                piezas::flor(ui, 20.0);
                ui.vertical(|ui| {
                    ui.label(tema::fuerte(&destino.nombre, 18.0).color(tema::TEXTO));
                    ui.label(tema::mono(destino.ip.to_string(), 13.0).color(tema::TEXTO_SUAVE));
                    ui.label(tema::mono(format!("MAC {mac}"), 13.0).color(tema::TEXTO_SUAVE));
                });
            });
            ui.separator();
            ui.add_space(8.0);
            let Some(e) = actual else {
                esperando(ui, "Preparando tus llaves…");
                return;
            };
            match &e.fase {
                Fase::Conectando => esperando(ui, "Conectando con el equipo…"),
                Fase::Confirmando => esperando(ui, "Código correcto. Falta que confirmen en la otra pantalla…"),
                Fase::Emparejado => esperando(ui, "Emparejado."),
                Fase::Fallo(motivo) => {
                    ui.add(egui::Label::new(RichText::new(format!("No se pudo emparejar: {motivo}")).color(camelia::NARANJA)).wrap());
                    ui.add_space(10.0);
                    if piezas::boton_principal(ui, "Intentar de nuevo", true).clicked() {
                        accion = Accion::Reintentar;
                    }
                }
                Fase::Teclear { no_coincide } => {
                    let no_coincide = *no_coincide;
                    ui.label(tema::fuerte("Código de 6 dígitos", 15.0).color(tema::TEXTO));
                    ui.label(RichText::new("Cada equipo lo calcula a partir de las llaves de los dos. Nunca viaja por la red.").size(13.0).color(tema::TEXTO_SUAVE));
                    ui.add_space(8.0);
                    let campo = ui.add(
                        egui::TextEdit::singleline(&mut e.tecleado)
                            .hint_text("000000")
                            .font(egui::FontId::monospace(36.0))
                            .desired_width(220.0),
                    );
                    if campo.changed() {
                        solo_digitos(&mut e.tecleado);
                        e.fase = Fase::Teclear { no_coincide: false };
                    }
                    let completo = e.tecleado.len() == 6;
                    let con_enter = campo.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if no_coincide {
                        ui.add_space(6.0);
                        let aviso = "El código no coincide. Revisa los 6 dígitos que ve el receptor. Si siguen sin coincidir, \
                                     alguien pudo cambiar las llaves en el camino y no se debe enviar nada.";
                        ui.add(egui::Label::new(RichText::new(aviso).color(camelia::NARANJA)).wrap());
                    }
                    ui.add_space(12.0);
                    if piezas::boton_principal(ui, "Confirmar código", completo).clicked() || (con_enter && completo) {
                        accion = Accion::Confirmar;
                    }
                }
            }
        });
    });

    ui.add_space(14.0);
    ui.horizontal(|ui| {
        if piezas::boton_contorno(ui, "Continuar sin emparejar").clicked() {
            accion = Accion::Omitir;
        }
        ui.label(RichText::new("El receptor no podrá comprobar que eres tú.").size(13.0).color(tema::TEXTO_SUAVE));
    });
    accion
}

// [Tsubaki-KT9S5A]
fn esperando(ui: &mut egui::Ui, texto: &str) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(RichText::new(texto).color(tema::TEXTO_MEDIO));
    });
}

#[cfg(test)]
#[path = "../pruebas/interfaz_emparejar.rs"]
mod pruebas;
