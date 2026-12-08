//! Emparejamiento del lado del emisor: Habla con el receptor en otro hilo y recuerda en qué va.
//! `mostrar` dibuja el paso «Emparejar» de la pantalla Enviar.

use super::enviar::Destino; // A quién se le va a enviar
use super::{camelia, piezas, tema}; // Piezas compartidas y colores
use eframe::egui::{self, RichText};
use std::sync::mpsc::{self, Receiver, TryRecvError}; // Canal para que el hilo conteste
use std::sync::Arc; // Las llaves se comparten con el hilo sin copiarlas
use std::thread;
use tsubakidrop::cripto::rsa_llaves::{self, Identidad};
use tsubakidrop::error::ErrorCanal;
use tsubakidrop::red::cliente::{Cliente, EmparejamientoPendiente};

/// En qué va el emparejamiento.
#[derive(Debug, PartialEq)] // Se puede imprimir y comparar con == (lo usan las pruebas)
pub enum Fase {
    Conectando,                  // Intercambiando llaves con el receptor
    Teclear { no_coincide: bool }, // El receptor ya muestra su código; `no_coincide` tras un intento malo
    Confirmando,                 // Código correcto: Falta que la otra persona confirme
    Emparejado,                  // Listo, ya se puede enviar
    Fallo(String),               // Algo salió mal, con el motivo
}

// Lo que el hilo le manda de vuelta a la pantalla
enum Mensaje {
    Iniciado(Result<(Cliente, EmparejamientoPendiente), String>), // Pasos 1 y 2
    Confirmado(Result<(), String>),                                // Paso 3
}

/// Un emparejamiento en curso.
pub struct Emparejamiento {
    pub destino: Destino,
    pub fase: Fase,
    pub tecleado: String, // Lo que la persona escribe en el campo del código
    identidad: Arc<Identidad>,
    conexion: Option<(Cliente, EmparejamientoPendiente)>, // Se guarda mientras se teclea
    pem_receptor: Option<String>,                         // La llave que quedó emparejada
    rx: Receiver<Mensaje>,
}

// La dirección como la pide el Cliente: "IP:puerto"
fn direccion(destino: &Destino) -> String {
    format!("{}:{}", destino.ip, destino.puerto)
}

impl Emparejamiento {
    /// Empieza a emparejar en otro hilo, para que la ventana no se congele.
    /// `proxy` es el de Burp ("127.0.0.1:8080") o None.
    pub fn iniciar(destino: Destino, identidad: Arc<Identidad>, proxy: Option<String>, ventana: egui::Context) -> Self {
        let (tx, rx) = mpsc::channel();
        let a_donde = direccion(&destino);
        let llaves = Arc::clone(&identidad); // Otra mano a las mismas llaves, para el hilo
        thread::spawn(move || {
            // Un closure que junta los pasos; así cada ? sale de aquí y no del hilo sin avisar
            let intentar = || -> Result<(Cliente, EmparejamientoPendiente), ErrorCanal> {
                let cliente = Cliente::nuevo(proxy.as_deref())?; // as_deref: Option<String> a Option<&str>
                let mi_pem = rsa_llaves::publica_a_pem(&llaves.publica)?;
                let pendiente = cliente.iniciar_emparejamiento(&a_donde, &mi_pem)?;
                Ok((cliente, pendiente))
            };
            let _ = tx.send(Mensaje::Iniciado(intentar().map_err(|e| e.to_string())));
            ventana.request_repaint(); // Despierta a la ventana para que lo recoja
        });
        Self { destino, fase: Fase::Conectando, tecleado: String::new(), identidad, conexion: None, pem_receptor: None, rx }
    }

    /// La llave del receptor, solo cuando ya se emparejó. Los envíos se cifran con esta.
    pub fn pem_receptor(&self) -> Option<&str> {
        if self.fase == Fase::Emparejado { self.pem_receptor.as_deref() } else { None }
    }

    /// Recoge lo que haya contestado el hilo, sin esperar. Se llama en cada cuadro.
    pub fn revisar(&mut self) {
        match self.rx.try_recv() {
            Ok(Mensaje::Iniciado(Ok((cliente, pendiente)))) => {
                self.pem_receptor = Some(pendiente.pem_receptor.clone());
                self.conexion = Some((cliente, pendiente));
                self.fase = Fase::Teclear { no_coincide: false };
            }
            Ok(Mensaje::Confirmado(Ok(()))) => self.fase = Fase::Emparejado,
            Ok(Mensaje::Iniciado(Err(e))) | Ok(Mensaje::Confirmado(Err(e))) => self.fase = Fase::Fallo(e),
            Err(TryRecvError::Empty) => {} // Todavía no hay nada
            // El hilo terminó: Solo es un problema si se esperaba algo de él
            Err(TryRecvError::Disconnected) => {
                if matches!(self.fase, Fase::Conectando | Fase::Confirmando) {
                    self.fase = Fase::Fallo("el emparejamiento se interrumpió".to_string());
                }
            }
        }
    }

    /// La persona pulsó «Confirmar código».
    pub fn confirmar(&mut self, ventana: egui::Context) {
        let Some((_, pendiente)) = &self.conexion else { return }; // Todavía no hay qué confirmar
        if !pendiente.codigo_coincide(&self.tecleado) {
            self.fase = Fase::Teclear { no_coincide: true }; // No se manda nada
            return;
        }
        // take() saca la conexión para dársela al hilo: Así tampoco se puede confirmar dos veces
        let Some((cliente, pendiente)) = self.conexion.take() else { return };
        let (tx, rx) = mpsc::channel();
        self.rx = rx;
        self.fase = Fase::Confirmando;
        let a_donde = direccion(&self.destino);
        let llaves = Arc::clone(&self.identidad);
        thread::spawn(move || {
            // and_then: Solo si la firma salió bien se manda
            let resultado = rsa_llaves::firmar_pss(&llaves.privada, pendiente.texto_a_firmar())
                .and_then(|firma| cliente.confirmar_emparejamiento(&a_donde, &pendiente, &firma));
            let _ = tx.send(Mensaje::Confirmado(resultado.map_err(|e| e.to_string())));
            ventana.request_repaint();
        });
    }
}

/// Lo que pidió la persona en el paso Emparejar.
#[derive(Debug, PartialEq)]
pub enum Accion {
    Nada,
    Confirmar,  // «Confirmar código» (o Enter)
    Reintentar, // Tras un fallo
    Volver,     // «Elegir otro equipo»
    Omitir,     // «Continuar sin emparejar»
}

/// Deja solo dígitos, máximo 6: Así se puede pegar "482 913" y no se cuelan letras.
fn solo_digitos(texto: &mut String) {
    texto.retain(|c| c.is_ascii_digit()); // retain deja los caracteres que cumplen
    texto.truncate(6); // Corta lo que pase de 6 (son dígitos: 1 byte cada uno)
}

/// Dibuja el paso Emparejar. `actual` es None mientras se cargan las llaves.
pub fn mostrar(ui: &mut egui::Ui, destino: &Destino, mac: &str, actual: Option<&mut Emparejamiento>) -> Accion {
    let mut accion = Accion::Nada;
    if piezas::boton_contorno(ui, "‹  Elegir otro equipo").clicked() {
        accion = Accion::Volver;
    }
    ui.add_space(10.0);
    piezas::encabezado(ui, "Emparejar", "Para asegurarnos de que hablas con el equipo correcto, escribe el código que aparece en su pantalla.");

    ui.scope(|ui| {
        ui.set_max_width(680.0); // La tarjeta no se estira por toda la ventana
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
                        e.fase = Fase::Teclear { no_coincide: false }; // Al corregir se quita el aviso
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

// Una ruedita con su explicación
fn esperando(ui: &mut egui::Ui, texto: &str) {
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(RichText::new(texto).color(tema::TEXTO_MEDIO));
    });
}

#[cfg(test)] // Las pruebas solo se compilan al correr cargo test
#[path = "../pruebas/interfaz_emparejar.rs"] // Viven en src/pruebas, como las demás
mod pruebas;
