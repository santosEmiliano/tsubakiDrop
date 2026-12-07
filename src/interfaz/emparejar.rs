//! Emparejamiento del lado del emisor: Habla con el receptor en otro hilo y recuerda en qué va.
//! Aquí no se dibuja nada; la pantalla solo mira `fase` y llama a `confirmar`.

// Quitar la siguiente línea al conectar la pantalla (siguiente commit)
#![allow(dead_code)]

use super::enviar::Destino; // A quién se le va a enviar
use eframe::egui; // Para pedirle a la ventana que se redibuje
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

#[cfg(test)] // Las pruebas solo se compilan al correr cargo test
#[path = "../pruebas/interfaz_emparejar.rs"] // Viven en src/pruebas, como las demás
mod pruebas;
