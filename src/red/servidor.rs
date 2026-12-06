// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Servidor HTTP del receptor. No sabe de criptografía.

use crate::acuse::Acuse; // La respuesta que se devuelve al emisor
use crate::error::ErrorCanal; // El tipo de error de error.rs
use std::path::Path; // Rutas de archivos
use std::sync::mpsc::Sender; // Sender: extremo de un canal para mandar avisos a otro hilo
use std::sync::Arc; // Arc: un dato compartido entre hilos
use std::time::Duration; // Duration: un lapso de tiempo

// Lo que el servidor le pide al receptor. Así el servidor no necesita saber de criptografía
pub trait Manejador: Send + Sync {
    /// (PEM, huella) de la llave pública del receptor.
    // Para responder GET /llave-publica
    fn llave_publica(&self) -> (String, String);
    /// Procesa el cuerpo de POST /mensaje, ya guardado en disco
    // Para responder POST /mensaje
    fn procesar(&self, cuerpo: &Path) -> Acuse;
}

// Lo que el servidor le cuenta a la interfaz
pub enum AvisoServidor {
    // Alguien quiere enviar: la interfaz responde true o false por `responder`
    Solicitud { ip: String, huella_emisor: Option<String>, tamano: u64, responder: Sender<bool> },
    RegistroPendiente { pem: String }, // Un emisor quiere registrarse
    Recibiendo { hechos: u64, total: u64 }, // Avance de la descarga
    Error(String), // Algo salió mal
}

/// Servidor en marcha.
// El servidor ya encendido, para poder apagarlo
pub struct Servidor {}

impl Servidor { // Métodos del servidor
    // Enciende el servidor. Pendiente (issue #9)
    pub fn iniciar(
        direccion: &str, // Por ejemplo "0.0.0.0:7878"
        manejador: Arc<dyn Manejador>, // Quién procesa los paquetes
        avisos: Sender<AvisoServidor>, // Canal por donde se avisa a la interfaz
        espera: Duration, // Cuánto esperar la respuesta de la persona
    ) -> Result<Self, ErrorCanal> {
        todo!("issue #9")
    }

    // Apaga el servidor. self sin & significa que se consume,   después ya no existe
    pub fn detener(self) {
        todo!("issue #9")
    }
}
