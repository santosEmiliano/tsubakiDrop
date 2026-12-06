// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Cliente HTTP del emisor, con proxy opcional para Burp.

use crate::acuse::Acuse; // La respuesta del receptor
use crate::error::ErrorCanal; // El tipo de error de error.rs
use std::path::Path; // Rutas de archivos

// El emisor del lado de la red
pub struct Cliente {}

impl Cliente { // Métodos del cliente
    // Crea el cliente. Option: Some("127.0.0.1:8080") para pasar por Burp, None para ir directo
    pub fn nuevo(proxy: Option<&str>) -> Result<Self, ErrorCanal> {
        todo!("issue #10")
    }

    /// Devuelve (PEM, huella).
    // GET /llave-publica
    pub fn obtener_llave(&self, destino: &str) -> Result<(String, String), ErrorCanal> {
        todo!("issue #10")
    }

    // POST /registro: manda nuestra llave pública
    pub fn registrar(&self, destino: &str, pem: &str) -> Result<(), ErrorCanal> {
        todo!("issue #10")
    }

    // POST /mensaje: manda el paquete leyéndolo del disco y devuelve el acuse
    pub fn enviar(&self, destino: &str, cuerpo: &Path) -> Result<Acuse, ErrorCanal> {
        todo!("issue #10")
    }
}
