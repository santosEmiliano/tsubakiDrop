// Quitar la siguiente línea al implementar el módulo deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Anuncios por UDP broadcast para encontrar receptores.

use crate::error::ErrorCanal; // El tipo de error de error.rs
use serde::{Deserialize, Serialize}; // Para convertir el anuncio a JSON
use std::net::{Ipv4Addr, SocketAddr}; // IP y dirección con puerto
use std::sync::atomic::AtomicBool; // Un booleano que varios hilos pueden leer y cambiar
use std::sync::mpsc::Sender; // Canal para mandar avisos a otro hilo
use std::sync::Arc; // Dato compartido entre hilos
use std::thread::JoinHandle; // El hilo en marcha
use std::time::Instant; // Instant es un momento, para medir cuánto pasó

pub const APP: &str = "tsubakidrop/1"; // Para ignorar anuncios de otros programas

// Permite clonar, imprimir en consola, comparar con == y != y serializar y deserializar el struct
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
// Lo que un receptor avisa por broadcast cada segundo
pub struct Anuncio {
    pub app: String,
    pub nombre: String, // Cómo se llama el equipo
    pub puerto: u16, // Dónde está su servidor
    pub huella: String, // La de su llave pública
}

/// Un receptor visto en la red.
pub struct Vecino {
    pub ip: Ipv4Addr, // De dónde llegó el anuncio
    pub anuncio: Anuncio,
    pub visto: Instant, // Cuándo se vio por última vez
}

// De Anuncio a bytes (JSON)
pub fn codificar(anuncio: &Anuncio) -> Vec<u8> {
    todo!("issue #11")
}

// De bytes a Anuncio. None si no es válido
pub fn decodificar(bytes: &[u8]) -> Option<Anuncio> {
    todo!("issue #11")
}

// Lo usa el receptor: arranca un hilo que se anuncia cada segundo hasta que `parar` sea true
pub fn anunciar(anuncio: Anuncio, destino: SocketAddr, parar: Arc<AtomicBool>) -> Result<JoinHandle<()>, ErrorCanal> {
    todo!("issue #11")
}

// Lo usa el emisor: arranca un hilo que manda cada Vecino por `avisos`
pub fn escuchar(puerto: u16, avisos: Sender<Vecino>, parar: Arc<AtomicBool>) -> Result<JoinHandle<()>, ErrorCanal> {
    todo!("issue #11")
}

// Quita de la lista a quien dejó de anunciarse
pub fn vigentes(lista: &mut Vec<Vecino>, ahora: Instant) {
    todo!("issue #11")
}
