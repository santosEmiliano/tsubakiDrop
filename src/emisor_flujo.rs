// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Pasos 2 a 6 de la rúbrica más la firma.

use crate::cripto::rsa_llaves::Identidad; // Las llaves de este equipo
use crate::error::ErrorCanal; // El tipo de error de error.rs
use crate::evento::Avance; // Avisos para la interfaz
use rsa::RsaPublicKey; // Llave pública del receptor
use std::path::{Path, PathBuf}; // Path es una ruta prestada, PathBuf es una ruta propia

// Lo que se va a enviar, solo una de las dos opciones
pub enum Contenido {
    Texto(String), // Un mensaje escrito
    Archivo(PathBuf), // Un archivo, se guarda su ruta, no su contenido
}

/// Deja el paquete completo en `destino`, listo para enviarse.
// Hace todo el trabajo del emisor y escribe el paquete en un archivo. No lo envía
pub fn armar_paquete(
    contenido: &Contenido, // Qué enviar
    publica_receptor: &RsaPublicKey, // Con ella se cifra la llave de Camellia
    emisor: &Identidad, // Con su privada se firma
    destino: &Path, // Dónde dejar el paquete armado
    avisar: &mut dyn FnMut(Avance), // Función a la que se le reporta cada paso y el avance
) -> Result<(), ErrorCanal> {
    todo!("issue #5")
}
