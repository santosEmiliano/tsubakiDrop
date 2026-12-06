// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Camellia-256-GCM por bloques de 1 MiB.

use crate::error::ErrorCanal; // El tipo de error definido en error.rs
use std::io::{Read, Write}; // Read: de dónde se lee. Write: a dónde se escribe

// llave: 32 bytes 
// prefijo: 7 
// bytes del nonce 
// aad: datos protegidos sin cifrar 
// Lee de claro y escribe en cifrado
pub fn cifrar(llave: &[u8; 32], prefijo: &[u8; 7], aad: &[u8], claro: impl Read, cifrado: impl Write) -> Result<(), ErrorCanal> {
    todo!("issue #3")
}

// Lo inverso. Devuelve error si alguna etiqueta no cuadra
pub fn descifrar(llave: &[u8; 32], prefijo: &[u8; 7], aad: &[u8], cifrado: impl Read, claro: impl Write) -> Result<(), ErrorCanal> {
    todo!("issue #3")
}
