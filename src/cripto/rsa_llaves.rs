// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Identidad RSA de 3072 bits: OAEP para cifrar, PSS para firmar.

use crate::error::ErrorCanal; // El tipo de error definido en error.rs
use rsa::{RsaPrivateKey, RsaPublicKey}; // Tipos de llave del crate rsa
use std::path::Path; // Path es una ruta de archivo o carpeta

// El par de llaves de este equipo
pub struct Identidad {
    pub privada: RsaPrivateKey, // Nunca sale del equipo, descifra y firma
    pub publica: RsaPublicKey, // Se comparte, cifra y verifica firmas
}

impl Identidad {
    // Lee las llaves de la carpeta, y si no existen, las crea
    pub fn cargar_o_generar(dir: &Path) -> Result<Self, ErrorCanal> {
        todo!("issue #4")
    }
}

// PEM es la llave escrita como texto, para mandarla por la red
pub fn publica_a_pem(p: &RsaPublicKey) -> Result<String, ErrorCanal> {
    todo!("issue #4")
}

// De texto PEM a llave
pub fn publica_desde_pem(pem: &str) -> Result<RsaPublicKey, ErrorCanal> {
    todo!("issue #4")
}

// Resumen corto de una llave pública, para identificarla a simple vista
pub fn huella(p: &RsaPublicKey) -> String {
    todo!("issue #4")
}

// Cierra datos chicos (la llave de Camellia) con una llave pública
pub fn cifrar_oaep(p: &RsaPublicKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
    todo!("issue #4")
}

// Los abre con la privada
pub fn descifrar_oaep(k: &RsaPrivateKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
    todo!("issue #4")
}

// Firma con la privada
pub fn firmar_pss(k: &RsaPrivateKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
    todo!("issue #4")
}

// Comprueba con la pública. Ok(()) es válida, Err es inválida
pub fn verificar_pss(p: &RsaPublicKey, datos: &[u8], firma: &[u8]) -> Result<(), ErrorCanal> {
    todo!("issue #4")
}
