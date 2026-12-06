// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Código de 6 dígitos para registrar a un emisor.

/// SHA-256 del nonce del emisor.
// Huella del número aleatorio, para comprometerse con él antes de revelarlo
pub fn compromiso(nonce: &[u8; 32]) -> [u8; 32] {
    todo!("issue #12")
}

// Los 6 dígitos que ven las dos personas
pub fn codigo(pem_emisor: &str, pem_receptor: &str, nonce_emisor: &[u8; 32], nonce_receptor: &[u8; 32]) -> String {
    todo!("issue #12")
}
