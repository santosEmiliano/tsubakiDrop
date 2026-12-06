// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! SHA-384, SHA-512 y Blake2b-512, en hexadecimal minúsculas.

use std::io::{self, Read}; // Read es el trait de "cualquier cosa de la que se puede leer"

// Lee por pedazos y devuelve el hash como texto, o un error de lectura.
pub fn sha384_hex(datos: impl Read) -> io::Result<String> {
    todo!("issue #2")
}

// Igual, para el nonce y los bloques cifrados
pub fn sha512_hex(datos: impl Read) -> io::Result<String> {
    todo!("issue #2")
}

// Recibe bytes ya en memoria porque la llave cifrada es pequeña, no puede fallar
pub fn blake2b_hex(datos: &[u8]) -> String {
    todo!("issue #2")
}

/// Compara en tiempo constante.
// true si los dos hashes son iguales, tardando lo mismo aunque difieran
pub fn coincide(esperado: &str, calculado: &str) -> bool {
    todo!("issue #2")
}
