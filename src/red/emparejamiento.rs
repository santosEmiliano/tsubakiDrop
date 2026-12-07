//! Código de 6 dígitos para registrar a un emisor.
//!
//! Sirve para detectar a un atacante en medio. Si alguien cambia una de las llaves por la suya,
//! los dos equipos calculan códigos distintos. Pasos (ver docs/contratos.md):
//! 1. El emisor manda su llave y el compromiso (SHA-256) de un número al azar suyo, sin revelar el número.
//! 2. El receptor contesta con su llave y su propio número al azar.
//! 3. El emisor revela su número y el receptor comprueba que coincida con el compromiso.
//! 4. Cada lado calcula el código, el receptor lo muestra y el emisor lo teclea.
//!
//! El compromiso es lo que impide vulnerar el código, nadie puede elegir su número después de ver el del otro
//! para forzar que salga cierto código.

use crate::codificacion::lp; // Une los campos anteponiendo su largo, para que no se confundan los cortes
use crate::cripto::rsa_llaves; // Para leer la llave del emisor y verificar su firma
use sha2::{Digest, Sha256}; // Sha256: la función hash; Digest: el trait que le da el método digest

/// SHA-256 del nonce del emisor.
// Huella del número aleatorio, para comprometerse con él antes de revelarlo
// &[u8; 32] es un préstamo de exactamente 32 bytes: el compilador no deja pasar otro tamaño
pub fn compromiso(nonce: &[u8; 32]) -> [u8; 32] {
    // digest calcula el hash de una vez; into convierte su resultado en un arreglo normal de 32 bytes
    Sha256::digest(nonce).into()
}

/// El texto del que sale el código, y que el emisor firma al confirmar.
// Está en un solo lugar para que los dos lados (y la firma) usen exactamente los mismos bytes
pub fn texto_a_firmar(
    pem_emisor: &str,
    pem_receptor: &str,
    nonce_emisor: &[u8; 32],
    nonce_receptor: &[u8; 32],
) -> Vec<u8> {
    lp(&[pem_emisor.as_bytes(), pem_receptor.as_bytes(), nonce_emisor, nonce_receptor])
}

/// ¿La firma es del dueño de esa llave pública, sobre ese texto?
// Demuestra que quien pide emparejarse tiene la llave privada, y no solo copió una llave pública ajena.
// Está aquí para que el servidor no tenga que saber de RSA
pub fn firma_valida(pem_emisor: &str, texto: &[u8], firma: &[u8]) -> bool {
    rsa_llaves::publica_desde_pem(pem_emisor)
        .and_then(|publica| rsa_llaves::verificar_pss(&publica, texto, firma)) // Solo si el PEM se pudo leer
        .is_ok() // Cualquier error (PEM ilegible o firma mala) es "no"
}

// Los 6 dígitos que ven las dos personas
// Se toman los primeros 4 bytes del SHA-256 como número, y el residuo entre un millón da de 0 a 999999
pub fn codigo(pem_emisor: &str, pem_receptor: &str, nonce_emisor: &[u8; 32], nonce_receptor: &[u8; 32]) -> String {
    let hash = Sha256::digest(texto_a_firmar(pem_emisor, pem_receptor, nonce_emisor, nonce_receptor));
    // from_be_bytes arma un número con 4 bytes, el primero es el más significativo (big-endian)
    let numero = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
    format!("{:06}", numero % 1_000_000) // {:06} rellena con ceros a la izquierda: 92157 sale como "092157"
}

#[cfg(test)]
mod pruebas { // Solo se compila al correr los tests
    use super::*;

    // Valores calculados aparte con Python (hashlib), para no comparar el código contra sí mismo
    const PEM_E: &str = "PEM-EMISOR";
    const PEM_R: &str = "PEM-RECEPTOR";
    const NONCE_E: [u8; 32] = [1; 32];
    const NONCE_R: [u8; 32] = [2; 32];

    #[test]
    // SHA-256 de 32 ceros
    fn el_compromiso_es_el_sha256_del_nonce() {
        let esperado = "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925";
        assert_eq!(hex::encode(compromiso(&[0; 32])), esperado);
    }

    #[test]
    // El mismo resultado que da la fórmula del contrato escrita en otro lenguaje
    fn el_codigo_sigue_la_formula_del_contrato() {
        assert_eq!(codigo(PEM_E, PEM_R, &NONCE_E, &NONCE_R), "318963");
    }

    #[test]
    // Un número menor a 100000 conserva el cero inicial: siempre son 6 caracteres
    fn el_codigo_conserva_los_ceros_iniciales() {
        assert_eq!(codigo(PEM_E, PEM_R, &[4; 32], &NONCE_R), "092157");
    }

    #[test]
    // Cambiar cualquiera de los cuatro datos, o invertir las llaves, cambia el código
    fn cualquier_cambio_da_otro_codigo() {
        let original = codigo(PEM_E, PEM_R, &NONCE_E, &NONCE_R);
        let mut casi_igual = NONCE_E;
        casi_igual[31] ^= 1; // Un solo bit distinto en el último byte
        for (que, otro) in [
            ("llave del emisor", codigo("PEM-ATACANTE", PEM_R, &NONCE_E, &NONCE_R)),
            ("llave del receptor", codigo(PEM_E, "PEM-ATACANTE", &NONCE_E, &NONCE_R)),
            ("nonce del emisor", codigo(PEM_E, PEM_R, &casi_igual, &NONCE_R)),
            ("nonce del receptor", codigo(PEM_E, PEM_R, &NONCE_E, &casi_igual)),
            ("llaves invertidas", codigo(PEM_R, PEM_E, &NONCE_E, &NONCE_R)),
        ] {
            assert_ne!(original, otro, "no cambió al alterar: {que}");
        }
    }

    #[test]
    // Mover una letra de una llave a la otra no produce el mismo texto: cada campo lleva su largo
    fn el_texto_no_confunde_los_cortes() {
        let a = texto_a_firmar("ab", "c", &NONCE_E, &NONCE_R);
        let b = texto_a_firmar("a", "bc", &NONCE_E, &NONCE_R);
        assert_ne!(a, b);
    }
}
