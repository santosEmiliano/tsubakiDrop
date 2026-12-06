//! Encabezado del paquete. Después de él van los bloques cifrados.

use crate::codificacion::lp; // La función lp de codificacion.rs
use serde::{Deserialize, Serialize}; // Para convertir el struct a JSON y de regreso

pub const VERSION: u32 = 1; // Versión del formato del paquete
pub const TAM_BLOQUE: usize = 1024 * 1024; // 1 MiB, que es el tamaño de cada bloque que se cifra
pub const TAM_ETIQUETA: usize = 16; // Bytes de la etiqueta GCM que lleva cada bloque
pub const MAX_ENCABEZADO: usize = 64 * 1024; // 64 KiB, más que eso se considera un paquete inválido
pub const MAX_CONTENIDO: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB, lo más grande que se puede enviar

// El struct es clonable, imprimible en consola, comparable con == y !=, 
// serializable y deserializable ya que se mandará como parte del paquete
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]

// Datos que van antes de los bloques cifrados, esto datos viajan visibles
pub struct Encabezado {
    pub version: u32, // Versión del formato
    pub id: String, // Identificador único del envío
    pub fecha: String, // Cuándo se armó
    pub nonce: String, // Prefijo de 7 bytes del nonce, en base64
    pub password_cifrado: String, // Llave de Camellia cifrada con la pública del receptor
    pub sha384_original: String, // Hash del archivo antes de cifrar
    pub sha512_cifrado: String, // Hash del nonce y los bloques cifrados
    pub blake2_password: String, // Hash de la llave cifrada
    pub huella_emisor: String, // Identifica la llave pública de quien envía
    pub firma: String, // Firma del emisor sobre todos los campos de arriba
}

impl Encabezado { // Métodos del Encabezado
    /// Datos asociados de GCM, iguales en cada bloque.
    // &self es este encabezado, devuelve los datos que GCM protege sin cifrar
    pub fn aad(&self) -> Vec<u8> {
        // Retorna solo versión, id y fecha, unidos con lp
        lp(&[self.version.to_string().as_bytes(), self.id.as_bytes(), self.fecha.as_bytes()])
    }

    /// Todo menos la firma, tal como va en el JSON.
    // Devuelve los bytes exactos que se firman y que se verifican
    pub fn bytes_para_firmar(&self) -> Vec<u8> {
        // as_bytes() convierte cada texto a bytes, aquí la firma no se incluye
        lp(&[
            self.version.to_string().as_bytes(),
            self.id.as_bytes(),
            self.fecha.as_bytes(),
            self.nonce.as_bytes(),
            self.password_cifrado.as_bytes(),
            self.sha384_original.as_bytes(),
            self.sha512_cifrado.as_bytes(),
            self.blake2_password.as_bytes(),
            self.huella_emisor.as_bytes(),
        ])
    }
}

#[cfg(test)]
mod pruebas { // Solo se compila al correr los tests
    use super::*; // Trae todo lo de este archivo

    // Crea un encabezado de mentira para las pruebas
    fn ejemplo() -> Encabezado {
        Encabezado {
            version: VERSION,
            id: "id".into(),
            fecha: "fecha".into(),
            nonce: "n".into(),
            password_cifrado: "p".into(),
            sha384_original: "a".into(),
            sha512_cifrado: "b".into(),
            blake2_password: "c".into(),
            huella_emisor: "h".into(),
            firma: "f".into(),
        }
    }

    #[test]
    // Cambiar la firma no debe cambiar lo que se firma
    fn la_firma_no_se_firma_a_si_misma() {
        let mut otro = ejemplo();
        otro.firma = "distinta".into();
        assert_eq!(otro.bytes_para_firmar(), ejemplo().bytes_para_firmar());
    }

    #[test]
    // Un hash cambiado altera lo firmado, pero no el aad
    fn cambiar_un_hash_cambia_lo_firmado_pero_no_el_aad() {
        let mut otro = ejemplo();
        otro.sha384_original = "z".into();
        assert_ne!(otro.bytes_para_firmar(), ejemplo().bytes_para_firmar());
        assert_eq!(otro.aad(), ejemplo().aad());
    }

    #[test]
    // La fecha sí es parte del aad
    fn cambiar_la_fecha_cambia_el_aad() {
        let mut otro = ejemplo();
        otro.fecha = "otra".into();
        assert_ne!(otro.aad(), ejemplo().aad());
    }
}
