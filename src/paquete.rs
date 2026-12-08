// [Tsubaki-S5FU9V]

use crate::codificacion::lp;
use serde::{Deserialize, Serialize};

// [Tsubaki-UUTDYD]
pub const VERSION: u32 = 1;
// [Tsubaki-8JALEK]
pub const TAM_BLOQUE: usize = 1024 * 1024;
// [Tsubaki-TJ4A6K]
pub const TAM_ETIQUETA: usize = 16;
// [Tsubaki-N5YNN4]
pub const MAX_ENCABEZADO: usize = 64 * 1024;
// [Tsubaki-KF6VAV]
pub const MAX_CONTENIDO: u64 = 4 * 1024 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]

// [Tsubaki-RC7J3F]
pub struct Encabezado {
    pub version: u32,
    pub id: String,
    pub fecha: String,
    pub nonce: String,
    pub password_cifrado: String,
    pub sha384_original: String,
    pub sha512_cifrado: String,
    pub blake2_password: String,
    pub huella_emisor: String,
    pub firma: String,
}

impl Encabezado {
    // [Tsubaki-SNEC6G]
    pub fn aad(&self) -> Vec<u8> {
        lp(&[self.version.to_string().as_bytes(), self.id.as_bytes(), self.fecha.as_bytes()])
    }

    // [Tsubaki-63WC76]
    pub fn bytes_para_firmar(&self) -> Vec<u8> {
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
mod pruebas {
    use super::*;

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
    fn la_firma_no_se_firma_a_si_misma() {
        let mut otro = ejemplo();
        otro.firma = "distinta".into();
        assert_eq!(otro.bytes_para_firmar(), ejemplo().bytes_para_firmar());
    }

    #[test]
    fn cambiar_un_hash_cambia_lo_firmado_pero_no_el_aad() {
        let mut otro = ejemplo();
        otro.sha384_original = "z".into();
        assert_ne!(otro.bytes_para_firmar(), ejemplo().bytes_para_firmar());
        assert_eq!(otro.aad(), ejemplo().aad());
    }

    #[test]
    fn cambiar_la_fecha_cambia_el_aad() {
        let mut otro = ejemplo();
        otro.fecha = "otra".into();
        assert_ne!(otro.aad(), ejemplo().aad());
    }
}
