// [Tsubaki-8S6C2R]

use serde::{Deserialize, Serialize};

// [Tsubaki-4EEBDP]
pub const PASOS_EMISOR: [&str; 6] = ["2 Captura", 
    "3 SHA-384", 
    "4 Cifrado", 
    "5 SHA-512", 
    "6 Blake2", 
    "Firma"
];

// [Tsubaki-VY9EKX]
pub const PASOS_RECEPTOR: [&str; 7] = [
    "A Anti-repetición",
    "B Firma",
    "9 Blake2",
    "10 Extracción",
    "11 SHA-512",
    "12 Descifrado",
    "13 SHA-384",
];

// [Tsubaki-V4WNEX]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evento {
    pub paso: String,
    pub ok: bool,
    pub detalle: String,
}

impl Evento {
    // [Tsubaki-5YK65A]
    pub fn ok(paso: impl Into<String>, detalle: impl Into<String>) -> Self {
        Self { paso: paso.into(), ok: true, detalle: detalle.into() }
    }

    // [Tsubaki-VT7VM2]
    pub fn fallo(paso: impl Into<String>, detalle: impl Into<String>) -> Self {
        Self { paso: paso.into(), ok: false, detalle: detalle.into() }
    }
}

// [Tsubaki-LKJRU8]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Avance {
    Paso(Evento),
    Bytes { hechos: u64, total: u64 },
}
