//! Lo que los flujos van contando mientras trabajan.

use serde::{Deserialize, Serialize};

// Lista con los pasos que se ejecutan en el emisor. Es una lista
// constante con exactamente 6 campos
pub const PASOS_EMISOR: [&str; 6] = ["2 Captura", 
    "3 SHA-384", 
    "4 Cifrado", 
    "5 SHA-512", 
    "6 Blake2", 
    "Firma"
];

// Lista con los pasos que se ejecutan en el receptor. Es una lista
// constante con exactamente 7 campos
pub const PASOS_RECEPTOR: [&str; 7] = [
    "A Anti-repetición",
    "B Firma",
    "9 Blake2",
    "10 Extracción",
    "11 SHA-512",
    "12 Descifrado",
    "13 SHA-384",
];

//- #[derive(...)]:
//  - Clone: se puede copiar
//  - Debug: se puede imprimir
//  - PartialEq, Eq: se puede comparar con ==
//  - Serialize, Deserialize: se convierte a JSON y de regreso, porque los eventos viajan en el acuse

/// Una línea de la bitácora, indica qué paso se hizo, si pasó y el detalle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evento {
    pub paso: String,
    pub ok: bool,
    pub detalle: String,
}

// Métodos del módulo de Evento
impl Evento {
    /// Función ok, recibe el paso y un detalle como cualquier cosa que pueda ser convertida a String
    pub fn ok(paso: impl Into<String>, detalle: impl Into<String>) -> Self {
        // Retorna un mismo Evento con el paso en el que esta, ok en true y el detalle que 
        // se mandó como parámetro
        Self { paso: paso.into(), ok: true, detalle: detalle.into() }
        // into significa  "conviértelo al tipo que se necesita aquí"
    }

    /// Función fallo, recibe el paso y un detalle como cualquier cosa que pueda ser convertida a String
    pub fn fallo(paso: impl Into<String>, detalle: impl Into<String>) -> Self {
        // Retorna un mismo Evento con el paso en el que esta, ok en false y el detalle que
        // se mandó como parámetro
        Self { paso: paso.into(), ok: false, detalle: detalle.into() }
        // into significa  "conviértelo al tipo que se necesita aquí"
    }
}

/// Aviso que un flujo manda mientras corre, para que la interfaz lo muestre.
#[derive(Clone, Debug, PartialEq, Eq)] // se puede clonar, imprimir y comparar con ==
pub enum Avance {
    // Un avance puede ser, o un paso completado (de tipo evento, ya sea fallido o con estado ok)
    Paso(Evento),
    // O puede ser un progreso de Bytes mostrando los realizados y el total
    Bytes { hechos: u64, total: u64 },
}
