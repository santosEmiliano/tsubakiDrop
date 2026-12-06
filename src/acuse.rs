// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Respuesta firmada del receptor.

use crate::codificacion::lp; // La función lp
use crate::error::ErrorCanal; // Nuestro tipo de error
use crate::evento::Evento; // Los pasos que se reportan
use rsa::{RsaPrivateKey, RsaPublicKey}; // Tipos de las llaves RSA
use serde::{Deserialize, Serialize};

// Se puede clonar, imprimir en consola, comparar con == y != y serializar y deserializar
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]

// La respuesta que el receptor le manda al emisor
pub struct Acuse {
    pub id: String, // El id del paquete que se recibió
    pub sha512_paquete: String, // Hash de todo lo que llegó
    pub ok: bool, // true si pasó todas las validaciones
    pub paso_fallido: Option<String>, // Option: Some("9 Blake2") si falló, None si no
    pub eventos: Vec<Evento>, // Lista de pasos hechos
    pub firma: String, // Firma del receptor
}

// Convierte true/false a bytes. Sin pub porque solo se usa en este archivo
fn texto(valor: bool) -> &'static [u8] {
    if valor { b"true" } else { b"false" }
}

impl Acuse {
    // Arma los bytes que firma el receptor y verifica el emisor
    pub fn bytes_para_firmar(&self) -> Vec<u8> {
        let mut campos: Vec<&[u8]> = vec![ // vec! crea un vector ya con elementos
            self.id.as_bytes(),
            self.sha512_paquete.as_bytes(),
            texto(self.ok),
            // as_deref() mira dentro del Option sin sacarlo; unwrap_or("") usa texto vacío si es None
            self.paso_fallido.as_deref().unwrap_or("").as_bytes(),
        ];
        for e in &self.eventos { // Recorre los eventos sin quitárselos al acuse (&)
            campos.extend([e.paso.as_bytes(), texto(e.ok), e.detalle.as_bytes()]); // Agrega tres campos por cada evento
        }
        lp(&campos) // Une todo con lp y lo devuelve
    }
}

/// Receptor: llena `acuse.firma`.
// Pendiente. &mut: recibe el acuse prestado y puede modificarlo. Ok(()) sería "salió bien, sin valor"
pub fn firmar(acuse: &mut Acuse, privada: &RsaPrivateKey) -> Result<(), ErrorCanal> {
    todo!("issue #8")
}

/// Emisor: comprueba que el acuse venga del receptor.
// Pendiente. Comprobará la firma con la llave pública del receptor
pub fn verificar(acuse: &Acuse, publica: &RsaPublicKey) -> Result<(), ErrorCanal> {
    todo!("issue #8")
}
