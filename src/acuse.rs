//! Respuesta firmada del receptor.

use crate::codificacion::lp; // La función lp
use crate::cripto::rsa_llaves; // firmar_pss y verificar_pss
use crate::error::ErrorCanal; // Nuestro tipo de error
use base64::{engine::general_purpose::STANDARD, Engine}; // Base64 estándar, como el resto del proyecto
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
            // as_deref() mira dentro del Option sin sacarlo, unwrap_or("") usa texto vacío si es None
            self.paso_fallido.as_deref().unwrap_or("").as_bytes(),
        ];
        for e in &self.eventos { // Recorre los eventos sin quitárselos al acuse (&)
            campos.extend([e.paso.as_bytes(), texto(e.ok), e.detalle.as_bytes()]); // Agrega tres campos por cada evento
        }
        lp(&campos) // Une todo con lp y lo devuelve
    }
}

/// Receptor: Llena `acuse.firma`.
// &mut: Recibe el acuse prestado y puede modificarlo. Ok(()) es "salió bien, sin valor"
pub fn firmar(acuse: &mut Acuse, privada: &RsaPrivateKey) -> Result<(), ErrorCanal> {
    let firma = rsa_llaves::firmar_pss(privada, &acuse.bytes_para_firmar())?; // Firma con PSS los campos unidos con lp, ? devuelve el error si falla
    acuse.firma = STANDARD.encode(firma); // Guarda la firma en base64, como la del paquete
    Ok(()) // Todo salió bien
}

/// Emisor: Comprueba que el acuse venga del receptor.
// Comprueba la firma con la llave pública del receptor. Ok(()) es confiable, Err no
pub fn verificar(acuse: &Acuse, publica: &RsaPublicKey) -> Result<(), ErrorCanal> {
    let firma = STANDARD
        .decode(&acuse.firma) // Regresa la firma de base64 a bytes
        .map_err(|_| ErrorCanal::Formato("la firma del acuse no es base64".to_string()))?; // map_err cambia el error de base64 por el nuestro
    rsa_llaves::verificar_pss(publica, &acuse.bytes_para_firmar(), &firma) // Vuelve a armar los bytes y revisa que la firma sea de ellos
}

#[cfg(test)] // Las pruebas solo se compilan al correr cargo test
#[path = "pruebas/acuse.rs"] // Viven en src/pruebas para que este archivo quede solo con la lógica
mod pruebas;
