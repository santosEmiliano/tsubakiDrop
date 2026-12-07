// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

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
// &mut: recibe el acuse prestado y puede modificarlo. Ok(()) es "salió bien, sin valor"
pub fn firmar(acuse: &mut Acuse, privada: &RsaPrivateKey) -> Result<(), ErrorCanal> {
    let firma = rsa_llaves::firmar_pss(privada, &acuse.bytes_para_firmar())?; // Firma con PSS los campos unidos con lp; ? devuelve el error si falla
    acuse.firma = STANDARD.encode(firma); // Guarda la firma en base64, como la del paquete
    Ok(()) // Todo salió bien
}

/// Emisor: comprueba que el acuse venga del receptor.
// Pendiente. Comprobará la firma con la llave pública del receptor
pub fn verificar(acuse: &Acuse, publica: &RsaPublicKey) -> Result<(), ErrorCanal> {
    todo!("issue #8")
}

#[cfg(test)] // Solo se compila al correr las pruebas
mod pruebas {
    use super::*; // Trae todo lo de este archivo
    use crate::cripto::rsa_llaves::Identidad; // Par de llaves del receptor
    use std::sync::OnceLock; // Valor que se calcula una sola vez y se comparte entre pruebas

    // Generar una llave de 3072 bits tarda, así que todas las pruebas comparten la misma
    fn receptor() -> &'static Identidad {
        static LLAVES: OnceLock<Identidad> = OnceLock::new();
        LLAVES.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("tsubakidrop-acuse-{}", uuid::Uuid::new_v4())); // Carpeta nueva para no chocar
            Identidad::cargar_o_generar(&dir).expect("no se pudieron generar las llaves de prueba")
        })
    }

    // Un acuse de fallo con dos eventos, sin firma
    fn acuse_de_prueba() -> Acuse {
        Acuse {
            id: "abc123".into(),
            sha512_paquete: "ff".repeat(64), // 128 caracteres, como un SHA-512 en hex
            ok: false,
            paso_fallido: Some("9 Blake2".into()),
            eventos: vec![Evento::ok("B Firma", "coincide"), Evento { paso: "9 Blake2".into(), ok: false, detalle: "no coincide".into() }],
            firma: String::new(),
        }
    }

    #[test]
    // La firma queda en base64 y se comprueba con la pública del receptor sobre los mismos bytes
    fn la_firma_se_comprueba_con_la_publica() {
        let mut acuse = acuse_de_prueba();
        firmar(&mut acuse, &receptor().privada).unwrap();
        let firma = STANDARD.decode(&acuse.firma).expect("la firma debe ser base64"); // Regresa la firma a bytes
        rsa_llaves::verificar_pss(&receptor().publica, &acuse.bytes_para_firmar(), &firma).unwrap();
    }

    #[test]
    // Firmar solo llena la firma: los demás campos quedan igual
    fn firmar_no_cambia_lo_demas() {
        let mut acuse = acuse_de_prueba();
        firmar(&mut acuse, &receptor().privada).unwrap();
        assert!(!acuse.firma.is_empty());
        assert_eq!(Acuse { firma: String::new(), ..acuse }, acuse_de_prueba()); // ..acuse copia el resto de los campos
    }
}
