// [Tsubaki-RAZVF3]

use crate::codificacion::lp;
use crate::cripto::rsa_llaves;
use crate::error::ErrorCanal;
use base64::{engine::general_purpose::STANDARD, Engine};
use crate::evento::Evento;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]

// [Tsubaki-Z3RD27]
pub struct Acuse {
    pub id: String,
    pub sha512_paquete: String,
    pub ok: bool,
    pub paso_fallido: Option<String>,
    pub eventos: Vec<Evento>,
    pub firma: String,
}

// [Tsubaki-UWZWDG]
fn texto(valor: bool) -> &'static [u8] {
    if valor { b"true" } else { b"false" }
}

impl Acuse {
    // [Tsubaki-N56RCD]
    pub fn bytes_para_firmar(&self) -> Vec<u8> {
        let mut campos: Vec<&[u8]> = vec![
            self.id.as_bytes(),
            self.sha512_paquete.as_bytes(),
            texto(self.ok),
            self.paso_fallido.as_deref().unwrap_or("").as_bytes(),
        ];
        for e in &self.eventos {
            campos.extend([e.paso.as_bytes(), texto(e.ok), e.detalle.as_bytes()]);
        }
        lp(&campos)
    }
}

// [Tsubaki-YM4BZG]
pub fn firmar(acuse: &mut Acuse, privada: &RsaPrivateKey) -> Result<(), ErrorCanal> {
    let firma = rsa_llaves::firmar_pss(privada, &acuse.bytes_para_firmar())?;
    acuse.firma = STANDARD.encode(firma);
    Ok(())
}

// [Tsubaki-PN67BP]
pub fn verificar(acuse: &Acuse, publica: &RsaPublicKey) -> Result<(), ErrorCanal> {
    let firma = STANDARD
        .decode(&acuse.firma)
        .map_err(|_| ErrorCanal::Formato("la firma del acuse no es base64".to_string()))?;
    rsa_llaves::verificar_pss(publica, &acuse.bytes_para_firmar(), &firma)
}

#[cfg(test)]
#[path = "pruebas/acuse.rs"]
mod pruebas;
