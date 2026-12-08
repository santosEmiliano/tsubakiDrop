// [Tsubaki-HR2733]

use crate::codificacion::lp;
use crate::cripto::rsa_llaves;
use sha2::{Digest, Sha256};

// [Tsubaki-GWNQ7K]
pub fn compromiso(nonce: &[u8; 32]) -> [u8; 32] {
    Sha256::digest(nonce).into()
}

// [Tsubaki-SE6NYK]
pub fn texto_a_firmar(
    pem_emisor: &str,
    pem_receptor: &str,
    nonce_emisor: &[u8; 32],
    nonce_receptor: &[u8; 32],
) -> Vec<u8> {
    lp(&[pem_emisor.as_bytes(), pem_receptor.as_bytes(), nonce_emisor, nonce_receptor])
}

// [Tsubaki-EMARDU]
pub fn firma_valida(pem_emisor: &str, texto: &[u8], firma: &[u8]) -> bool {
    rsa_llaves::publica_desde_pem(pem_emisor)
        .and_then(|publica| rsa_llaves::verificar_pss(&publica, texto, firma))
        .is_ok()
}

// [Tsubaki-YT57WT]
pub fn codigo(pem_emisor: &str, pem_receptor: &str, nonce_emisor: &[u8; 32], nonce_receptor: &[u8; 32]) -> String {
    let hash = Sha256::digest(texto_a_firmar(pem_emisor, pem_receptor, nonce_emisor, nonce_receptor));
    let numero = u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]);
    format!("{:06}", numero % 1_000_000)
}

#[cfg(test)]
mod pruebas {
    use super::*;

    const PEM_E: &str = "PEM-EMISOR";
    const PEM_R: &str = "PEM-RECEPTOR";
    const NONCE_E: [u8; 32] = [1; 32];
    const NONCE_R: [u8; 32] = [2; 32];

    #[test]
    fn el_compromiso_es_el_sha256_del_nonce() {
        let esperado = "66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925";
        assert_eq!(hex::encode(compromiso(&[0; 32])), esperado);
    }

    #[test]
    fn el_codigo_sigue_la_formula_del_contrato() {
        assert_eq!(codigo(PEM_E, PEM_R, &NONCE_E, &NONCE_R), "318963");
    }

    #[test]
    fn el_codigo_conserva_los_ceros_iniciales() {
        assert_eq!(codigo(PEM_E, PEM_R, &[4; 32], &NONCE_R), "092157");
    }

    #[test]
    fn cualquier_cambio_da_otro_codigo() {
        let original = codigo(PEM_E, PEM_R, &NONCE_E, &NONCE_R);
        let mut casi_igual = NONCE_E;
        casi_igual[31] ^= 1;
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
    fn el_texto_no_confunde_los_cortes() {
        let a = texto_a_firmar("ab", "c", &NONCE_E, &NONCE_R);
        let b = texto_a_firmar("a", "bc", &NONCE_E, &NONCE_R);
        assert_ne!(a, b);
    }
}
