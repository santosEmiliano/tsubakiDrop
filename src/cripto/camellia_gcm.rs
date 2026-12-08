// [Tsubaki-UG7LCU]

use crate::error::ErrorCanal;
use crate::paquete::{TAM_BLOQUE, TAM_ETIQUETA};
use aes_gcm::aead::consts::U12;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::AesGcm;
use camellia::Camellia256;
use std::io::{self, Read, Write};

type CamelliaGcm = AesGcm<Camellia256, U12>;

// [Tsubaki-SESFH9]
pub fn cifrar(llave: &[u8; 32], prefijo: &[u8; 7], aad: &[u8], claro: impl Read, mut cifrado: impl Write) -> Result<(), ErrorCanal> {
    let gcm = CamelliaGcm::new(llave.into());

    por_bloques(claro, TAM_BLOQUE, |bloque, contador, ultimo| {
        let nonce = armar_nonce(prefijo, contador, ultimo);
        let sellado = gcm
            .encrypt((&nonce).into(), Payload { msg: bloque, aad })
            .map_err(|_| ErrorCanal::Cripto("no se pudo cifrar un bloque".to_string()))?;
        cifrado.write_all(&sellado)?;
        Ok(())
    })?;

    cifrado.flush()?;
    Ok(())
}

// [Tsubaki-APCT4B]
pub fn descifrar(llave: &[u8; 32], prefijo: &[u8; 7], aad: &[u8], cifrado: impl Read, mut claro: impl Write) -> Result<(), ErrorCanal> {
    let gcm = CamelliaGcm::new(llave.into());

    por_bloques(cifrado, TAM_BLOQUE + TAM_ETIQUETA, |bloque, contador, ultimo| {
        if bloque.len() < TAM_ETIQUETA {
            return Err(ErrorCanal::Formato("el contenido cifrado está incompleto".to_string()));
        }
        let nonce = armar_nonce(prefijo, contador, ultimo);

        let abierto = gcm
            .decrypt((&nonce).into(), Payload { msg: bloque, aad })
            .map_err(|_| ErrorCanal::Cripto(format!("el bloque {contador} fue alterado o no corresponde")))?;
        claro.write_all(&abierto)?;
        Ok(())
    })?;

    claro.flush()?;
    Ok(())
}

// [Tsubaki-3G2M4V]
fn armar_nonce(prefijo: &[u8; 7], contador: u32, ultimo: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..7].copy_from_slice(prefijo);
    nonce[7..11].copy_from_slice(&contador.to_be_bytes());
    nonce[11] = ultimo as u8;
    nonce
}

// [Tsubaki-YX7E59]
fn por_bloques(
    mut entrada: impl Read,
    tam: usize,
    mut procesar: impl FnMut(&[u8], u32, bool) -> Result<(), ErrorCanal>,
) -> Result<(), ErrorCanal> {
    let mut actual = vec![0u8; tam];
    let mut siguiente = vec![0u8; tam];
    let mut n = llenar(&mut entrada, &mut actual)?;
    let mut contador: u32 = 0;

    loop {
        let m = if n == tam { llenar(&mut entrada, &mut siguiente)? } else { 0 };
        let ultimo = m == 0;

        procesar(&actual[..n], contador, ultimo)?;
        if ultimo {
            return Ok(());
        }

        std::mem::swap(&mut actual, &mut siguiente);
        n = m;
        contador = contador
            .checked_add(1)
            .ok_or_else(|| ErrorCanal::Formato("el contenido tiene demasiados bloques".to_string()))?;
    }
}

// [Tsubaki-EB4H72]
fn llenar(entrada: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match entrada.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use crate::paquete::{TAM_BLOQUE, TAM_ETIQUETA};

    const LLAVE: [u8; 32] = [1; 32];
    const PREFIJO: [u8; 7] = [2; 7];
    const AAD: &[u8] = b"version 1, id abc, fecha hoy";

    fn datos(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn cifrar_vec(claro: &[u8]) -> Vec<u8> {
        let mut salida = Vec::new();
        cifrar(&LLAVE, &PREFIJO, AAD, claro, &mut salida).unwrap();
        salida
    }

    fn descifrar_vec(cifrado: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
        let mut salida = Vec::new();
        descifrar(&LLAVE, &PREFIJO, AAD, cifrado, &mut salida)?;
        Ok(salida)
    }

    #[test]
    fn ida_y_vuelta_en_varios_tamanos() {
        for n in [0, 1, TAM_BLOQUE - 1, TAM_BLOQUE, TAM_BLOQUE + 1, 2 * TAM_BLOQUE + 5] {
            let claro = datos(n);
            let cifrado = cifrar_vec(&claro);
            assert_eq!(descifrar_vec(&cifrado).unwrap(), claro, "falló con {n} bytes");
        }
    }

    #[test]
    fn tamano_del_cifrado() {
        assert_eq!(cifrar_vec(&[]).len(), TAM_ETIQUETA);
        assert_eq!(cifrar_vec(&datos(TAM_BLOQUE)).len(), TAM_BLOQUE + TAM_ETIQUETA);
        assert_eq!(cifrar_vec(&datos(TAM_BLOQUE + 1)).len(), TAM_BLOQUE + 1 + 2 * TAM_ETIQUETA);
    }

    #[test]
    fn el_nonce_sigue_el_contrato() {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let gcm = CamelliaGcm::new_from_slice(&LLAVE).unwrap();
        let nonce = [2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 0, 1];
        let esperado = gcm.encrypt((&nonce).into(), Payload { msg: b"hola", aad: AAD }).unwrap();
        assert_eq!(cifrar_vec(b"hola"), esperado);
    }

    #[test]
    fn detecta_un_byte_alterado() {
        let mut cifrado = cifrar_vec(&datos(TAM_BLOQUE + 100));
        cifrado[TAM_BLOQUE + 50] ^= 1;
        assert!(descifrar_vec(&cifrado).is_err());
    }

    #[test]
    fn falla_con_otra_llave_prefijo_o_aad() {
        let cifrado = cifrar_vec(b"secreto");
        let mut salida = Vec::new();
        assert!(descifrar(&[9; 32], &PREFIJO, AAD, &cifrado[..], &mut salida).is_err());
        assert!(descifrar(&LLAVE, &[9; 7], AAD, &cifrado[..], &mut salida).is_err());
        assert!(descifrar(&LLAVE, &PREFIJO, b"otra fecha", &cifrado[..], &mut salida).is_err());
    }

    #[test]
    fn detecta_bloques_cambiados_de_lugar() {
        let cifrado = cifrar_vec(&datos(2 * TAM_BLOQUE + 10));
        let t = TAM_BLOQUE + TAM_ETIQUETA;
        let mut cambiado = Vec::new();
        cambiado.extend_from_slice(&cifrado[t..2 * t]);
        cambiado.extend_from_slice(&cifrado[..t]);
        cambiado.extend_from_slice(&cifrado[2 * t..]);
        assert!(descifrar_vec(&cambiado).is_err());
    }

    #[test]
    fn detecta_un_bloque_repetido() {
        let cifrado = cifrar_vec(&datos(TAM_BLOQUE + 10));
        let t = TAM_BLOQUE + TAM_ETIQUETA;
        let mut repetido = cifrado[..t].to_vec();
        repetido.extend_from_slice(&cifrado);
        assert!(descifrar_vec(&repetido).is_err());
    }

    #[test]
    fn detecta_que_falta_el_final() {
        let cifrado = cifrar_vec(&datos(2 * TAM_BLOQUE + 10));
        let t = TAM_BLOQUE + TAM_ETIQUETA;
        assert!(descifrar_vec(&cifrado[..2 * t]).is_err());
        assert!(descifrar_vec(&cifrado[..cifrado.len() - 1]).is_err());
    }

    #[test]
    fn detecta_basura_al_final() {
        let mut cifrado = cifrar_vec(b"hola");
        cifrado.extend_from_slice(&[0; 20]);
        assert!(descifrar_vec(&cifrado).is_err());
    }

    #[test]
    fn cifrado_vacio_o_muy_corto() {
        assert!(descifrar_vec(&[]).is_err());
        assert!(descifrar_vec(&[0; 5]).is_err());
    }

    #[test]
    fn un_error_de_lectura_se_devuelve() {
        struct LectorRoto;
        impl Read for LectorRoto {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(std::io::ErrorKind::Other, "disco desconectado"))
            }
        }
        assert!(cifrar(&LLAVE, &PREFIJO, AAD, LectorRoto, Vec::new()).is_err());
        assert!(descifrar(&LLAVE, &PREFIJO, AAD, LectorRoto, Vec::new()).is_err());
    }
}
