// [Tsubaki-4724QR]

use blake2::Blake2b512;
use sha2::{Digest, Sha384, Sha512};
use std::io::{self, Read};
use subtle::ConstantTimeEq;

// [Tsubaki-FF2LXS]
const TAM_PEDAZO: usize = 64 * 1024;

// [Tsubaki-F4MDFZ]
fn hash_por_pedazos<H: Digest>(mut datos: impl Read) -> io::Result<String> {
    let mut hasher = H::new();
    let mut pedazo = vec![0u8; TAM_PEDAZO];

    loop {
        let leidos = match datos.read(&mut pedazo) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&pedazo[..leidos]);
    }

    Ok(hex::encode(hasher.finalize()))
}

// [Tsubaki-N3PWDW]
pub fn sha384_hex(datos: impl Read) -> io::Result<String> {
    hash_por_pedazos::<Sha384>(datos)
}

// [Tsubaki-G3U7EZ]
pub fn sha512_hex(datos: impl Read) -> io::Result<String> {
    hash_por_pedazos::<Sha512>(datos)
}

// [Tsubaki-VFNVFN]
pub fn blake2b_hex(datos: &[u8]) -> String {
    hex::encode(Blake2b512::digest(datos))
}

// [Tsubaki-T7K9DE]
pub fn coincide(esperado: &str, calculado: &str) -> bool {
    esperado.as_bytes().ct_eq(calculado.as_bytes()).into()
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn sha384_de_abc() {
        assert_eq!(
            sha384_hex(&b"abc"[..]).unwrap(),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    fn sha512_de_abc() {
        assert_eq!(
            sha512_hex(&b"abc"[..]).unwrap(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn blake2b_de_abc() {
        assert_eq!(
            blake2b_hex(b"abc"),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    fn hashes_de_un_millon_de_a() {
        let datos = vec![b'a'; 1_000_000];
        assert_eq!(
            sha384_hex(&datos[..]).unwrap(),
            "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985"
        );
        assert_eq!(
            sha512_hex(&datos[..]).unwrap(),
            "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
        );
    }

    #[test]
    fn un_error_de_lectura_se_devuelve() {
        struct LectorRoto;
        impl Read for LectorRoto {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::Other, "disco desconectado"))
            }
        }
        assert!(sha384_hex(LectorRoto).is_err());
        assert!(sha512_hex(LectorRoto).is_err());
    }

    #[test]
    fn coincide_compara_bien() {
        assert!(coincide("abc123", "abc123"));
        assert!(!coincide("abc123", "abc124"));
        assert!(!coincide("abc123", "abc12"));
        assert!(!coincide("abc123", "ABC123"));
    }
}
