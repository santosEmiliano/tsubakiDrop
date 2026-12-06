//! SHA-384, SHA-512 y Blake2b-512, en hexadecimal minúsculas.

use blake2::Blake2b512; // Blake2b con resultado de 512 bits (64 bytes)
use sha2::{Digest, Sha384, Sha512}; // Digest es el trait que comparten todos los hashes: new, update y finalize
use std::io::{self, Read}; // Read es el trait de "cualquier cosa de la que se puede leer"
use subtle::ConstantTimeEq; // Para comparar sin que el tiempo delate en qué posición difieren

const TAM_PEDAZO: usize = 64 * 1024; // 64 KiB: lo que se lee de una vez. Así un archivo de 2 GB nunca está completo en memoria

// Función genérica que hace el trabajo para cualquier hash. <H: Digest> significa "H es cualquier tipo que cumpla Digest",
// así SHA-384 y SHA-512 usan el mismo código y solo cambia el H. Sin pub porque solo se usa en este archivo
fn hash_por_pedazos<H: Digest>(mut datos: impl Read) -> io::Result<String> {
    let mut hasher = H::new(); // Hash vacío, listo para ir recibiendo datos
    let mut pedazo = vec![0u8; TAM_PEDAZO]; // Espacio donde cae cada pedazo leído, lleno de ceros al inicio

    loop { // Ciclo infinito: se sale con break cuando ya no hay nada que leer
        // read llena `pedazo` con lo que pueda y dice cuántos bytes leyó
        let leidos = match datos.read(&mut pedazo) {
            Ok(0) => break, // 0 bytes significa que se acabaron los datos
            Ok(n) => n, // Se leyeron n bytes
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue, // El sistema interrumpió la lectura, se intenta de nuevo
            Err(e) => return Err(e), // Un error de verdad (disco, red): se devuelve a quien llamó
        };
        hasher.update(&pedazo[..leidos]); // Solo los primeros `leidos` bytes, el resto del pedazo es basura de la vuelta anterior
    }

    // finalize entrega los bytes del hash y hex::encode los convierte a texto hexadecimal en minúsculas
    Ok(hex::encode(hasher.finalize()))
}

// Lee por pedazos y devuelve el hash como texto, o un error de lectura.
pub fn sha384_hex(datos: impl Read) -> io::Result<String> {
    hash_por_pedazos::<Sha384>(datos) // ::<Sha384> le dice a la función genérica qué hash usar
}

// Igual, para el nonce y los bloques cifrados
pub fn sha512_hex(datos: impl Read) -> io::Result<String> {
    hash_por_pedazos::<Sha512>(datos)
}

// Recibe bytes ya en memoria porque la llave cifrada es pequeña, no puede fallar
pub fn blake2b_hex(datos: &[u8]) -> String {
    hex::encode(Blake2b512::digest(datos)) // digest hace new + update + finalize de una sola vez
}

/// Compara en tiempo constante.
// true si los dos hashes son iguales, tardando lo mismo aunque difieran
pub fn coincide(esperado: &str, calculado: &str) -> bool {
    // Un == normal se detiene en el primer carácter distinto, y midiendo cuánto tarda un atacante podría adivinar
    // el hash carácter por carácter. ct_eq siempre revisa todos los bytes. Devuelve un Choice y .into() lo vuelve bool
    esperado.as_bytes().ct_eq(calculado.as_bytes()).into()
}

#[cfg(test)] // Solo se compila al correr los tests
mod pruebas {
    use super::*; // Trae todo lo de este archivo

    // Los valores esperados son vectores de prueba oficiales: NIST (FIPS 180-2) para SHA y RFC 7693 para Blake2b.
    // Si nuestra función da lo mismo que el estándar, está bien implementada

    #[test]
    // SHA-384 de "abc"
    fn sha384_de_abc() {
        // b"abc" son los bytes del texto; &b"abc"[..] los presta como algo que se puede leer (Read)
        assert_eq!(
            sha384_hex(&b"abc"[..]).unwrap(),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
    }

    #[test]
    // SHA-512 de "abc"
    fn sha512_de_abc() {
        assert_eq!(
            sha512_hex(&b"abc"[..]).unwrap(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    // Blake2b-512 de "abc"
    fn blake2b_de_abc() {
        assert_eq!(
            blake2b_hex(b"abc"),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
    }

    #[test]
    // Un millón de letras "a": mide más que un pedazo de lectura, así que prueba que leer por pedazos da el mismo hash
    fn hashes_de_un_millon_de_a() {
        let datos = vec![b'a'; 1_000_000]; // Vector con un millón de bytes 'a'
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
    // Un error al leer (como un archivo que se desconecta) se devuelve como error, no hace panic
    fn un_error_de_lectura_se_devuelve() {
        struct LectorRoto; // Lector de mentira que siempre falla
        impl Read for LectorRoto {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::Other, "disco desconectado"))
            }
        }
        assert!(sha384_hex(LectorRoto).is_err());
        assert!(sha512_hex(LectorRoto).is_err());
    }

    #[test]
    // coincide da true solo si los dos textos son exactamente iguales
    fn coincide_compara_bien() {
        assert!(coincide("abc123", "abc123"));
        assert!(!coincide("abc123", "abc124")); // Cambia el último carácter
        assert!(!coincide("abc123", "abc12")); // Distinto largo
        assert!(!coincide("abc123", "ABC123")); // Los hashes van en minúsculas: en mayúsculas ya no es el mismo texto
    }
}
