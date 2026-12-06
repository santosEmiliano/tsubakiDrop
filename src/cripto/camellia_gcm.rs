//! Camellia-256-GCM por bloques de 1 MiB.
//!
//! Cada bloque se cifra aparte con su propio nonce: `prefijo (7) || contador (4, big-endian) || último (1)`.
//! El contador delata bloques movidos o repetidos, y el byte "último" delata si se cortó el final.

use crate::error::ErrorCanal; // El tipo de error
use crate::paquete::{TAM_BLOQUE, TAM_ETIQUETA}; // 1 MiB por bloque y 16 bytes de etiqueta
use aes_gcm::aead::consts::U12; // El número 12 escrito como tipo: el nonce mide 12 bytes
use aes_gcm::aead::{Aead, KeyInit, Payload}; // Aead da encrypt y decrypt; KeyInit crea el cifrador con la llave; Payload junta mensaje y aad
use aes_gcm::AesGcm; // El modo GCM genérico: sirve con cualquier cifrador de bloques de 16 bytes, no solo AES
use camellia::Camellia256; // El cifrador Camellia con llave de 256 bits
use std::io::{self, Read, Write}; // Read: de dónde se lee. Write: a dónde se escribe

// "Camellia-256 en modo GCM con nonce de 12 bytes". type le pone un nombre corto a un tipo largo.
// Aunque el crate se llame aes_gcm, aquí no se usa AES: se le pasa Camellia en su lugar
type CamelliaGcm = AesGcm<Camellia256, U12>;

// llave: 32 bytes
// prefijo: 7
// bytes del nonce
// aad: datos protegidos sin cifrar
pub fn cifrar(llave: &[u8; 32], prefijo: &[u8; 7], aad: &[u8], claro: impl Read, mut cifrado: impl Write) -> Result<(), ErrorCanal> {
    let gcm = CamelliaGcm::new(llave.into()); // into convierte los 32 bytes al tipo de llave que pide la librería

    // por_bloques reparte la entrada en bloques de 1 MiB y nos dice cuál es el último
    // |bloque, contador, ultimo| es una closure: una función que se ejecuta una vez por bloque
    por_bloques(claro, TAM_BLOQUE, |bloque, contador, ultimo| {
        let nonce = armar_nonce(prefijo, contador, ultimo);
        // encrypt cifra el bloque y le pega al final su etiqueta de 16 bytes. El aad no se cifra, pero queda protegido
        // esto último significa que si cambian algo del aad aún así se dan cuenta de que algo cambió
        let sellado = gcm
            .encrypt((&nonce).into(), Payload { msg: bloque, aad })
            .map_err(|_| ErrorCanal::Cripto("no se pudo cifrar un bloque".to_string()))?;
        cifrado.write_all(&sellado)?; // Escribe el bloque cifrado y sigue con el siguiente
        Ok(())
    })?;

    cifrado.flush()?; // Se asegura de que todo lo escrito llegó al archivo
    Ok(())
}

// Lo inverso. Devuelve error si alguna etiqueta no cuadra

// ===============================================================================================
// ============================ HARIM CHECA ESTO PORFAVOOOOOOOOR =================================
//================================================================================================

// Ojo: lo que va escribiendo en `claro` antes de un error queda escrito. Quien llama debe borrar ese archivo si falla
pub fn descifrar(llave: &[u8; 32], prefijo: &[u8; 7], aad: &[u8], cifrado: impl Read, mut claro: impl Write) -> Result<(), ErrorCanal> {
    let gcm = CamelliaGcm::new(llave.into());

    // Cada bloque cifrado mide lo mismo que el original más 16 bytes de etiqueta
    por_bloques(cifrado, TAM_BLOQUE + TAM_ETIQUETA, |bloque, contador, ultimo| {
        // Un pedazo más corto que una etiqueta no puede ser un bloque válido incluyeNDO el caso en el que no se reciba nada
        if bloque.len() < TAM_ETIQUETA {
            return Err(ErrorCanal::Formato("el contenido cifrado está incompleto".to_string()));
        }
        let nonce = armar_nonce(prefijo, contador, ultimo);
        // decrypt revisa la etiqueta ANTES de entregar nada. Si el bloque cambió, se movió, se repitió
        // o el final se cortó, el nonce o los datos no cuadran y da error
        // o alguien ya lo interceptó

        let abierto = gcm
            .decrypt((&nonce).into(), Payload { msg: bloque, aad })
            .map_err(|_| ErrorCanal::Cripto(format!("el bloque {contador} fue alterado o no corresponde")))?;
        claro.write_all(&abierto)?;
        Ok(())
    })?;

    claro.flush()?;
    Ok(())
}

// Arma el nonce de 12 bytes de un bloque, como dice el contrato
fn armar_nonce(prefijo: &[u8; 7], contador: u32, ultimo: bool) -> [u8; 12] {
    let mut nonce = [0u8; 12]; // Arreglo de 12 bytes en cero
    nonce[..7].copy_from_slice(prefijo); // Bytes 0 a 6: el prefijo
    nonce[7..11].copy_from_slice(&contador.to_be_bytes()); // Bytes 7 a 10: el contador en big-endian 
    nonce[11] = ultimo as u8; // Byte 11: 1 si es el último bloque, 0 si no. "as u8" convierte true en 1 y false en 0
    nonce
}

// Lee la entrada en bloques de bytes y llama a procesar con cada uno, avisando si es el último
// Para saber si un bloque es el último hay que intentar leer el siguiente, por eso se guardan dos a la vez
// Una entrada vacía produce un solo bloque vacío marcado como último
fn por_bloques(
    mut entrada: impl Read,
    tam: usize,
    mut procesar: impl FnMut(&[u8], u32, bool) -> Result<(), ErrorCanal>,
) -> Result<(), ErrorCanal> {
    let mut actual = vec![0u8; tam]; // El bloque que toca procesar
    let mut siguiente = vec![0u8; tam]; // El que viene después, leído por adelantado
    let mut n = llenar(&mut entrada, &mut actual)?; // Cuántos bytes trae el bloque actual
    let mut contador: u32 = 0; // Número del bloque, empieza en 0

    loop {
        // Si el bloque actual vino lleno, puede haber más, por lo tanto se lee el siguiente, si vino incompleto, ya no hay nada después
        let m = if n == tam { llenar(&mut entrada, &mut siguiente)? } else { 0 };
        let ultimo = m == 0; // Si después no vino nada, este es el último

        procesar(&actual[..n], contador, ultimo)?; // Solo los primeros n bytes, el resto es basura de la vuelta anterior
        if ultimo {
            return Ok(());
        }

        std::mem::swap(&mut actual, &mut siguiente); // Intercambia los dos espacios, el siguiente pasa a ser el actual, sin copiar bytes
        n = m;
        // checked_add suma pero devuelve None si se pasa del máximo de u32, en vez de dar la vuelta a 0 y repetir nonces
        contador = contador
            .checked_add(1)
            .ok_or_else(|| ErrorCanal::Formato("el contenido tiene demasiados bloques".to_string()))?;
    }
}

// Lee hasta llenar buf o hasta que se acaben los datos, y dice cuántos bytes quedaron
// Un solo read puede entregar menos de lo pedido (sobre todo en la red), por eso se repite
fn llenar(entrada: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0; // Bytes leídos hasta ahora
    while total < buf.len() {
        match entrada.read(&mut buf[total..]) { // Lee en la parte que falta llenar
            Ok(0) => break, // Se acabaron los datos
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue, // Interrupción del sistema, se intenta de nuevo
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

#[cfg(test)] // Solo se compila al correr los tests
mod pruebas {
    use super::*; // Trae todo lo de este archivo
    use crate::paquete::{TAM_BLOQUE, TAM_ETIQUETA}; // 1 MiB por bloque y 16 bytes de etiqueta

    const LLAVE: [u8; 32] = [1; 32]; // Llave de prueba: 32 bytes iguales a 1
    const PREFIJO: [u8; 7] = [2; 7]; // Prefijo del nonce de prueba
    const AAD: &[u8] = b"version 1, id abc, fecha hoy"; // Datos asociados de prueba

    // Datos de prueba de `n` bytes que no son todos iguales, para que un error de orden sí se note
    fn datos(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 % 251) as u8).collect()
    }

    // Atajo: cifra en memoria y devuelve los bytes cifrados
    fn cifrar_vec(claro: &[u8]) -> Vec<u8> {
        let mut salida = Vec::new(); // Un Vec<u8> sirve como "lugar donde escribir" (Write)
        cifrar(&LLAVE, &PREFIJO, AAD, claro, &mut salida).unwrap();
        salida
    }

    // Atajo: descifra en memoria y devuelve el resultado, o el error
    fn descifrar_vec(cifrado: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
        let mut salida = Vec::new();
        descifrar(&LLAVE, &PREFIJO, AAD, cifrado, &mut salida)?;
        Ok(salida)
    }

    #[test]
    // Lo que se cifra se recupera igual, con tamaños justo en los bordes de un bloque
    fn ida_y_vuelta_en_varios_tamanos() {
        for n in [0, 1, TAM_BLOQUE - 1, TAM_BLOQUE, TAM_BLOQUE + 1, 2 * TAM_BLOQUE + 5] {
            let claro = datos(n);
            let cifrado = cifrar_vec(&claro);
            assert_eq!(descifrar_vec(&cifrado).unwrap(), claro, "falló con {n} bytes");
        }
    }

    #[test]
    // Cada bloque suma 16 bytes de etiqueta. Un archivo vacío también lleva un bloque, para que no se pueda quitar todo
    fn tamano_del_cifrado() {
        assert_eq!(cifrar_vec(&[]).len(), TAM_ETIQUETA);
        assert_eq!(cifrar_vec(&datos(TAM_BLOQUE)).len(), TAM_BLOQUE + TAM_ETIQUETA); // Justo 1 MiB es un solo bloque
        assert_eq!(cifrar_vec(&datos(TAM_BLOQUE + 1)).len(), TAM_BLOQUE + 1 + 2 * TAM_ETIQUETA); // Un byte más ya son dos
    }

    #[test]
    // Un mensaje de un solo bloque es GCM normal con el nonce prefijo || 0 || 1: comprueba que el nonce se arma como dice el contrato
    fn el_nonce_sigue_el_contrato() {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        let gcm = CamelliaGcm::new_from_slice(&LLAVE).unwrap();
        let nonce = [2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 0, 1]; // prefijo, contador 0 en 4 bytes, último = 1
        let esperado = gcm.encrypt((&nonce).into(), Payload { msg: b"hola", aad: AAD }).unwrap();
        assert_eq!(cifrar_vec(b"hola"), esperado);
    }

    #[test]
    // Cambiar un solo bit de cualquier bloque hace que falle
    fn detecta_un_byte_alterado() {
        let mut cifrado = cifrar_vec(&datos(TAM_BLOQUE + 100));
        cifrado[TAM_BLOQUE + 50] ^= 1; // Un bit del segundo bloque
        assert!(descifrar_vec(&cifrado).is_err());
    }

    #[test]
    // Con otra llave, otro prefijo u otros datos asociados no se puede descifrar
    fn falla_con_otra_llave_prefijo_o_aad() {
        let cifrado = cifrar_vec(b"secreto");
        let mut salida = Vec::new();
        assert!(descifrar(&[9; 32], &PREFIJO, AAD, &cifrado[..], &mut salida).is_err());
        assert!(descifrar(&LLAVE, &[9; 7], AAD, &cifrado[..], &mut salida).is_err());
        assert!(descifrar(&LLAVE, &PREFIJO, b"otra fecha", &cifrado[..], &mut salida).is_err());
    }

    #[test]
    // Intercambiar dos bloques de lugar se detecta, gracias al contador del nonce
    fn detecta_bloques_cambiados_de_lugar() {
        let cifrado = cifrar_vec(&datos(2 * TAM_BLOQUE + 10));
        let t = TAM_BLOQUE + TAM_ETIQUETA; // Lo que mide un bloque cifrado completo
        let mut cambiado = Vec::new();
        cambiado.extend_from_slice(&cifrado[t..2 * t]); // Segundo bloque primero
        cambiado.extend_from_slice(&cifrado[..t]); // Luego el primero
        cambiado.extend_from_slice(&cifrado[2 * t..]); // El último en su lugar
        assert!(descifrar_vec(&cambiado).is_err());
    }

    #[test]
    // Repetir un bloque también se detecta
    fn detecta_un_bloque_repetido() {
        let cifrado = cifrar_vec(&datos(TAM_BLOQUE + 10));
        let t = TAM_BLOQUE + TAM_ETIQUETA;
        let mut repetido = cifrado[..t].to_vec(); // to_vec copia ese pedazo a un Vec nuevo
        repetido.extend_from_slice(&cifrado); // Primer bloque dos veces
        assert!(descifrar_vec(&repetido).is_err());
    }

    #[test]
    // Quitar el último bloque se detecta, gracias al byte "último" del nonce
    fn detecta_que_falta_el_final() {
        let cifrado = cifrar_vec(&datos(2 * TAM_BLOQUE + 10));
        let t = TAM_BLOQUE + TAM_ETIQUETA;
        assert!(descifrar_vec(&cifrado[..2 * t]).is_err()); // Sin el tercer bloque
        assert!(descifrar_vec(&cifrado[..cifrado.len() - 1]).is_err()); // Sin el último byte
    }

    #[test]
    // Agregar bytes al final también se detecta
    fn detecta_basura_al_final() {
        let mut cifrado = cifrar_vec(b"hola");
        cifrado.extend_from_slice(&[0; 20]);
        assert!(descifrar_vec(&cifrado).is_err());
    }

    #[test]
    // Un cifrado vacío o más corto que una etiqueta es inválido, sin panic
    fn cifrado_vacio_o_muy_corto() {
        assert!(descifrar_vec(&[]).is_err());
        assert!(descifrar_vec(&[0; 5]).is_err());
    }

    #[test]
    // Un error al leer el archivo se devuelve como error
    fn un_error_de_lectura_se_devuelve() {
        struct LectorRoto; // Lector de mentira que siempre falla
        impl Read for LectorRoto {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(std::io::ErrorKind::Other, "disco desconectado"))
            }
        }
        assert!(cifrar(&LLAVE, &PREFIJO, AAD, LectorRoto, Vec::new()).is_err());
        assert!(descifrar(&LLAVE, &PREFIJO, AAD, LectorRoto, Vec::new()).is_err());
    }
}
