//! Codificación con largo (`lp`): cada campo va junto con cuánto mide.
//! Así "ab" + "c" no se confunde con "a" + "bc" al firmar.

/// Une los campos como `[u32 big-endian con el largo][bytes]`.

/// Función pública que recibe una lista de campos (cada uno es una lista de bytes) y devuelve un solo vector de bytes
pub fn lp(campos: &[&[u8]]) -> Vec<u8> {
    let mut salida = Vec::new(); // Variable modificable con un vector vacío
    for campo in campos { // Ciclo que recorre los campos recibidos como parámetro
        let largo = u32::try_from(campo.len()).expect("campo de más de 4 GiB"); // Cuántos bytes mide el campo, como u32. Si no cabe, el programa se detiene
        salida.extend_from_slice(&largo.to_be_bytes()); // Agrega el largo en 4 bytes (big-endian)
        salida.extend_from_slice(campo); // Agrega el contenido del campo
    }
    salida // Retorna el vector de la salida
}

#[cfg(test)] // Esto indica que lo siguiente solo se debe compilar al correr los tests
mod pruebas { // Módulo no público de pruebas
    use super::*;  // Trae lo del módulo de arriba (la función lp)

    // Verifica que cortar "abc" de dos formas distintas dé resultados distintos

    #[test]
    fn antepone_el_largo() { // Función que verifica que se conatene el largo de cada campo antes de sus bytes
        assert_eq!(lp(&[b"ab", b""]), [0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0]);
    }

    #[test]
    fn no_confunde_los_cortes() { // Función que verifica que el resultado de los dos campos enviados no sean iguales
        assert_ne!(lp(&[b"ab", b"c"]), lp(&[b"a", b"bc"]));
    }
}
