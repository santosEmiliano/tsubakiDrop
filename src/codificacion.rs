// [Tsubaki-JW8LRY]

// [Tsubaki-C84HJL]
pub fn lp(campos: &[&[u8]]) -> Vec<u8> {
    let mut salida = Vec::new();
    for campo in campos {
        let largo = u32::try_from(campo.len()).expect("campo de más de 4 GiB");
        salida.extend_from_slice(&largo.to_be_bytes());
        salida.extend_from_slice(campo);
    }
    salida
}

#[cfg(test)]
mod pruebas {
    use super::*;

    #[test]
    fn antepone_el_largo() {
        assert_eq!(lp(&[b"ab", b""]), [0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0]);
    }

    #[test]
    fn no_confunde_los_cortes() {
        assert_ne!(lp(&[b"ab", b"c"]), lp(&[b"a", b"bc"]));
    }
}
