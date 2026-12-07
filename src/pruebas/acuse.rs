//! Pruebas de `acuse.rs`: Firma y verificación del acuse.

use super::*; // Trae todo lo de acuse.rs, también lo privado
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
// Firmar solo llena la firma: Los demás campos quedan igual
fn firmar_no_cambia_lo_demas() {
    let mut acuse = acuse_de_prueba();
    firmar(&mut acuse, &receptor().privada).unwrap();
    assert!(!acuse.firma.is_empty());
    assert_eq!(Acuse { firma: String::new(), ..acuse }, acuse_de_prueba()); // ..acuse copia el resto de los campos
}

// Un acuse ya firmado por el receptor de las pruebas
fn acuse_firmado() -> Acuse {
    let mut acuse = acuse_de_prueba();
    firmar(&mut acuse, &receptor().privada).unwrap();
    acuse
}

#[test]
// El acuse tal como lo firmó el receptor pasa
fn un_acuse_intacto_pasa() {
    assert!(verificar(&acuse_firmado(), &receptor().publica).is_ok());
}

#[test]
// Cambiar cualquier campo después de firmar rompe la firma. Es lo que haría alguien en medio
fn un_acuse_modificado_no_pasa() {
    type Cambio = fn(&mut Acuse); // Alias: Una función que modifica el acuse
    // Cada caso: Nombre y el cambio que se le hace al acuse
    let casos: [(&str, Cambio); 6] = [
        ("ok", |a| a.ok = true), // Un fallo convertido en "todo llegó bien"
        ("paso_fallido", |a| a.paso_fallido = None),
        ("id", |a| a.id.push('x')),
        ("sha512_paquete", |a| a.sha512_paquete = "00".repeat(64)),
        ("detalle de un evento", |a| a.eventos[1].detalle = "coincide".into()),
        ("evento quitado", |a| { a.eventos.pop(); }),
    ];
    for (caso, cambiar) in casos {
        let mut acuse = acuse_firmado();
        cambiar(&mut acuse); // Se altera después de firmar
        assert!(verificar(&acuse, &receptor().publica).is_err(), "{caso}: debió fallar");
    }
}

#[test]
// Un acuse firmado con otra llave no pasa con la pública del receptor
fn la_firma_de_otra_llave_no_pasa() {
    let dir = std::env::temp_dir().join(format!("tsubakidrop-acuse-{}", uuid::Uuid::new_v4()));
    let atacante = Identidad::cargar_o_generar(&dir).unwrap(); // Llaves de alguien más
    let mut acuse = acuse_de_prueba();
    firmar(&mut acuse, &atacante.privada).unwrap();
    assert!(verificar(&acuse, &receptor().publica).is_err());
}

#[test]
// Una firma vacía o que no es base64 da error, sin panic
fn una_firma_basura_no_pasa() {
    for basura in ["", "esto no es base64!", "ZmlybWE="] { // El último sí es base64, pero no es una firma
        let acuse = Acuse { firma: basura.into(), ..acuse_de_prueba() };
        assert!(verificar(&acuse, &receptor().publica).is_err(), "{basura:?}: debió fallar");
    }
}
