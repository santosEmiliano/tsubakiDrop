use super::*;
use crate::cripto::rsa_llaves::Identidad;
use std::sync::OnceLock;

fn receptor() -> &'static Identidad {
    static LLAVES: OnceLock<Identidad> = OnceLock::new();
    LLAVES.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("tsubakidrop-acuse-{}", uuid::Uuid::new_v4()));
        Identidad::cargar_o_generar(&dir).expect("no se pudieron generar las llaves de prueba")
    })
}

fn acuse_de_prueba() -> Acuse {
    Acuse {
        id: "abc123".into(),
        sha512_paquete: "ff".repeat(64),
        ok: false,
        paso_fallido: Some("9 Blake2".into()),
        eventos: vec![Evento::ok("B Firma", "coincide"), Evento { paso: "9 Blake2".into(), ok: false, detalle: "no coincide".into() }],
        firma: String::new(),
    }
}

#[test]
fn la_firma_se_comprueba_con_la_publica() {
    let mut acuse = acuse_de_prueba();
    firmar(&mut acuse, &receptor().privada).unwrap();
    let firma = STANDARD.decode(&acuse.firma).expect("la firma debe ser base64");
    rsa_llaves::verificar_pss(&receptor().publica, &acuse.bytes_para_firmar(), &firma).unwrap();
}

#[test]
fn firmar_no_cambia_lo_demas() {
    let mut acuse = acuse_de_prueba();
    firmar(&mut acuse, &receptor().privada).unwrap();
    assert!(!acuse.firma.is_empty());
    assert_eq!(Acuse { firma: String::new(), ..acuse }, acuse_de_prueba());
}

fn acuse_firmado() -> Acuse {
    let mut acuse = acuse_de_prueba();
    firmar(&mut acuse, &receptor().privada).unwrap();
    acuse
}

#[test]
fn un_acuse_intacto_pasa() {
    assert!(verificar(&acuse_firmado(), &receptor().publica).is_ok());
}

#[test]
fn un_acuse_modificado_no_pasa() {
    type Cambio = fn(&mut Acuse);
    let casos: [(&str, Cambio); 6] = [
        ("ok", |a| a.ok = true),
        ("paso_fallido", |a| a.paso_fallido = None),
        ("id", |a| a.id.push('x')),
        ("sha512_paquete", |a| a.sha512_paquete = "00".repeat(64)),
        ("detalle de un evento", |a| a.eventos[1].detalle = "coincide".into()),
        ("evento quitado", |a| { a.eventos.pop(); }),
    ];
    for (caso, cambiar) in casos {
        let mut acuse = acuse_firmado();
        cambiar(&mut acuse);
        assert!(verificar(&acuse, &receptor().publica).is_err(), "{caso}: debió fallar");
    }
}

#[test]
fn la_firma_de_otra_llave_no_pasa() {
    let dir = std::env::temp_dir().join(format!("tsubakidrop-acuse-{}", uuid::Uuid::new_v4()));
    let atacante = Identidad::cargar_o_generar(&dir).unwrap();
    let mut acuse = acuse_de_prueba();
    firmar(&mut acuse, &atacante.privada).unwrap();
    assert!(verificar(&acuse, &receptor().publica).is_err());
}

#[test]
fn una_firma_basura_no_pasa() {
    for basura in ["", "esto no es base64!", "ZmlybWE="] {
        let acuse = Acuse { firma: basura.into(), ..acuse_de_prueba() };
        assert!(verificar(&acuse, &receptor().publica).is_err(), "{basura:?}: debió fallar");
    }
}
