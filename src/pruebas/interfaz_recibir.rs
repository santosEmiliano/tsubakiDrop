use super::*;
use tsubakidrop::acuse::Acuse;

fn acuse(ok: bool, paso_fallido: Option<&str>) -> Acuse {
    Acuse { id: String::new(), sha512_paquete: String::new(), ok, paso_fallido: paso_fallido.map(String::from), eventos: Vec::new(), firma: String::new() }
}

fn validando(defensa: bool) -> PantallaRecibir {
    let mut p = PantallaRecibir { defensa, ..Default::default() };
    p.aceptar("192.168.1.57".into(), 100, 0.0);
    p
}

#[test]
fn sin_modo_defensa_empieza_en_el_9() {
    let p = validando(false);
    assert_eq!(p.filas[0], Fila::Omitido);
    assert_eq!(p.filas[1], Fila::Omitido);
    assert_eq!(p.filas[2], Fila::EnCurso);
    assert_eq!(p.camelia.estado(0), Some(Petalo::Dormido));
    assert_eq!(p.camelia.estado(2), Some(Petalo::EnCurso));
}

#[test]
fn un_fallo_marchita_su_petalo_y_corta_los_demas() {
    let mut p = validando(true);
    p.aplicar(Aviso::Avance(Avance::Paso(Evento::ok("A Anti-repetición", ""))), 1.0);
    p.aplicar(Aviso::Avance(Avance::Paso(Evento::ok("B Firma", ""))), 2.0);
    p.aplicar(Aviso::Avance(Avance::Paso(Evento::fallo("9 Blake2", "el Blake2 no coincide"))), 3.0);

    assert_eq!(p.filas[..3], [Fila::Paso, Fila::Paso, Fila::Fallo]);
    assert!(p.filas[3..].iter().all(|f| *f == Fila::SinSenal));
    assert_eq!(p.camelia.estado(2), Some(Petalo::Marchito));
    assert_eq!(p.siguiente, 3.0 + PAUSA_FALLO);

    p.aplicar(Aviso::Terminado { acuse: acuse(false, Some("9 Blake2")), ruta: None }, 5.0);
    match &p.estado {
        Estado::Fallo { clave, detalle } => {
            assert_eq!(clave, "9");
            assert_eq!(detalle, "el Blake2 no coincide");
        }
        _ => panic!("debió quedar en Fallo"),
    }
}

#[test]
fn sin_modo_defensa_pasan_cinco_validaciones() {
    let mut p = validando(false);
    for paso in &PASOS_RECEPTOR[2..] {
        p.aplicar(Aviso::Avance(Avance::Paso(Evento::ok(*paso, ""))), 1.0);
    }
    p.aplicar(Aviso::Terminado { acuse: acuse(true, None), ruta: None }, 2.0);
    assert!(matches!(p.estado, Estado::Listo { pasos: 5, .. }));
}

#[test]
fn apagar_el_servidor_no_cambia_el_modo_defensa() {
    let mut p = PantallaRecibir::default();
    p.aplicar(Aviso::Servidor(Some("0.0.0.0:7878".into())), 0.0);
    p.aplicar(Aviso::Servidor(None), 1.0);
    assert!(p.servidor.is_none());
    assert!(p.defensa, "el modo defensa debe seguir encendido");
    assert_eq!(p.camelia.estado(0), Some(Petalo::Lleno));
}

#[test]
fn la_pantalla_sigue_el_emparejamiento() {
    let mut p = PantallaRecibir::default();
    let datos = || ("192.168.1.57".to_string(), "AAAA BBBB".to_string(), "482913".to_string());
    let (ip, huella, codigo) = datos();
    p.aplicar(Aviso::Codigo { ip, huella, codigo }, 0.0);
    assert!(matches!(p.estado, Estado::Emparejando { confirmar: false, .. }));
    let (ip, huella, codigo) = datos();
    p.aplicar(Aviso::ConfirmarCodigo { ip, huella, codigo }, 1.0);
    assert!(matches!(p.estado, Estado::Emparejando { confirmar: true, .. }));
    p.aplicar(Aviso::Emparejado { huella: "AAAA BBBB".into() }, 2.0);
    assert!(matches!(p.estado, Estado::Emparejado { .. }));
    p.aplicar(Aviso::Error("venció".into()), 3.0);
    assert!(matches!(p.estado, Estado::Reposo));
}

#[test]
fn el_codigo_se_muestra_en_dos_grupos() {
    assert_eq!(en_dos_grupos("092157"), "092 157");
    assert_eq!(en_dos_grupos("12"), "12");
    assert_eq!(en_dos_grupos(""), "");
}
