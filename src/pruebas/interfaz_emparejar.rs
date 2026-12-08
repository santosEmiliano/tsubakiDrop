use super::*;
use crate::interfaz::receptor::{Aviso, Orden, Receptor};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

fn carpeta() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("tsubakidrop-emparejar-ui-{}", uuid::Uuid::new_v4()))
}

fn llaves() -> &'static (Arc<Identidad>, Arc<Identidad>) {
    static LLAVES: OnceLock<(Arc<Identidad>, Arc<Identidad>)> = OnceLock::new();
    LLAVES.get_or_init(|| {
        let nueva = || {
            let dir = carpeta();
            let identidad = Identidad::cargar_o_generar(&dir).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            Arc::new(identidad)
        };
        (nueva(), nueva())
    })
}

fn receptor_encendido() -> (Receptor, Destino) {
    let (propias, _) = llaves();
    let copia = Identidad { privada: propias.privada.clone(), publica: propias.publica.clone() };
    let receptor = Receptor::iniciar(copia, carpeta(), carpeta(), egui::Context::default());
    receptor.ordenar(Orden::Encender { direccion: "127.0.0.1:0".into(), anuncio: None });
    let direccion = esperar_aviso(&receptor, |a| match a {
        Aviso::Servidor(Some(d)) => Some(d),
        _ => None,
    });
    let puerto = direccion.rsplit(':').next().unwrap().parse().unwrap();
    (receptor, Destino { nombre: "prueba".into(), ip: Ipv4Addr::LOCALHOST, puerto, huella: None })
}

fn esperar_aviso<T>(receptor: &Receptor, sacar: impl Fn(Aviso) -> Option<T>) -> T {
    let limite = Instant::now() + Duration::from_secs(30);
    while Instant::now() < limite {
        for aviso in receptor.avisos() {
            if let Some(valor) = sacar(aviso) {
                return valor;
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("no llegó el aviso esperado");
}

fn esperar_fase(e: &mut Emparejamiento, cumple: impl Fn(&Fase) -> bool) {
    let limite = Instant::now() + Duration::from_secs(30);
    while !cumple(&e.fase) {
        assert!(Instant::now() < limite, "se quedó en {:?}", e.fase);
        thread::sleep(Duration::from_millis(10));
        e.revisar();
    }
}

fn hasta_teclear(receptor: &Receptor, destino: Destino) -> (Emparejamiento, String) {
    let mut e = Emparejamiento::iniciar(destino, Arc::clone(&llaves().1), None, egui::Context::default());
    esperar_fase(&mut e, |f| matches!(f, Fase::Teclear { .. }));
    let codigo = esperar_aviso(receptor, |a| match a {
        Aviso::Codigo { codigo, .. } => Some(codigo),
        _ => None,
    });
    (e, codigo)
}

#[test]
fn el_emisor_se_empareja_con_el_codigo_correcto() {
    let (receptor, destino) = receptor_encendido();
    let (mut e, codigo) = hasta_teclear(&receptor, destino);
    assert_eq!(e.pem_receptor(), None);

    e.tecleado = "000000".to_string();
    if codigo == "000000" {
        e.tecleado = "111111".to_string();
    }
    e.confirmar(egui::Context::default());
    assert_eq!(e.fase, Fase::Teclear { no_coincide: true });
    thread::sleep(Duration::from_millis(200));
    assert!(!receptor.avisos().iter().any(|a| matches!(a, Aviso::ConfirmarCodigo { .. })), "no debió mandarse nada");

    e.tecleado = codigo;
    e.confirmar(egui::Context::default());
    assert_eq!(e.fase, Fase::Confirmando);
    esperar_aviso(&receptor, |a| matches!(a, Aviso::ConfirmarCodigo { .. }).then_some(()));
    receptor.ordenar(Orden::Emparejamiento { aprobar: true });
    esperar_fase(&mut e, |f| *f == Fase::Emparejado);
    let esperado = rsa_llaves::publica_a_pem(&llaves().0.publica).unwrap();
    assert_eq!(e.pem_receptor(), Some(esperado.as_str()));
    receptor.ordenar(Orden::Apagar);
}

#[test]
fn el_emisor_se_entera_del_rechazo() {
    let (receptor, destino) = receptor_encendido();
    let (mut e, codigo) = hasta_teclear(&receptor, destino);
    e.tecleado = codigo;
    e.confirmar(egui::Context::default());
    esperar_aviso(&receptor, |a| matches!(a, Aviso::ConfirmarCodigo { .. }).then_some(()));
    receptor.ordenar(Orden::Emparejamiento { aprobar: false });
    esperar_fase(&mut e, |f| matches!(f, Fase::Fallo(_)));
    assert_eq!(e.pem_receptor(), None);
    receptor.ordenar(Orden::Apagar);
}

#[test]
fn sin_receptor_termina_en_fallo() {
    let puerto = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let destino = Destino { nombre: "nadie".into(), ip: Ipv4Addr::LOCALHOST, puerto, huella: None };
    let mut e = Emparejamiento::iniciar(destino, Arc::clone(&llaves().1), None, egui::Context::default());
    esperar_fase(&mut e, |f| matches!(f, Fase::Fallo(_)));
    assert!(matches!(&e.fase, Fase::Fallo(m) if m.contains("no se pudo conectar")), "fase: {:?}", e.fase);
    e.confirmar(egui::Context::default());
    assert!(matches!(e.fase, Fase::Fallo(_)));
}

#[test]
fn el_campo_solo_admite_seis_digitos() {
    let limpiar = |t: &str| {
        let mut texto = t.to_string();
        solo_digitos(&mut texto);
        texto
    };
    assert_eq!(limpiar("482 913"), "482913");
    assert_eq!(limpiar("4a8-2ñ9134567"), "482913");
    assert_eq!(limpiar("hola"), "");
}
