use super::*;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

fn carpeta() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tsubakidrop-interfaz-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn llaves() -> &'static (Identidad, Identidad) {
    static LLAVES: OnceLock<(Identidad, Identidad)> = OnceLock::new();
    LLAVES.get_or_init(|| {
        let receptor = Identidad::cargar_o_generar(&carpeta().join("llaves")).unwrap();
        let emisor = Identidad::cargar_o_generar(&carpeta().join("emisor-demo")).unwrap();
        (receptor, emisor)
    })
}

fn identidad_receptor() -> Identidad {
    let (receptor, _) = llaves();
    Identidad { privada: receptor.privada.clone(), publica: receptor.publica.clone() }
}

fn contexto(modo_defensa: bool) -> ContextoReceptor {
    let (receptor, emisor) = llaves();
    let mut emisores = HashMap::new();
    emisores.insert(rsa_llaves::huella(&emisor.publica), emisor.publica.clone());
    ContextoReceptor {
        identidad: Identidad { privada: receptor.privada.clone(), publica: receptor.publica.clone() },
        emisores,
        vistos: HashSet::new(),
        modo_defensa,
        dir_recibidos: carpeta(),
    }
}

fn probar(escenario: Escenario, modo_defensa: bool) -> Option<String> {
    let (receptor, emisor) = llaves();
    let ruta = carpeta().join("envio.paquete");
    armar_paquete(&Contenido::Texto("hola desde la demo".into()), &receptor.publica, emisor, &ruta, &mut |_| {}).unwrap();
    alterar(&ruta, escenario).unwrap();
    let mut ctx = contexto(modo_defensa);
    let resultado = receptor_flujo::procesar(&ruta, &mut ctx, Utc::now(), &mut |_| {}).unwrap();
    let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    resultado.acuse.paso_fallido
}

#[test]
fn cada_escenario_falla_donde_debe() {
    let casos = [
        (Escenario::SinAlteracion, None, None),
        (Escenario::LlaveAlterada, Some("B Firma"), Some("9 Blake2")),
        (Escenario::CifradoAlterado, Some("11 SHA-512"), Some("11 SHA-512")),
        (Escenario::Sha384Alterado, Some("B Firma"), Some("13 SHA-384")),
        (Escenario::HashesRecalculados, Some("B Firma"), Some("12 Descifrado")),
    ];
    for (escenario, con_defensa, sin_defensa) in casos {
        assert_eq!(probar(escenario, true).as_deref(), con_defensa, "{escenario:?} con modo defensa");
        assert_eq!(probar(escenario, false).as_deref(), sin_defensa, "{escenario:?} sin modo defensa");
    }
}

#[test]
fn los_escenarios_van_en_el_orden_del_diseno() {
    let titulos = Escenario::TODOS.map(Escenario::titulo);
    assert_eq!(
        titulos,
        ["Sin alteración", "Llave cifrada alterada", "Cifrado alterado", "SHA-384 alterado", "Alterado y hashes recalculados"]
    );
}

fn esperar(receptor: &Receptor, vistos: &mut Vec<Aviso>, buscado: impl Fn(&Aviso) -> bool) -> bool {
    let limite = Instant::now() + Duration::from_secs(60);
    while Instant::now() < limite {
        for aviso in receptor.avisos() {
            let es = buscado(&aviso);
            vistos.push(aviso);
            if es {
                return true;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    false
}

#[test]
fn el_hilo_recibe_una_demo_completa() {
    let datos = carpeta();
    let recibidos = carpeta();
    let receptor = Receptor::iniciar(identidad_receptor(), datos.clone(), recibidos.clone(), egui::Context::default());
    let mut avisos = Vec::new();

    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Listo)), "el hilo no cargó sus llaves");
    receptor.ordenar(Orden::Simular(Escenario::SinAlteracion));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::RegistroPendiente { .. })), "no pidió registro");
    receptor.ordenar(Orden::Registro { aprobar: true });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Solicitud { .. })), "no preguntó si se acepta");
    receptor.ordenar(Orden::Responder(true));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Terminado { .. })), "no terminó");

    let Some(Aviso::Terminado { acuse, ruta }) = avisos.pop() else { panic!("el último aviso no es Terminado") };
    assert!(acuse.ok, "falló en {:?}", acuse.paso_fallido);
    let publica = llaves().0.publica.clone();
    tsubakidrop::acuse::verificar(&acuse, &publica).expect("el acuse debió ir firmado");
    let ruta = ruta.expect("debió guardarse");
    assert_eq!(fs::metadata(&ruta).unwrap().len(), TAM_DEMO as u64);

    let pasos = avisos.iter().filter(|a| matches!(a, Aviso::Avance(Avance::Paso(_)))).count();
    let bytes = avisos.iter().filter(|a| matches!(a, Aviso::Avance(Avance::Bytes { .. }))).count();
    assert_eq!(pasos, 7);
    assert!(bytes > 10, "solo hubo {bytes} avisos de avance");

    let _ = fs::remove_dir_all(&datos);
    let _ = fs::remove_dir_all(&recibidos);
}

#[test]
fn rechazar_registro_y_rechazar_envio() {
    let datos = carpeta();
    let recibidos = carpeta();
    let receptor = Receptor::iniciar(identidad_receptor(), datos.clone(), recibidos.clone(), egui::Context::default());
    let mut avisos = Vec::new();
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Listo)));

    receptor.ordenar(Orden::Simular(Escenario::SinAlteracion));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::RegistroPendiente { .. })));
    receptor.ordenar(Orden::Registro { aprobar: false });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Solicitud { .. })));
    receptor.ordenar(Orden::Responder(true));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Terminado { .. })));
    let Some(Aviso::Terminado { acuse, .. }) = avisos.pop() else { panic!("el último aviso no es Terminado") };
    assert_eq!(acuse.paso_fallido.as_deref(), Some("B Firma"));

    receptor.ordenar(Orden::Simular(Escenario::SinAlteracion));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::RegistroPendiente { .. })));
    receptor.ordenar(Orden::Registro { aprobar: true });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Solicitud { .. })));
    receptor.ordenar(Orden::Responder(false));
    thread::sleep(Duration::from_millis(300));
    let paquetes = fs::read_dir(datos.join("demo")).unwrap().filter_map(|e| e.ok()).filter(|e| e.path().extension().is_some_and(|x| x == "paquete")).count();
    assert_eq!(paquetes, 0, "el paquete rechazado debió borrarse");
    assert!(fs::read_dir(&recibidos).map(|d| d.count() == 0).unwrap_or(true), "no debió guardarse nada");

    let _ = fs::remove_dir_all(&datos);
    let _ = fs::remove_dir_all(&recibidos);
}

#[test]
fn el_servidor_recibe_un_envio_por_la_red() {
    let datos = carpeta();
    let recibidos = carpeta();
    let receptor = Receptor::iniciar(identidad_receptor(), datos.clone(), recibidos.clone(), egui::Context::default());
    let mut avisos = Vec::new();

    receptor.ordenar(Orden::Encender { direccion: "127.0.0.1:0".into(), anuncio: None });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Servidor(Some(_)))), "no se encendió");
    let Some(Aviso::Servidor(Some(direccion))) = avisos.pop() else { panic!("el último aviso no es Servidor") };
    let base = format!("http://{direccion}");

    let (llaves_receptor, emisor) = llaves();
    let pem = rsa_llaves::publica_a_pem(&emisor.publica).unwrap();
    let cuerpo = serde_json::json!({ "pem": pem }).to_string();
    assert_eq!(ureq::post(&format!("{base}/registro")).send_string(&cuerpo).unwrap().status(), 202);
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::RegistroPendiente { .. })), "no pidió registro");
    receptor.ordenar(Orden::Registro { aprobar: true });

    let ruta = carpeta().join("envio.paquete");
    armar_paquete(&Contenido::Texto("hola por la red".into()), &llaves_receptor.publica, emisor, &ruta, &mut |_| {}).unwrap();
    let bytes = fs::read(&ruta).unwrap();
    let mandar = |base: &str, bytes: Vec<u8>| {
        let url = format!("{base}/mensaje");
        thread::spawn(move || {
            ureq::post(&url).send_bytes(&bytes).map(|r| r.into_string().unwrap()).map_err(|e| match e {
                ureq::Error::Status(codigo, _) => codigo,
                _ => 0,
            })
        })
    };

    let envio = mandar(&base, bytes.clone());
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Solicitud { .. })), "no preguntó si se acepta");
    receptor.ordenar(Orden::Responder(true));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Terminado { .. })), "no terminó");
    let acuse: Acuse = serde_json::from_str(&envio.join().unwrap().expect("debió responder 200")).unwrap();
    assert!(acuse.ok, "falló en {:?}", acuse.paso_fallido);
    tsubakidrop::acuse::verificar(&acuse, &llaves_receptor.publica).expect("el acuse debió ir firmado");
    assert!(avisos.iter().any(|a| matches!(a, Aviso::Avance(Avance::Bytes { .. }))), "faltó el avance de la descarga");

    let envio = mandar(&base, bytes);
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Solicitud { .. })));
    receptor.ordenar(Orden::Responder(false));
    assert_eq!(envio.join().unwrap().err(), Some(403));
    receptor.ordenar(Orden::Apagar);
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Servidor(None))), "no se apagó");
    let errores: Vec<String> = avisos.iter().filter_map(|a| if let Aviso::Error(e) = a { Some(e.clone()) } else { None }).collect();
    assert!(errores.is_empty(), "la ventana vio errores: {errores:?}");

    let _ = fs::remove_dir_all(&datos);
    let _ = fs::remove_dir_all(&recibidos);
}

#[test]
fn apagar_y_encender_libera_el_puerto() {
    let puerto = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let direccion = format!("0.0.0.0:{puerto}");
    let receptor = Receptor::iniciar(identidad_receptor(), carpeta(), carpeta(), egui::Context::default());
    let mut avisos = Vec::new();
    for vuelta in 1..=2 {
        receptor.ordenar(Orden::Encender { direccion: direccion.clone(), anuncio: None });
        assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Servidor(_))), "vuelta {vuelta}: no contestó");
        let errores: Vec<String> = avisos.iter().filter_map(|a| if let Aviso::Error(e) = a { Some(e.clone()) } else { None }).collect();
        assert!(errores.is_empty(), "vuelta {vuelta}: {errores:?}");
        receptor.ordenar(Orden::Apagar);
        assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Servidor(None))), "vuelta {vuelta}: no se apagó");
    }
}

#[test]
fn emparejar_por_la_red_aprueba_la_llave() {
    use tsubakidrop::red::cliente::Cliente;
    let datos = carpeta();
    let recibidos = carpeta();
    let receptor = Receptor::iniciar(identidad_receptor(), datos.clone(), recibidos.clone(), egui::Context::default());
    let mut avisos = Vec::new();
    receptor.ordenar(Orden::Encender { direccion: "127.0.0.1:0".into(), anuncio: None });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Servidor(Some(_)))), "no se encendió");
    let Some(Aviso::Servidor(Some(direccion))) = avisos.pop() else { panic!("el último aviso no es Servidor") };

    let (llaves_receptor, emisor) = llaves();
    let pem = rsa_llaves::publica_a_pem(&emisor.publica).unwrap();
    let mandar = |avisos: &mut Vec<Aviso>| {
        let ruta = carpeta().join("envio.paquete");
        armar_paquete(&Contenido::Texto("hola".into()), &llaves_receptor.publica, emisor, &ruta, &mut |_| {}).unwrap();
        let destino = direccion.clone();
        let envio = thread::spawn(move || Cliente::nuevo(None).unwrap().enviar(&destino, &ruta).unwrap());
        assert!(esperar(&receptor, avisos, |a| matches!(a, Aviso::Solicitud { .. })));
        receptor.ordenar(Orden::Responder(true));
        assert!(esperar(&receptor, avisos, |a| matches!(a, Aviso::Terminado { .. })));
        envio.join().unwrap().paso_fallido
    };

    for coincide in [false, true] {
        let cliente = Cliente::nuevo(None).unwrap();
        let pendiente = cliente.iniciar_emparejamiento(&direccion, &pem).unwrap();
        assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Codigo { .. })), "no mostró el código");
        let Some(Aviso::Codigo { codigo, huella, .. }) = avisos.pop() else { panic!("el último aviso no es Codigo") };
        assert!(pendiente.codigo_coincide(&codigo), "los dos lados deben calcular el mismo código");
        assert_eq!(huella, rsa_llaves::huella(&emisor.publica));

        let firma = rsa_llaves::firmar_pss(&emisor.privada, pendiente.texto_a_firmar()).unwrap();
        let destino = direccion.clone();
        let confirmacion = thread::spawn(move || cliente.confirmar_emparejamiento(&destino, &pendiente, &firma));
        assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::ConfirmarCodigo { .. })), "no pidió confirmar");
        receptor.ordenar(Orden::Emparejamiento { aprobar: coincide });
        assert_eq!(confirmacion.join().unwrap().is_ok(), coincide);

        if coincide {
            assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Emparejado { .. })), "no avisó");
            assert_eq!(mandar(&mut avisos), None);
        } else {
            assert_eq!(mandar(&mut avisos).as_deref(), Some("B Firma"));
        }
    }
    let errores: Vec<String> = avisos.iter().filter_map(|a| if let Aviso::Error(e) = a { Some(e.clone()) } else { None }).collect();
    assert!(errores.is_empty(), "la ventana vio errores: {errores:?}");
    receptor.ordenar(Orden::Apagar);

    let _ = fs::remove_dir_all(&datos);
    let _ = fs::remove_dir_all(&recibidos);
}

#[test]
fn la_lista_de_confianza_se_guarda_y_se_puede_quitar() {
    let datos = carpeta();
    let recibidos = carpeta();
    let receptor = Receptor::iniciar(identidad_receptor(), datos.clone(), recibidos.clone(), egui::Context::default());
    let mut avisos = Vec::new();
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Confianza(l) if l.is_empty())), "no avisó la lista");

    receptor.ordenar(Orden::Simular(Escenario::SinAlteracion));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::RegistroPendiente { .. })));
    receptor.ordenar(Orden::Registro { aprobar: true });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Confianza(l) if l.len() == 1)), "no se agregó");
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Solicitud { .. })));
    receptor.ordenar(Orden::Responder(false));
    assert!(datos.join(confianza::ARCHIVO).exists(), "no se guardó en disco");

    let receptor = Receptor::iniciar(identidad_receptor(), datos.clone(), recibidos.clone(), egui::Context::default());
    let mut avisos = Vec::new();
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Confianza(l) if l.len() == 1)), "no la cargó");
    let Some(Aviso::Confianza(lista)) = avisos.pop() else { panic!("el último aviso no es la lista") };
    receptor.ordenar(Orden::Simular(Escenario::SinAlteracion));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Solicitud { .. })));
    assert!(!avisos.iter().any(|a| matches!(a, Aviso::RegistroPendiente { .. })), "volvió a pedir registro");
    receptor.ordenar(Orden::Responder(false));

    receptor.ordenar(Orden::Quitar { huella: lista[0].huella.clone() });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Confianza(l) if l.is_empty())), "no se quitó");
    receptor.ordenar(Orden::Simular(Escenario::SinAlteracion));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::RegistroPendiente { .. })), "seguía aprobado");

    let _ = fs::remove_dir_all(&datos);
    let _ = fs::remove_dir_all(&recibidos);
}
