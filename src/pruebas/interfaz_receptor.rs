//! Pruebas de `interfaz/receptor.rs`: Las alteraciones de la demostración y el hilo del receptor.

use super::*; // Trae todo lo de interfaz/receptor.rs, también lo privado
use std::sync::OnceLock; // Valor que se calcula una sola vez y se comparte entre pruebas
use std::time::{Duration, Instant}; // Para no esperar para siempre a un aviso

// Carpeta temporal nueva con nombre al azar, para que las pruebas no choquen
fn carpeta() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("tsubakidrop-interfaz-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

// Llaves del receptor y del emisor de la demo. Se generan una sola vez porque tarda
fn llaves() -> &'static (Identidad, Identidad) {
    static LLAVES: OnceLock<(Identidad, Identidad)> = OnceLock::new();
    LLAVES.get_or_init(|| {
        let receptor = Identidad::cargar_o_generar(&carpeta().join("llaves")).unwrap();
        let emisor = Identidad::cargar_o_generar(&carpeta().join("emisor-demo")).unwrap();
        (receptor, emisor)
    })
}

// Una copia de las llaves del receptor, para dársela al hilo
fn identidad_receptor() -> Identidad {
    let (receptor, _) = llaves();
    Identidad { privada: receptor.privada.clone(), publica: receptor.publica.clone() }
}

// Un receptor con las llaves de prueba que ya aprobó al emisor de la demo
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

// Arma un mensaje chico del emisor de la demo, lo altera y lo procesa. Regresa el paso que falló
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
// Cada chip de la demo falla donde debe, con el modo defensa encendido y apagado.
// Es la tabla que se enseña en la exposición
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
// Los cinco chips tienen su texto y están en el orden del diseño
fn los_escenarios_van_en_el_orden_del_diseno() {
    let titulos = Escenario::TODOS.map(Escenario::titulo);
    assert_eq!(
        titulos,
        ["Sin alteración", "Llave cifrada alterada", "Cifrado alterado", "SHA-384 alterado", "Alterado y hashes recalculados"]
    );
}

// Espera hasta 60 s a que llegue un aviso que cumpla `buscado`, guarda todos los que pasen por el camino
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
// El recorrido completo de la demo por el hilo: Registro, solicitud, procesar y acuse firmado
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

    // El último aviso es el acuse: Pasó, va firmado por este receptor y el archivo quedó guardado
    let Some(Aviso::Terminado { acuse, ruta }) = avisos.pop() else { panic!("el último aviso no es Terminado") };
    assert!(acuse.ok, "falló en {:?}", acuse.paso_fallido);
    let publica = llaves().0.publica.clone();
    tsubakidrop::acuse::verificar(&acuse, &publica).expect("el acuse debió ir firmado");
    let ruta = ruta.expect("debió guardarse");
    assert_eq!(fs::metadata(&ruta).unwrap().len(), TAM_DEMO as u64);

    // Llegaron los siete pasos (modo defensa encendido por defecto) y avisos de avance en bytes
    let pasos = avisos.iter().filter(|a| matches!(a, Aviso::Avance(Avance::Paso(_)))).count();
    let bytes = avisos.iter().filter(|a| matches!(a, Aviso::Avance(Avance::Bytes { .. }))).count();
    assert_eq!(pasos, 7);
    assert!(bytes > 10, "solo hubo {bytes} avisos de avance");

    let _ = fs::remove_dir_all(&datos);
    let _ = fs::remove_dir_all(&recibidos);
}

#[test]
// Si la persona rechaza el registro y el envío llega de todos modos, el modo defensa lo para en B,
// si rechaza el envío, el paquete se borra sin abrirse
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

    // Como no se aprobó, vuelve a pedir registro, esta vez se aprueba, pero el envío se rechaza
    receptor.ordenar(Orden::Simular(Escenario::SinAlteracion));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::RegistroPendiente { .. })));
    receptor.ordenar(Orden::Registro { aprobar: true });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Solicitud { .. })));
    receptor.ordenar(Orden::Responder(false));
    thread::sleep(Duration::from_millis(300)); // Le da tiempo al hilo de borrar el paquete
    let paquetes = fs::read_dir(datos.join("demo")).unwrap().filter_map(|e| e.ok()).filter(|e| e.path().extension().is_some_and(|x| x == "paquete")).count();
    assert_eq!(paquetes, 0, "el paquete rechazado debió borrarse");
    assert!(fs::read_dir(&recibidos).map(|d| d.count() == 0).unwrap_or(true), "no debió guardarse nada");

    let _ = fs::remove_dir_all(&datos);
    let _ = fs::remove_dir_all(&recibidos);
}

#[test]
// Un envío por la red, por HTTP de verdad: Registro, «¿Aceptar envío?», validaciones y acuse firmado.
// Después, un envío que la persona rechaza da 403 y la ventana no lo ve como error
fn el_servidor_recibe_un_envio_por_la_red() {
    let datos = carpeta();
    let recibidos = carpeta();
    let receptor = Receptor::iniciar(identidad_receptor(), datos.clone(), recibidos.clone(), egui::Context::default());
    let mut avisos = Vec::new();

    // Puerto 0: El sistema elige uno libre. Sin nombre, la prueba no se anuncia en la red
    receptor.ordenar(Orden::Encender { direccion: "127.0.0.1:0".into(), anuncio: None });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Servidor(Some(_)))), "no se encendió");
    let Some(Aviso::Servidor(Some(direccion))) = avisos.pop() else { panic!("el último aviso no es Servidor") };
    let base = format!("http://{direccion}");

    // El emisor de la demo pide registrarse con su llave pública
    let (llaves_receptor, emisor) = llaves();
    let pem = rsa_llaves::publica_a_pem(&emisor.publica).unwrap();
    let cuerpo = serde_json::json!({ "pem": pem }).to_string();
    assert_eq!(ureq::post(&format!("{base}/registro")).send_string(&cuerpo).unwrap().status(), 202);
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::RegistroPendiente { .. })), "no pidió registro");
    receptor.ordenar(Orden::Registro { aprobar: true });

    // El POST se queda esperando hasta que la persona conteste, por eso va en otro hilo
    let ruta = carpeta().join("envio.paquete");
    armar_paquete(&Contenido::Texto("hola por la red".into()), &llaves_receptor.publica, emisor, &ruta, &mut |_| {}).unwrap();
    let bytes = fs::read(&ruta).unwrap();
    let mandar = |base: &str, bytes: Vec<u8>| {
        let url = format!("{base}/mensaje");
        // Ok trae el JSON del acuse, Err trae el código HTTP (ureq trata 4xx como error)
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

    // Segundo envío, rechazado: 403 para el emisor y ningún error para la ventana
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
// Apagar y volver a encender en 0.0.0.0, como lo hace el botón de la pantalla, no deja el puerto ocupado
fn apagar_y_encender_libera_el_puerto() {
    // Un puerto libre: se le pide uno al sistema y se suelta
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
// Emparejamiento por la red con el Cliente de verdad: Con «No coincide» no se aprueba nada; con «Coincide»
// la llave queda aprobada y un envío suyo pasa la firma (paso B)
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
    // Un envío del emisor de la demo; regresa el paso que falló (None si pasó todo)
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
// Lo que se aprueba entra a la lista de confianza, sigue ahí al volver a abrir la app y se puede quitar
fn la_lista_de_confianza_se_guarda_y_se_puede_quitar() {
    let datos = carpeta();
    let recibidos = carpeta();
    let receptor = Receptor::iniciar(identidad_receptor(), datos.clone(), recibidos.clone(), egui::Context::default());
    let mut avisos = Vec::new();
    // Al arrancar avisa la lista, vacía la primera vez
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Confianza(l) if l.is_empty())), "no avisó la lista");

    // Se aprueba el registro del emisor de la demo: entra a la lista
    receptor.ordenar(Orden::Simular(Escenario::SinAlteracion));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::RegistroPendiente { .. })));
    receptor.ordenar(Orden::Registro { aprobar: true });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Confianza(l) if l.len() == 1)), "no se agregó");
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Solicitud { .. })));
    receptor.ordenar(Orden::Responder(false));
    assert!(datos.join(confianza::ARCHIVO).exists(), "no se guardó en disco");

    // "Se vuelve a abrir la app": otro hilo con la misma carpeta de datos ya trae la lista
    let receptor = Receptor::iniciar(identidad_receptor(), datos.clone(), recibidos.clone(), egui::Context::default());
    let mut avisos = Vec::new();
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Confianza(l) if l.len() == 1)), "no la cargó");
    let Some(Aviso::Confianza(lista)) = avisos.pop() else { panic!("el último aviso no es la lista") };
    // Y de verdad cuenta como aprobado: la demo ya no pide registro, pregunta directo
    receptor.ordenar(Orden::Simular(Escenario::SinAlteracion));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Solicitud { .. })));
    assert!(!avisos.iter().any(|a| matches!(a, Aviso::RegistroPendiente { .. })), "volvió a pedir registro");
    receptor.ordenar(Orden::Responder(false));

    // Al quitarlo sale de la lista y deja de estar aprobado
    receptor.ordenar(Orden::Quitar { huella: lista[0].huella.clone() });
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::Confianza(l) if l.is_empty())), "no se quitó");
    receptor.ordenar(Orden::Simular(Escenario::SinAlteracion));
    assert!(esperar(&receptor, &mut avisos, |a| matches!(a, Aviso::RegistroPendiente { .. })), "seguía aprobado");

    let _ = fs::remove_dir_all(&datos);
    let _ = fs::remove_dir_all(&recibidos);
}
