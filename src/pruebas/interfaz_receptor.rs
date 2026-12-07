//! Pruebas de `interfaz/receptor.rs`: las alteraciones de la demostración y el hilo del receptor.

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

// Espera hasta 60 s a que llegue un aviso que cumpla `buscado`; guarda todos los que pasen por el camino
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
// El recorrido completo de la demo por el hilo: registro, solicitud, procesar y acuse firmado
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

    // El último aviso es el acuse: pasó, va firmado por este receptor y el archivo quedó guardado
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
// Si la persona rechaza el registro y el envío llega de todos modos, el modo defensa lo para en B;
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

    // Como no se aprobó, vuelve a pedir registro; esta vez se aprueba, pero el envío se rechaza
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
