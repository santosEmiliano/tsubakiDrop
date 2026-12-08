// [Tsubaki-2AUZKE]

use super::enviar::Destino;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread;
use tsubakidrop::acuse::{self, Acuse};
use tsubakidrop::cripto::hashes;
use tsubakidrop::cripto::rsa_llaves::{self, Identidad};
use tsubakidrop::emisor_flujo::{self, Contenido};
use tsubakidrop::error::ErrorCanal;
use tsubakidrop::evento::{Avance, Evento, PASOS_EMISOR};
use tsubakidrop::red::cliente::Cliente;

// [Tsubaki-SYX3LZ]
pub const PASO_LLAVE: &str = "1 Llave del receptor";

// [Tsubaki-HCV9UJ]
pub const PASO_ENVIO: &str = "Envío";

// [Tsubaki-JA2ZMS]
pub const PASO_ACUSE: &str = "Acuse";

// [Tsubaki-TQQV6B]
pub const TOTAL_PASOS: usize = 1 + PASOS_EMISOR.len() + 2;

// [Tsubaki-V2DWPT]
pub fn nombres_pasos() -> Vec<&'static str> {
    std::iter::once(PASO_LLAVE).chain(PASOS_EMISOR).chain([PASO_ENVIO, PASO_ACUSE]).collect()
}

// [Tsubaki-KTFX6P]
pub trait Red: Send + Sync {
    // [Tsubaki-42YBFX]
    fn obtener_llave(&self, destino: &Destino) -> Result<(String, String), ErrorCanal>;
    // [Tsubaki-YTFUA4]
    fn enviar(&self, destino: &Destino, paquete: &Path, avisar: &mut dyn FnMut(u64, u64)) -> Result<Acuse, ErrorCanal>;
}

// [Tsubaki-D8D7FE]
pub struct RedReal {
    cliente: Cliente,
}

// [Tsubaki-HGDXTK]
fn direccion(destino: &Destino) -> String {
    format!("{}:{}", destino.ip, destino.puerto)
}

impl Red for RedReal {
    // [Tsubaki-RDNP7E]
    fn obtener_llave(&self, destino: &Destino) -> Result<(String, String), ErrorCanal> {
        self.cliente.obtener_llave(&direccion(destino))
    }

    // [Tsubaki-KGTH33]
    fn enviar(&self, destino: &Destino, paquete: &Path, avisar: &mut dyn FnMut(u64, u64)) -> Result<Acuse, ErrorCanal> {
        self.cliente.enviar_con_avance(&direccion(destino), paquete, avisar)
    }
}

// [Tsubaki-GSKKBX]
pub fn red_actual(proxy: Option<&str>) -> Result<Arc<dyn Red>, ErrorCanal> {
    Ok(Arc::new(RedReal { cliente: Cliente::nuevo(proxy)? }))
}

// [Tsubaki-C45HYT]
pub fn carpeta_paquetes() -> PathBuf {
    std::env::temp_dir().join("tsubakidrop")
}

// [Tsubaki-8W4JLS]
pub const EDAD_ABANDONADO: std::time::Duration = std::time::Duration::from_secs(6 * 60 * 60);

// [Tsubaki-YHWW85]
pub fn limpiar_viejos(dir: &Path, edad: std::time::Duration) {
    let Ok(entradas) = fs::read_dir(dir) else { return };
    for entrada in entradas.flatten() {
        let viejo = entrada.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok()).is_some_and(|e| e >= edad);
        if viejo && entrada.path().is_file() {
            let _ = fs::remove_file(entrada.path());
        }
    }
}

// [Tsubaki-XTL3RE]
enum Mensaje {
    Avance(Avance),
    Fin(Result<Acuse, String>),
}

// [Tsubaki-JGWFUS]
pub struct Envio {
    rx: Receiver<Mensaje>,
    pub destino: Destino,
    pub pasos: Vec<Evento>,
    pub bytes: Option<(u64, u64)>,
    pub fin: Option<Result<Acuse, String>>,
}

impl Envio {
    // [Tsubaki-7NX5JW]
    pub fn iniciar(
        red: Arc<dyn Red>,
        identidad: Arc<Identidad>,
        contenido: Contenido,
        destino: Destino,
        emparejada: Option<String>,
        dir: PathBuf,
        repintar: impl Fn() + Send + 'static,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        let para_el_hilo = destino.clone();
        thread::spawn(move || {
            let trabajo = Trabajo { red: &*red, destino: &para_el_hilo, tx: &tx, repintar: &repintar };
            let resultado = trabajo.hacer(&identidad, &contenido, emparejada.as_deref(), &dir);
            let _ = tx.send(Mensaje::Fin(resultado.map_err(|e| e.to_string())));
            repintar();
        });
        Self { rx, destino, pasos: Vec::new(), bytes: None, fin: None }
    }

    // [Tsubaki-35LTHD]
    pub fn fallido(destino: Destino, motivo: String) -> Self {
        let (_, rx) = mpsc::channel();
        Self { rx, destino, pasos: Vec::new(), bytes: None, fin: Some(Err(motivo)) }
    }

    // [Tsubaki-EX7F7K]
    pub fn revisar(&mut self) {
        loop {
            match self.rx.try_recv() {
                Ok(Mensaje::Avance(Avance::Paso(evento))) => {
                    self.pasos.push(evento);
                    self.bytes = None;
                }
                Ok(Mensaje::Avance(Avance::Bytes { hechos, total })) => self.bytes = Some((hechos, total)),
                Ok(Mensaje::Fin(resultado)) => self.fin = Some(resultado),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    if self.fin.is_none() {
                        self.fin = Some(Err("el envío se interrumpió".into()));
                    }
                    break;
                }
            }
        }
    }

    // [Tsubaki-S78XMD]
    pub fn progreso(&self) -> f32 {
        let hechos = self.pasos.iter().filter(|e| e.ok).count();
        progreso(hechos, self.bytes, TOTAL_PASOS)
    }
}

// [Tsubaki-NENKU7]
pub fn progreso(hechos: usize, bytes: Option<(u64, u64)>, total: usize) -> f32 {
    let parcial = match bytes {
        Some((h, t)) if t > 0 && hechos < total => (h as f32 / t as f32).min(1.0),
        _ => 0.0,
    };
    ((hechos as f32 + parcial) / total as f32).clamp(0.0, 1.0)
}

// [Tsubaki-GEYJ7E]
struct Trabajo<'a> {
    red: &'a dyn Red,
    destino: &'a Destino,
    tx: &'a Sender<Mensaje>,
    repintar: &'a dyn Fn(),
}

impl Trabajo<'_> {
    // [Tsubaki-C6KFGX]
    fn avisar(&self, a: Avance) {
        let _ = self.tx.send(Mensaje::Avance(a));
        (self.repintar)();
    }

    // [Tsubaki-DP8QYY]
    fn paso<T>(&self, nombre: &str, hacer: impl FnOnce() -> Result<(T, String), ErrorCanal>) -> Result<T, ErrorCanal> {
        match hacer() {
            Ok((valor, detalle)) => {
                self.avisar(Avance::Paso(Evento::ok(nombre, detalle)));
                Ok(valor)
            }
            Err(e) => {
                self.avisar(Avance::Paso(Evento::fallo(nombre, e.to_string())));
                Err(e)
            }
        }
    }

    // [Tsubaki-TYA7EF]
    fn hacer(&self, identidad: &Identidad, contenido: &Contenido, emparejada: Option<&str>, dir: &Path) -> Result<Acuse, ErrorCanal> {
        let publica = self.paso(PASO_LLAVE, || {
            let publica = llave_del_receptor(self.red, self.destino, emparejada)?;
            let como = if emparejada.is_some() { "emparejada" } else { "pedida al receptor" };
            Ok((publica.clone(), format!("{como}, huella {}", rsa_llaves::huella(&publica))))
        })?;

        fs::create_dir_all(dir)?;
        let ruta = dir.join(format!("paquete-{}.tsubaki", uuid::Uuid::new_v4()));
        let mut avisar = |a: Avance| self.avisar(a);
        emisor_flujo::armar_paquete(contenido, &publica, identidad, &ruta, &mut avisar)?;

        let resultado = self.mandar_y_comprobar(&ruta, &publica);
        let _ = fs::remove_file(&ruta);
        resultado
    }

    // [Tsubaki-LF95ZT]
    fn mandar_y_comprobar(&self, ruta: &Path, publica: &rsa::RsaPublicKey) -> Result<Acuse, ErrorCanal> {
        let sha512 = hashes::sha512_hex(File::open(ruta)?)?;

        let acuse = self.paso(PASO_ENVIO, || {
            let mut bytes = |hechos, total| self.avisar(Avance::Bytes { hechos, total });
            let acuse = self.red.enviar(self.destino, ruta, &mut bytes)?;
            Ok((acuse, "el receptor contestó".to_string()))
        })?;

        self.paso(PASO_ACUSE, || {
            comprobar_acuse(&acuse, publica, &sha512)?;
            Ok(((), "firmado por el receptor".to_string()))
        })?;
        Ok(acuse)
    }
}

// [Tsubaki-JWTCKK]
fn llave_del_receptor(red: &dyn Red, destino: &Destino, emparejada: Option<&str>) -> Result<rsa::RsaPublicKey, ErrorCanal> {
    if let Some(pem) = emparejada {
        return rsa_llaves::publica_desde_pem(pem);
    }
    let (pem, huella) = red.obtener_llave(destino)?;
    let publica = rsa_llaves::publica_desde_pem(&pem)?;
    let calculada = rsa_llaves::huella(&publica);
    if calculada != huella {
        return Err(ErrorCanal::Formato("la huella que mandó el receptor no corresponde a su llave".into()));
    }
    if destino.huella.as_ref().is_some_and(|anunciada| *anunciada != calculada) {
        return Err(ErrorCanal::Formato("la llave que contestó no es la del equipo que se anunció".into()));
    }
    Ok(publica)
}

// [Tsubaki-WRCFTG]
fn comprobar_acuse(acuse: &Acuse, publica: &rsa::RsaPublicKey, sha512: &str) -> Result<(), ErrorCanal> {
    acuse::verificar(acuse, publica)
        .map_err(|_| ErrorCanal::Formato("la firma del acuse no es del receptor".into()))?;
    if !hashes::coincide(&acuse.sha512_paquete, sha512) {
        return Err(ErrorCanal::Formato("el acuse habla de otro paquete".into()));
    }
    if !acuse.ok {
        let paso = acuse.paso_fallido.as_deref().unwrap_or("sin paso");
        return Err(ErrorCanal::Validacion { paso: paso.to_string(), motivo: "el receptor rechazó el paquete".into() });
    }
    Ok(())
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::fs::File;
    use std::net::Ipv4Addr;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};
    use tsubakidrop::acuse;
    use tsubakidrop::cripto::hashes;

    fn identidad() -> Arc<Identidad> {
        static IDENTIDAD: OnceLock<Arc<Identidad>> = OnceLock::new();
        IDENTIDAD
            .get_or_init(|| {
                let dir = std::env::temp_dir().join(format!("tsubaki-envio-llaves-{}", uuid::Uuid::new_v4()));
                Arc::new(Identidad::cargar_o_generar(&dir).unwrap())
            })
            .clone()
    }

    fn mi_llave() -> (String, String) {
        let ident = identidad();
        (rsa_llaves::publica_a_pem(&ident.publica).unwrap(), rsa_llaves::huella(&ident.publica))
    }

    fn carpeta() -> PathBuf {
        std::env::temp_dir().join(format!("tsubaki-envio-{}", uuid::Uuid::new_v4()))
    }

    fn destino() -> Destino {
        Destino { nombre: "MacBook Air".into(), ip: Ipv4Addr::new(10, 0, 0, 2), puerto: 7878, huella: None }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Modo {
        Bien,
        FirmaMala,
        OtroPaquete,
        Rechaza,
        NoContesta,
    }

    struct ReceptorFalso {
        llave: Result<(String, String), &'static str>,
        modo: Modo,
    }

    impl ReceptorFalso {
        fn nuevo(modo: Modo) -> Arc<Self> {
            Arc::new(Self { llave: Ok(mi_llave()), modo })
        }
    }

    impl Red for ReceptorFalso {
        fn obtener_llave(&self, _destino: &Destino) -> Result<(String, String), ErrorCanal> {
            self.llave.clone().map_err(|m| ErrorCanal::Red(m.into()))
        }

        fn enviar(&self, _destino: &Destino, paquete: &Path, avisar: &mut dyn FnMut(u64, u64)) -> Result<Acuse, ErrorCanal> {
            if self.modo == Modo::NoContesta {
                return Err(ErrorCanal::Red("se perdió la conexión".into()));
            }
            let total = std::fs::metadata(paquete)?.len();
            avisar(total, total);
            let mut sha = hashes::sha512_hex(File::open(paquete)?)?;
            if self.modo == Modo::OtroPaquete {
                sha = "0".repeat(128);
            }
            let rechaza = self.modo == Modo::Rechaza;
            let mut a = Acuse {
                id: "id-de-prueba".into(),
                sha512_paquete: sha,
                ok: !rechaza,
                paso_fallido: rechaza.then(|| "B Firma".to_string()),
                eventos: vec![if rechaza { Evento::fallo("B Firma", "no coincide") } else { Evento::ok("13 SHA-384", "coincide") }],
                firma: String::new(),
            };
            acuse::firmar(&mut a, &identidad().privada)?;
            if self.modo == Modo::FirmaMala {
                a.eventos[0].detalle.push('!');
            }
            Ok(a)
        }
    }

    fn enviar_texto(red: Arc<dyn Red>, destino: Destino, emparejada: Option<String>, dir: &Path) -> Envio {
        let mut envio =
            Envio::iniciar(red, identidad(), Contenido::Texto("hola, Harim".into()), destino, emparejada, dir.to_path_buf(), || {});
        esperar(&mut envio);
        envio
    }

    fn esperar(envio: &mut Envio) {
        let limite = Instant::now() + Duration::from_secs(60);
        while envio.fin.is_none() && Instant::now() < limite {
            envio.revisar();
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn archivos_en(dir: &Path) -> usize {
        std::fs::read_dir(dir).map(|l| l.count()).unwrap_or(0)
    }

    fn ultimo(envio: &Envio) -> (&str, bool) {
        let e = envio.pasos.last().expect("debía haber al menos un paso");
        (e.paso.as_str(), e.ok)
    }

    #[test]
    fn el_progreso_cuenta_pasos_y_bytes_del_paso_actual() {
        assert_eq!(progreso(0, None, 7), 0.0);
        assert_eq!(progreso(7, None, 7), 1.0);
        assert!((progreso(3, None, 7) - 3.0 / 7.0).abs() < 1e-6);
        assert!((progreso(3, Some((50, 100)), 7) - 3.5 / 7.0).abs() < 1e-6);
        assert_eq!(progreso(7, Some((50, 100)), 7), 1.0);
        assert_eq!(progreso(0, Some((5, 0)), 7), 0.0);
    }

    #[test]
    fn los_pasos_son_la_llave_los_del_emisor_el_envio_y_el_acuse() {
        let nombres = nombres_pasos();
        assert_eq!(nombres.len(), TOTAL_PASOS);
        assert_eq!(nombres[0], PASO_LLAVE);
        assert_eq!(nombres[1..=PASOS_EMISOR.len()], PASOS_EMISOR);
        assert_eq!(nombres[TOTAL_PASOS - 2..], [PASO_ENVIO, PASO_ACUSE]);
    }

    #[test]
    fn un_envio_completo_termina_con_el_acuse_y_sin_dejar_el_paquete() {
        let dir = carpeta();
        let envio = enviar_texto(ReceptorFalso::nuevo(Modo::Bien), destino(), None, &dir);
        match &envio.fin {
            Some(Ok(a)) => assert!(a.ok && a.id == "id-de-prueba"),
            otro => panic!("debía terminar bien: {otro:?}"),
        }
        let hechos: Vec<&str> = envio.pasos.iter().map(|e| e.paso.as_str()).collect();
        assert_eq!(hechos, nombres_pasos());
        assert!(envio.pasos.iter().all(|e| e.ok));
        assert_eq!(envio.progreso(), 1.0);
        assert_eq!(archivos_en(&dir), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn con_emparejamiento_se_usa_esa_llave_sin_pedirla_otra_vez() {
        let red = Arc::new(ReceptorFalso { llave: Err("no debía preguntarse"), modo: Modo::Bien });
        let dir = carpeta();
        let envio = enviar_texto(red, destino(), Some(mi_llave().0), &dir);
        assert!(matches!(&envio.fin, Some(Ok(_))), "{:?}", envio.fin);
        assert!(envio.pasos[0].detalle.contains("emparej"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn si_la_huella_no_corresponde_a_la_llave_no_se_cifra_nada() {
        let red = Arc::new(ReceptorFalso { llave: Ok((mi_llave().0, "AAAA BBBB CCCC DDDD EEEE FFFF 0000 1111".into())), modo: Modo::Bien });
        let dir = carpeta();
        let envio = enviar_texto(red, destino(), None, &dir);
        assert!(matches!(&envio.fin, Some(Err(m)) if m.contains("huella")));
        assert_eq!(envio.pasos.len(), 1);
        assert_eq!(ultimo(&envio), (PASO_LLAVE, false));
        assert_eq!(archivos_en(&dir), 0);
    }

    #[test]
    fn si_la_llave_no_es_la_del_equipo_anunciado_no_se_cifra_nada() {
        let mut d = destino();
        d.huella = Some("9F3A 22C1 7B0E 4D55 A1C8 03F2 6E91 BB47".into());
        let dir = carpeta();
        let envio = enviar_texto(ReceptorFalso::nuevo(Modo::Bien), d, None, &dir);
        assert!(matches!(&envio.fin, Some(Err(m)) if m.contains("anunci")), "{:?}", envio.fin);
        assert_eq!(ultimo(&envio), (PASO_LLAVE, false));
        assert_eq!(archivos_en(&dir), 0);
    }

    #[test]
    fn si_la_huella_anunciada_coincide_se_envia() {
        let mut d = destino();
        d.huella = Some(mi_llave().1);
        let dir = carpeta();
        let envio = enviar_texto(ReceptorFalso::nuevo(Modo::Bien), d, None, &dir);
        assert!(matches!(&envio.fin, Some(Ok(_))), "{:?}", envio.fin);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn si_la_red_no_da_la_llave_se_marca_el_primer_paso() {
        let red = Arc::new(ReceptorFalso { llave: Err("no contesta"), modo: Modo::Bien });
        let dir = carpeta();
        let envio = enviar_texto(red, destino(), None, &dir);
        assert!(matches!(&envio.fin, Some(Err(m)) if m.contains("no contesta")));
        assert_eq!(ultimo(&envio), (PASO_LLAVE, false));
        assert_eq!(archivos_en(&dir), 0);
    }

    #[test]
    fn un_archivo_que_ya_no_existe_falla_en_captura_sin_dejar_paquete() {
        let falta = std::env::temp_dir().join(format!("no-existe-{}", uuid::Uuid::new_v4()));
        let dir = carpeta();
        let mut envio = Envio::iniciar(
            ReceptorFalso::nuevo(Modo::Bien),
            identidad(),
            Contenido::Archivo(falta),
            destino(),
            None,
            dir.clone(),
            || {},
        );
        esperar(&mut envio);
        assert!(matches!(envio.fin, Some(Err(_))));
        assert_eq!(ultimo(&envio), (PASOS_EMISOR[0], false));
        assert_eq!(archivos_en(&dir), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn si_se_cae_la_conexion_falla_el_envio_y_se_borra_el_paquete() {
        let dir = carpeta();
        let envio = enviar_texto(ReceptorFalso::nuevo(Modo::NoContesta), destino(), None, &dir);
        assert!(matches!(&envio.fin, Some(Err(m)) if m.contains("conexión")));
        assert_eq!(ultimo(&envio), (PASO_ENVIO, false));
        assert_eq!(archivos_en(&dir), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn un_acuse_con_la_firma_alterada_no_se_cree() {
        let dir = carpeta();
        let envio = enviar_texto(ReceptorFalso::nuevo(Modo::FirmaMala), destino(), None, &dir);
        assert!(matches!(&envio.fin, Some(Err(m)) if m.contains("firma")), "{:?}", envio.fin);
        assert_eq!(ultimo(&envio), (PASO_ACUSE, false));
        assert_eq!(archivos_en(&dir), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn un_acuse_de_otro_paquete_no_se_cree() {
        let dir = carpeta();
        let envio = enviar_texto(ReceptorFalso::nuevo(Modo::OtroPaquete), destino(), None, &dir);
        assert!(matches!(&envio.fin, Some(Err(m)) if m.contains("otro paquete")), "{:?}", envio.fin);
        assert_eq!(ultimo(&envio), (PASO_ACUSE, false));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn si_el_receptor_rechaza_se_dice_en_que_paso() {
        let dir = carpeta();
        let envio = enviar_texto(ReceptorFalso::nuevo(Modo::Rechaza), destino(), None, &dir);
        assert!(matches!(&envio.fin, Some(Err(m)) if m.contains("B Firma")), "{:?}", envio.fin);
        assert_eq!(ultimo(&envio), (PASO_ACUSE, false));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn avisa_a_la_ventana_mientras_trabaja() {
        let (tx, rx) = mpsc::channel();
        let dir = carpeta();
        let _envio = Envio::iniciar(
            ReceptorFalso::nuevo(Modo::Bien),
            identidad(),
            Contenido::Texto("hola".into()),
            destino(),
            None,
            dir.clone(),
            move || {
                let _ = tx.send(());
            },
        );
        assert!(rx.recv_timeout(Duration::from_secs(30)).is_ok());
        std::thread::sleep(Duration::from_millis(500));
        let _ = std::fs::remove_dir_all(dir);
    }

    use std::sync::Mutex;
    use tsubakidrop::receptor_flujo::{self, ContextoReceptor};
    use tsubakidrop::red::servidor::{AvisoServidor, Manejador, Servidor};

    struct ReceptorReal {
        ctx: Mutex<ContextoReceptor>,
        pem: String,
        huella: String,
    }

    impl Manejador for ReceptorReal {
        fn llave_publica(&self) -> (String, String) {
            (self.pem.clone(), self.huella.clone())
        }

        fn procesar(&self, cuerpo: &Path) -> Acuse {
            let mut ctx = self.ctx.lock().unwrap();
            receptor_flujo::procesar(cuerpo, &mut ctx, chrono::Utc::now(), &mut |_| {})
                .expect("el receptor debía poder firmar el acuse")
                .acuse
        }
    }

    #[test]
    fn de_punta_a_punta_el_receptor_real_valida_y_firma_el_acuse() {
        let dir_receptor = carpeta();
        let llaves_receptor = Identidad::cargar_o_generar(&dir_receptor.join("llaves")).unwrap();
        let pem = rsa_llaves::publica_a_pem(&llaves_receptor.publica).unwrap();
        let huella = rsa_llaves::huella(&llaves_receptor.publica);
        let emisor = identidad();
        let emisores = [(rsa_llaves::huella(&emisor.publica), emisor.publica.clone())].into_iter().collect();
        let ctx = ContextoReceptor {
            identidad: llaves_receptor,
            emisores,
            vistos: Default::default(),
            modo_defensa: true,
            dir_recibidos: dir_receptor.join("recibidos"),
        };
        let receptor = Arc::new(ReceptorReal { ctx: Mutex::new(ctx), pem, huella: huella.clone() });

        let (tx, rx) = mpsc::channel();
        let servidor = Servidor::iniciar("127.0.0.1:0", receptor, tx, Duration::from_secs(10)).unwrap();
        let puerto: u16 = servidor.direccion().unwrap().rsplit(':').next().unwrap().parse().unwrap();
        std::thread::spawn(move || {
            for aviso in rx {
                if let AvisoServidor::Solicitud { responder, .. } = aviso {
                    let _ = responder.send(true);
                }
            }
        });

        let d = Destino { nombre: "Receptor".into(), ip: Ipv4Addr::LOCALHOST, puerto, huella: Some(huella) };
        let dir = carpeta();
        let envio = enviar_texto(red_actual(None).unwrap(), d, None, &dir);
        let acuse = match &envio.fin {
            Some(Ok(a)) => a.clone(),
            otro => panic!("debía entregarse: {otro:?}"),
        };
        assert!(acuse.ok);
        assert!(acuse.eventos.iter().any(|e| e.paso == "B Firma" && e.ok));
        assert!(envio.pasos.iter().all(|e| e.ok));
        assert_eq!(archivos_en(&dir), 0);
        servidor.detener();
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(dir_receptor);
    }

    #[test]
    fn al_abrir_se_borran_los_paquetes_viejos_que_quedaron_a_medias() {
        let dir = carpeta();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("paquete-viejo.tsubaki"), b"a medias").unwrap();
        limpiar_viejos(&dir, Duration::from_secs(3600));
        assert_eq!(archivos_en(&dir), 1);
        limpiar_viejos(&dir, Duration::ZERO);
        assert_eq!(archivos_en(&dir), 0);
        limpiar_viejos(&carpeta(), Duration::ZERO);
        let _ = std::fs::remove_dir_all(dir);
    }
}
