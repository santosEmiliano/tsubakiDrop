//! Envío en curso: cifra el paquete en otro hilo y la ventana va mostrando los pasos.
//!
//! La red todavía no existe (el `Cliente` de Santos sigue en `todo!`). Por eso la llave
//! del receptor se pide a través del rasgo `Red`, que tiene la misma forma que
//! `Cliente::obtener_llave`. Hoy lo cumple `RedDePrueba`, que regresa la llave de este
//! mismo equipo; cuando exista el `Cliente`, solo se cambia `red_actual`.

use super::enviar::Destino;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::Arc;
use std::thread;
use tsubakidrop::cripto::rsa_llaves::{self, Identidad};
use tsubakidrop::emisor_flujo::{self, Contenido};
use tsubakidrop::error::ErrorCanal;
use tsubakidrop::evento::{Avance, Evento, PASOS_EMISOR};

/// Carpeta donde quedan los paquetes armados (está en el .gitignore).
pub const DIR_ENVIADOS: &str = "enviados";

/// Nombre del paso extra que va antes de los de la librería: conseguir la llave del receptor.
pub const PASO_LLAVE: &str = "1 Llave del receptor";

/// Cuántos pasos se muestran: el de la llave más los 6 del emisor.
pub const TOTAL_PASOS: usize = 1 + PASOS_EMISOR.len();

/// Mientras la red no exista, la pantalla avisa que es una prueba.
pub const MODO_PRUEBA: bool = true;

/// Los nombres de los pasos en el orden en que se hacen.
pub fn nombres_pasos() -> Vec<&'static str> {
    // `once` = un iterador de un solo elemento; `chain` le pega los del emisor detrás
    std::iter::once(PASO_LLAVE).chain(PASOS_EMISOR).collect()
}

/// Lo que el envío necesita de la red. Tiene la misma forma que el `Cliente` de Santos.
// `Send + Sync` = se puede usar desde otro hilo (el del envío)
pub trait Red: Send + Sync {
    /// La llave pública del receptor como (PEM, huella), igual que `Cliente::obtener_llave`.
    fn obtener_llave(&self, destino: &Destino) -> Result<(String, String), ErrorCanal>;
}

/// Red de mentiras para probar mientras no exista el `Cliente`: contesta con la llave
/// pública de ESTE equipo. Así el paquete se cifra de verdad y nuestra privada lo abre.
pub struct RedDePrueba {
    pem: String,
    huella: String,
}

impl RedDePrueba {
    pub fn con_mi_llave(identidad: &Identidad) -> Result<Self, ErrorCanal> {
        Ok(Self { pem: rsa_llaves::publica_a_pem(&identidad.publica)?, huella: rsa_llaves::huella(&identidad.publica) })
    }
}

// "RedDePrueba cumple con Red": ignora el destino y siempre da nuestra propia llave
impl Red for RedDePrueba {
    fn obtener_llave(&self, _destino: &Destino) -> Result<(String, String), ErrorCanal> {
        Ok((self.pem.clone(), self.huella.clone()))
    }
}

/// La red que usa la app. ÚNICO lugar que cambia cuando Santos termine el `Cliente`.
// `Arc<dyn Red>` = "cualquier cosa que cumpla Red", compartida entre hilos
pub fn red_actual(identidad: &Identidad) -> Result<Arc<dyn Red>, ErrorCanal> {
    Ok(Arc::new(RedDePrueba::con_mi_llave(identidad)?))
}

/// Lo que el hilo del envío le manda a la ventana.
enum Mensaje {
    Avance(Avance),                // Un paso terminado o bytes procesados
    Fin(Result<PathBuf, String>), // Dónde quedó el paquete, o por qué falló
}

/// Un envío en curso (o ya terminado).
pub struct Envio {
    rx: Receiver<Mensaje>,
    pub destino: Destino,
    pub pasos: Vec<Evento>,                // Pasos terminados, en orden (el último puede ser un fallo)
    pub bytes: Option<(u64, u64)>,         // (hechos, total) del paso que va a la mitad
    pub fin: Option<Result<PathBuf, String>>, // `None` mientras sigue trabajando
}

impl Envio {
    /// Lanza el hilo que consigue la llave del receptor y arma el paquete en `dir`.
    /// `repintar` se llama desde ese hilo con cada avance, para que la ventana se redibuje.
    pub fn iniciar(
        red: Arc<dyn Red>,
        identidad: Arc<Identidad>,
        contenido: Contenido,
        destino: Destino,
        dir: PathBuf,
        repintar: impl Fn() + Send + 'static,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        let para_el_hilo = destino.clone(); // El hilo necesita su propia copia
        // `move` mete en el hilo todo lo que usa: red, identidad, contenido, la copia del destino, dir, tx
        thread::spawn(move || {
            // `&*red` = de Arc<dyn Red> a &dyn Red (entramos al Arc y prestamos lo de adentro)
            let resultado = trabajar(&*red, &identidad, &contenido, &para_el_hilo, &dir, &tx, &repintar);
            let _ = tx.send(Mensaje::Fin(resultado.map_err(|e| e.to_string())));
            repintar();
        });
        Self { rx, destino, pasos: Vec::new(), bytes: None, fin: None }
    }

    /// Un envío que no pudo ni empezar: ya viene terminado con el error.
    pub fn fallido(destino: Destino, motivo: String) -> Self {
        let (_, rx) = mpsc::channel(); // Canal sin nadie que mande
        Self { rx, destino, pasos: Vec::new(), bytes: None, fin: Some(Err(motivo)) }
    }

    /// Recoge los avisos que llegaron, sin esperar. Se llama en cada cuadro.
    pub fn revisar(&mut self) {
        loop {
            match self.rx.try_recv() {
                Ok(Mensaje::Avance(Avance::Paso(evento))) => {
                    self.pasos.push(evento);
                    self.bytes = None; // El siguiente paso empieza de cero
                }
                // Los campos se llaman igual que las variables: `hechos` equivale a `hechos: hechos`
                Ok(Mensaje::Avance(Avance::Bytes { hechos, total })) => self.bytes = Some((hechos, total)),
                Ok(Mensaje::Fin(resultado)) => self.fin = Some(resultado),
                Err(TryRecvError::Empty) => break, // No hay más por ahora
                // El hilo terminó. Si no alcanzó a mandar Fin (por un panic), lo decimos
                Err(TryRecvError::Disconnected) => {
                    if self.fin.is_none() {
                        self.fin = Some(Err("el envío se interrumpió".into()));
                    }
                    break;
                }
            }
        }
    }

    /// Qué tanto lleva, de 0 a 1.
    pub fn progreso(&self) -> f32 {
        let hechos = self.pasos.iter().filter(|e| e.ok).count();
        progreso(hechos, self.bytes, TOTAL_PASOS)
    }
}

/// Avance de 0 a 1: los pasos completos más la parte que lleva el paso actual.
pub fn progreso(hechos: usize, bytes: Option<(u64, u64)>, total: usize) -> f32 {
    let parcial = match bytes {
        // Solo si hay un total y todavía falta algún paso
        Some((h, t)) if t > 0 && hechos < total => (h as f32 / t as f32).min(1.0),
        _ => 0.0,
    };
    ((hechos as f32 + parcial) / total as f32).clamp(0.0, 1.0)
}

/// Lo que corre en el hilo: llave del receptor y luego `armar_paquete`.
fn trabajar(
    red: &dyn Red,
    identidad: &Identidad,
    contenido: &Contenido,
    destino: &Destino,
    dir: &Path,
    tx: &Sender<Mensaje>,
    repintar: &dyn Fn(),
) -> Result<PathBuf, ErrorCanal> {
    // Cada aviso de la librería se manda por el canal y se pide un redibujo
    let mut avisar = |a: Avance| {
        let _ = tx.send(Mensaje::Avance(a));
        repintar();
    };

    // Paso 1: la llave del receptor
    let publica = match llave_del_receptor(red, destino) {
        Ok(p) => p,
        Err(e) => {
            avisar(Avance::Paso(Evento::fallo(PASO_LLAVE, e.to_string())));
            return Err(e);
        }
    };
    avisar(Avance::Paso(Evento::ok(PASO_LLAVE, format!("huella {}", rsa_llaves::huella(&publica)))));

    // Pasos 2 a 6 y la firma: los hace la librería y va avisando
    fs::create_dir_all(dir)?;
    let ruta = dir.join(format!("paquete-{}.tsubaki", uuid::Uuid::new_v4())); // Nombre que nunca se repite
    emisor_flujo::armar_paquete(contenido, &publica, identidad, &ruta, &mut avisar)?;
    Ok(ruta)
}

/// Pide la llave a la red y revisa que la huella que dijo corresponda a esa llave.
fn llave_del_receptor(red: &dyn Red, destino: &Destino) -> Result<rsa::RsaPublicKey, ErrorCanal> {
    let (pem, huella) = red.obtener_llave(destino)?;
    let publica = rsa_llaves::publica_desde_pem(&pem)?;
    // La huella la calculamos nosotros: si no es la que dijo, algo está mal y no ciframos
    if rsa_llaves::huella(&publica) != huella {
        return Err(ErrorCanal::Formato("la huella que mandó el receptor no corresponde a su llave".into()));
    }
    Ok(publica)
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::net::Ipv4Addr;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};
    use tsubakidrop::paquete::Encabezado;

    /// Una sola identidad para todas las pruebas: generar RSA 3072 tarda.
    // `OnceLock` = se llena la primera vez que alguien la pide y luego todos usan la misma
    fn identidad() -> Arc<Identidad> {
        static IDENTIDAD: OnceLock<Arc<Identidad>> = OnceLock::new();
        IDENTIDAD
            .get_or_init(|| {
                let dir = std::env::temp_dir().join(format!("tsubaki-envio-llaves-{}", uuid::Uuid::new_v4()));
                Arc::new(Identidad::cargar_o_generar(&dir).unwrap())
            })
            .clone()
    }

    fn carpeta() -> PathBuf {
        std::env::temp_dir().join(format!("tsubaki-enviados-{}", uuid::Uuid::new_v4()))
    }

    fn destino() -> Destino {
        Destino { nombre: "MacBook Air".into(), ip: Ipv4Addr::new(10, 0, 0, 2), puerto: 7878, huella: None }
    }

    /// Llama `revisar` hasta que el envío termine (máximo 60 s).
    fn esperar(envio: &mut Envio) {
        let limite = Instant::now() + Duration::from_secs(60);
        while envio.fin.is_none() && Instant::now() < limite {
            envio.revisar();
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Cuántos archivos hay en la carpeta (0 si ni existe).
    fn archivos_en(dir: &Path) -> usize {
        std::fs::read_dir(dir).map(|l| l.count()).unwrap_or(0)
    }

    #[test]
    fn el_progreso_cuenta_pasos_y_bytes_del_paso_actual() {
        assert_eq!(progreso(0, None, 7), 0.0);
        assert_eq!(progreso(7, None, 7), 1.0);
        assert!((progreso(3, None, 7) - 3.0 / 7.0).abs() < 1e-6);
        // A la mitad del paso 4: 3 pasos completos y medio
        assert!((progreso(3, Some((50, 100)), 7) - 3.5 / 7.0).abs() < 1e-6);
        // Datos raros no se salen de 0..1
        assert_eq!(progreso(7, Some((50, 100)), 7), 1.0);
        assert_eq!(progreso(0, Some((5, 0)), 7), 0.0);
    }

    #[test]
    fn los_pasos_son_la_llave_y_luego_los_del_emisor() {
        let nombres = nombres_pasos();
        assert_eq!(nombres.len(), TOTAL_PASOS);
        assert_eq!(nombres[0], PASO_LLAVE);
        assert_eq!(nombres[1..], PASOS_EMISOR);
    }

    #[test]
    fn un_texto_termina_en_un_paquete_que_mi_llave_abre() {
        let ident = identidad();
        let dir = carpeta();
        let red = red_actual(&ident).unwrap();
        let mut envio =
            Envio::iniciar(red, ident.clone(), Contenido::Texto("hola, Harim".into()), destino(), dir.clone(), || {});
        esperar(&mut envio);

        let ruta = match &envio.fin {
            Some(Ok(r)) => r.clone(),
            otro => panic!("debía terminar bien: {otro:?}"),
        };
        assert!(ruta.starts_with(&dir)); // Quedó en la carpeta de enviados
        // Los 7 pasos, en orden y todos bien
        let hechos: Vec<&str> = envio.pasos.iter().map(|e| e.paso.as_str()).collect();
        assert_eq!(hechos, nombres_pasos());
        assert!(envio.pasos.iter().all(|e| e.ok));
        assert_eq!(envio.progreso(), 1.0);

        // Abrimos el paquete a mano: [u32 largo][encabezado JSON][bloques]
        let bytes = std::fs::read(&ruta).unwrap();
        let largo = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        let enc: Encabezado = serde_json::from_slice(&bytes[4..4 + largo]).unwrap();
        // La firma es de esta identidad...
        let firma = STANDARD.decode(&enc.firma).unwrap();
        rsa_llaves::verificar_pss(&ident.publica, &enc.bytes_para_firmar(), &firma).unwrap();
        assert_eq!(enc.huella_emisor, rsa_llaves::huella(&ident.publica));
        // ...y como el mock usa mi propia llave, mi privada abre la llave de Camellia
        let cifrada = STANDARD.decode(&enc.password_cifrado).unwrap();
        assert_eq!(rsa_llaves::descifrar_oaep(&ident.privada, &cifrada).unwrap().len(), 32);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Red falsa que contesta lo que le digamos.
    struct RedFalsa(Result<(String, String), &'static str>);
    impl Red for RedFalsa {
        fn obtener_llave(&self, _destino: &Destino) -> Result<(String, String), ErrorCanal> {
            self.0.clone().map_err(|m| ErrorCanal::Red(m.into()))
        }
    }

    #[test]
    fn si_la_huella_no_corresponde_a_la_llave_no_se_cifra_nada() {
        let ident = identidad();
        let pem = rsa_llaves::publica_a_pem(&ident.publica).unwrap();
        // Un receptor que manda una llave pero dice que su huella es otra
        let red = Arc::new(RedFalsa(Ok((pem, "AAAA BBBB CCCC DDDD EEEE FFFF 0000 1111".into()))));
        let dir = carpeta();
        let mut envio = Envio::iniciar(red, ident, Contenido::Texto("hola".into()), destino(), dir.clone(), || {});
        esperar(&mut envio);
        assert!(matches!(&envio.fin, Some(Err(m)) if m.contains("huella")));
        assert_eq!(envio.pasos.len(), 1);
        assert_eq!(envio.pasos[0].paso, PASO_LLAVE);
        assert!(!envio.pasos[0].ok);
        assert_eq!(archivos_en(&dir), 0);
    }

    #[test]
    fn si_la_red_falla_se_marca_el_primer_paso() {
        let red = Arc::new(RedFalsa(Err("no contesta")));
        let dir = carpeta();
        let mut envio = Envio::iniciar(red, identidad(), Contenido::Texto("hola".into()), destino(), dir.clone(), || {});
        esperar(&mut envio);
        assert!(matches!(&envio.fin, Some(Err(m)) if m.contains("no contesta")));
        assert!(!envio.pasos[0].ok);
        assert_eq!(archivos_en(&dir), 0);
    }

    #[test]
    fn un_archivo_que_ya_no_existe_falla_en_captura_sin_dejar_paquete() {
        let ident = identidad();
        let red = red_actual(&ident).unwrap();
        let falta = std::env::temp_dir().join(format!("no-existe-{}", uuid::Uuid::new_v4()));
        let dir = carpeta();
        let mut envio = Envio::iniciar(red, ident, Contenido::Archivo(falta), destino(), dir.clone(), || {});
        esperar(&mut envio);
        assert!(matches!(envio.fin, Some(Err(_))));
        let ultimo = envio.pasos.last().unwrap();
        assert_eq!(ultimo.paso, PASOS_EMISOR[0]); // "2 Captura"
        assert!(!ultimo.ok);
        assert_eq!(archivos_en(&dir), 0); // Nada a medias
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn avisa_a_la_ventana_mientras_trabaja() {
        let ident = identidad();
        let red = red_actual(&ident).unwrap();
        let (tx, rx) = mpsc::channel();
        let dir = carpeta();
        let _envio = Envio::iniciar(red, ident, Contenido::Texto("hola".into()), destino(), dir.clone(), move || {
            let _ = tx.send(());
        });
        assert!(rx.recv_timeout(Duration::from_secs(30)).is_ok());
        std::thread::sleep(Duration::from_millis(500));
        let _ = std::fs::remove_dir_all(dir);
    }
}
