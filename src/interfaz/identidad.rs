//! Carga la identidad (el par de llaves RSA de este equipo) en otro hilo.
//!
//! La primera vez se genera una llave de 3072 bits, y eso tarda unos segundos.
//! Si se hiciera en el hilo de la ventana, la ventana se congelaría mientras tanto.
//! Por eso la carga corre aparte y la ventana solo revisa, en cada cuadro, si ya terminó.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread;
use tsubakidrop::cripto::rsa_llaves::{self, Identidad};
use tsubakidrop::error::ErrorCanal;

/// Carpeta donde se guardan las llaves (está en el .gitignore: nunca se sube).
pub const DIR_LLAVES: &str = "llaves";

/// En qué va la carga de la identidad.
pub enum EstadoIdentidad {
    /// El hilo sigue leyendo o generando la llave.
    Cargando,
    /// Ya hay llaves. Van en `Arc` para que Enviar también pueda usarlas sin copiarlas.
    // Llaves solo lee la huella; `identidad` la usará Enviar para firmar los paquetes
    #[allow(dead_code)]
    Lista { identidad: Arc<Identidad>, huella: String },
    /// No se pudo (por ejemplo, la llave guardada está dañada). Lleva el mensaje.
    Error(String),
}

/// La carga en curso: el extremo del canal por donde llega el resultado y el estado actual.
pub struct CargaIdentidad {
    rx: Receiver<Result<Identidad, ErrorCanal>>,
    pub estado: EstadoIdentidad,
}

impl CargaIdentidad {
    /// Lanza el hilo que carga o genera las llaves en `dir`.
    /// `al_terminar` se llama desde ese hilo cuando acaba (la ventana lo usa para redibujarse).
    // `impl FnOnce() + Send + 'static` = cualquier función sin parámetros que:
    //   - se llama una vez (FnOnce),
    //   - se puede mandar a otro hilo (Send),
    //   - no toma prestado nada que pueda desaparecer antes que el hilo ('static)
    pub fn iniciar(dir: PathBuf, al_terminar: impl FnOnce() + Send + 'static) -> Self {
        // Un canal es un tubo entre hilos: `tx` mete mensajes, `rx` los saca
        let (tx, rx) = mpsc::channel();
        // `thread::spawn` lanza un hilo nuevo. `move` mueve `dir`, `tx` y `al_terminar`
        // dentro del hilo, porque este hilo puede seguir vivo cuando `iniciar` ya terminó
        thread::spawn(move || {
            let resultado = Identidad::cargar_o_generar(&dir); // Lo lento: leer o generar la llave
            // Si la ventana ya se cerró nadie escucha y `send` falla; no importa, por eso `let _`
            let _ = tx.send(resultado);
            al_terminar(); // Pide a la ventana que se redibuje para mostrar el resultado
        });
        Self { rx, estado: EstadoIdentidad::Cargando }
    }

    /// Revisa si ya llegó el resultado, sin esperar. Se llama en cada cuadro.
    pub fn revisar(&mut self) {
        // Si ya terminó, no hay nada que revisar
        if !matches!(self.estado, EstadoIdentidad::Cargando) {
            return;
        }
        // `try_recv` no se queda esperando: si no hay mensaje, regresa Err(Empty) al instante
        self.estado = match self.rx.try_recv() {
            Ok(Ok(identidad)) => {
                // El hilo cargó la llave: calculamos su huella una sola vez y la guardamos
                let huella = rsa_llaves::huella(&identidad.publica);
                EstadoIdentidad::Lista { identidad: Arc::new(identidad), huella }
            }
            // El hilo terminó con error: guardamos el mensaje para mostrarlo
            Ok(Err(e)) => EstadoIdentidad::Error(e.to_string()),
            // Todavía no termina: seguimos cargando
            Err(TryRecvError::Empty) => EstadoIdentidad::Cargando,
            // El hilo murió sin mandar nada (por ejemplo, por un panic)
            Err(TryRecvError::Disconnected) => {
                EstadoIdentidad::Error("la carga de las llaves se interrumpió".into())
            }
        };
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::time::{Duration, Instant};

    /// Carpeta temporal única para cada prueba, para que no se pisen entre ellas.
    fn carpeta_temporal() -> PathBuf {
        std::env::temp_dir().join(format!("tsubaki-prueba-{}", uuid::Uuid::new_v4()))
    }

    /// Llama `revisar` hasta que el estado deje de ser Cargando (máximo 60 s).
    fn esperar(carga: &mut CargaIdentidad) {
        let limite = Instant::now() + Duration::from_secs(60);
        while matches!(carga.estado, EstadoIdentidad::Cargando) && Instant::now() < limite {
            carga.revisar();
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn empieza_cargando_y_termina_con_la_huella() {
        let dir = carpeta_temporal();
        let mut carga = CargaIdentidad::iniciar(dir.clone(), || {});
        // Justo después de lanzar el hilo todavía no hay llave
        assert!(matches!(carga.estado, EstadoIdentidad::Cargando));
        esperar(&mut carga);
        match &carga.estado {
            EstadoIdentidad::Lista { identidad, huella } => {
                // La huella mostrada es la de la llave cargada
                assert_eq!(huella, &rsa_llaves::huella(&identidad.publica));
            }
            _ => panic!("la identidad debía quedar lista"),
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn una_llave_danada_termina_en_error_sin_borrarla() {
        let dir = carpeta_temporal();
        std::fs::create_dir_all(&dir).unwrap();
        let ruta = dir.join(rsa_llaves::ARCHIVO_PRIVADA);
        std::fs::write(&ruta, "esto no es una llave").unwrap();

        let mut carga = CargaIdentidad::iniciar(dir.clone(), || {});
        esperar(&mut carga);
        assert!(matches!(&carga.estado, EstadoIdentidad::Error(m) if m.contains("dañada")));
        // La librería nunca reemplaza una llave privada existente
        assert_eq!(std::fs::read_to_string(&ruta).unwrap(), "esto no es una llave");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn avisa_a_la_ventana_al_terminar() {
        let dir = carpeta_temporal();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(rsa_llaves::ARCHIVO_PRIVADA), "dañada").unwrap();

        let (tx, rx) = mpsc::channel();
        let _carga = CargaIdentidad::iniciar(dir.clone(), move || tx.send(()).unwrap());
        // El aviso debe llegar aunque nadie llame `revisar`
        assert!(rx.recv_timeout(Duration::from_secs(10)).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }
}
