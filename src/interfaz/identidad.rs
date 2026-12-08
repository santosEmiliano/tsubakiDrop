// [Tsubaki-HAZP4D]

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread;
use tsubakidrop::cripto::rsa_llaves::{self, Identidad};
use tsubakidrop::error::ErrorCanal;

// [Tsubaki-RHJHH5]
pub const DIR_LLAVES: &str = "llaves";

// [Tsubaki-UVYWN7]
pub enum EstadoIdentidad {
    Cargando,
    Lista { identidad: Arc<Identidad>, huella: String },
    Error(String),
}

// [Tsubaki-FJHUZZ]
pub struct CargaIdentidad {
    rx: Receiver<Result<Identidad, ErrorCanal>>,
    pub estado: EstadoIdentidad,
}

impl CargaIdentidad {
    // [Tsubaki-HD6KR5]
    pub fn iniciar(dir: PathBuf, al_terminar: impl FnOnce() + Send + 'static) -> Self {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let resultado = Identidad::cargar_o_generar(&dir);
            let _ = tx.send(resultado);
            al_terminar();
        });
        Self { rx, estado: EstadoIdentidad::Cargando }
    }

    // [Tsubaki-3AAMMC]
    pub fn revisar(&mut self) {
        if !matches!(self.estado, EstadoIdentidad::Cargando) {
            return;
        }
        self.estado = match self.rx.try_recv() {
            Ok(Ok(identidad)) => {
                let huella = rsa_llaves::huella(&identidad.publica);
                EstadoIdentidad::Lista { identidad: Arc::new(identidad), huella }
            }
            Ok(Err(e)) => EstadoIdentidad::Error(e.to_string()),
            Err(TryRecvError::Empty) => EstadoIdentidad::Cargando,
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

    fn carpeta_temporal() -> PathBuf {
        std::env::temp_dir().join(format!("tsubaki-prueba-{}", uuid::Uuid::new_v4()))
    }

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
        assert!(matches!(carga.estado, EstadoIdentidad::Cargando));
        esperar(&mut carga);
        match &carga.estado {
            EstadoIdentidad::Lista { identidad, huella } => {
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
        assert!(rx.recv_timeout(Duration::from_secs(10)).is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }
}
