// [Tsubaki-U8E999]

use eframe::egui;
use std::net::Ipv4Addr;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::Duration;
use tsubakidrop::red::mac::obtener_mac;

// [Tsubaki-G8Z8AN]
const INTENTOS: u32 = 20;
// [Tsubaki-ZKY3VG]
const ESPERA: Duration = Duration::from_millis(500);

// [Tsubaki-5VNGV3]
#[derive(Debug, PartialEq)]
pub enum Estado {
    Buscando,
    Encontrada(String),
    NoDisponible,
}

// [Tsubaki-4UZD9Y]
pub struct MacDestino {
    pub ip: Ipv4Addr,
    pub estado: Estado,
    rx: Receiver<Option<String>>,
}

impl MacDestino {
    // [Tsubaki-3NKW6T]
    pub fn buscar(ip: Ipv4Addr, ventana: egui::Context) -> Self {
        Self::buscar_con(ip, ventana, obtener_mac, ESPERA)
    }

    // [Tsubaki-VVABMN]
    fn buscar_con(
        ip: Ipv4Addr,
        ventana: egui::Context,
        leer: impl Fn(Ipv4Addr) -> Option<String> + Send + 'static,
        espera: Duration,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut mac = None;
            for _ in 0..INTENTOS {
                mac = leer(ip);
                if mac.is_some() {
                    break;
                }
                thread::sleep(espera);
            }
            let _ = tx.send(mac);
            ventana.request_repaint();
        });
        Self { ip, estado: Estado::Buscando, rx }
    }

    // [Tsubaki-86LX7G]
    pub fn revisar(&mut self) {
        match self.rx.try_recv() {
            Ok(Some(mac)) => self.estado = Estado::Encontrada(mac),
            Ok(None) => self.estado = Estado::NoDisponible,
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                if self.estado == Estado::Buscando {
                    self.estado = Estado::NoDisponible;
                }
            }
        }
    }

    // [Tsubaki-HQANXS]
    pub fn texto(&self) -> &str {
        match &self.estado {
            Estado::Buscando => "Buscando…",
            Estado::Encontrada(mac) => mac,
            Estado::NoDisponible => "No disponible",
        }
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    fn esperar(m: &mut MacDestino) {
        let limite = Instant::now() + Duration::from_secs(5);
        while m.estado == Estado::Buscando && Instant::now() < limite {
            m.revisar();
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn buscar(leer: impl Fn(Ipv4Addr) -> Option<String> + Send + 'static) -> MacDestino {
        let ip = Ipv4Addr::new(10, 0, 0, 2);
        MacDestino::buscar_con(ip, egui::Context::default(), leer, Duration::from_millis(1))
    }

    #[test]
    fn vuelve_a_preguntar_hasta_que_el_equipo_aparece() {
        let veces = Arc::new(AtomicU32::new(0));
        let contador = Arc::clone(&veces);
        let mut m = buscar(move |_| (contador.fetch_add(1, Ordering::SeqCst) >= 2).then(|| "AA:BB:CC:DD:EE:FF".to_string()));
        assert_eq!(m.texto(), "Buscando…");
        esperar(&mut m);
        assert_eq!(m.texto(), "AA:BB:CC:DD:EE:FF");
        assert_eq!(veces.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn si_nunca_aparece_se_dice_que_no_esta_disponible() {
        let mut m = buscar(|_| None);
        esperar(&mut m);
        assert_eq!(m.estado, Estado::NoDisponible);
        assert_eq!(m.texto(), "No disponible");
    }
}
