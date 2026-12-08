//! La MAC del equipo elegido. Se busca en otro hilo porque ejecuta el comando `arp`.

use eframe::egui;
use std::net::Ipv4Addr;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::Duration;
use tsubakidrop::red::mac::obtener_mac;

// El equipo aparece en la tabla ARP hasta que se habla con él (lo hace el emparejamiento, al mismo
// tiempo): Por eso se pregunta varias veces. 20 intentos de medio segundo son 10 segundos
const INTENTOS: u32 = 20;
const ESPERA: Duration = Duration::from_millis(500);

/// En qué va la búsqueda.
#[derive(Debug, PartialEq)]
pub enum Estado {
    Buscando,
    Encontrada(String),
    NoDisponible, // Por ejemplo, si el destino es este mismo equipo
}

/// La búsqueda de la MAC de un destino.
pub struct MacDestino {
    pub ip: Ipv4Addr, // De quién es, para saber si hay que buscar otra
    pub estado: Estado,
    rx: Receiver<Option<String>>, // Por aquí contesta el hilo
}

impl MacDestino {
    /// Empieza a buscar la MAC de esa IP.
    pub fn buscar(ip: Ipv4Addr, ventana: egui::Context) -> Self {
        Self::buscar_con(ip, ventana, obtener_mac, ESPERA)
    }

    // `leer` es la función que consulta la tabla ARP; las pruebas ponen una falsa
    // `impl Fn(...)` = acepta cualquier función o closure con esa forma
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
            let _ = tx.send(mac); // Falla solo si ya se eligió otro equipo, y no importa
            ventana.request_repaint();
        });
        Self { ip, estado: Estado::Buscando, rx }
    }

    /// Recoge la respuesta si ya llegó, sin esperar.
    pub fn revisar(&mut self) {
        match self.rx.try_recv() {
            Ok(Some(mac)) => self.estado = Estado::Encontrada(mac),
            Ok(None) => self.estado = Estado::NoDisponible,
            Err(TryRecvError::Empty) => {} // Sigue buscando
            // El hilo terminó: Si no alcanzó a contestar, no hay MAC
            Err(TryRecvError::Disconnected) => {
                if self.estado == Estado::Buscando {
                    self.estado = Estado::NoDisponible;
                }
            }
        }
    }

    /// Lo que se muestra en la pantalla.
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

    // Llama a revisar hasta que deje de buscar (máximo 5 s)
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
        // AtomicU32 = un contador que se puede cambiar desde otro hilo
        let veces = Arc::new(AtomicU32::new(0));
        let contador = Arc::clone(&veces);
        // fetch_add suma 1 y devuelve el valor anterior: Las dos primeras veces no hay nada
        let mut m = buscar(move |_| (contador.fetch_add(1, Ordering::SeqCst) >= 2).then(|| "AA:BB:CC:DD:EE:FF".to_string()));
        assert_eq!(m.texto(), "Buscando…");
        esperar(&mut m);
        assert_eq!(m.texto(), "AA:BB:CC:DD:EE:FF");
        assert_eq!(veces.load(Ordering::SeqCst), 3); // Al encontrarla deja de preguntar
    }

    #[test]
    fn si_nunca_aparece_se_dice_que_no_esta_disponible() {
        let mut m = buscar(|_| None);
        esperar(&mut m);
        assert_eq!(m.estado, Estado::NoDisponible);
        assert_eq!(m.texto(), "No disponible");
    }
}
