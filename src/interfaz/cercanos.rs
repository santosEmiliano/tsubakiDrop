// [Tsubaki-JD72VN]

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::Instant;
use tsubakidrop::red::descubrimiento::{self, Vecino};

// [Tsubaki-NLVA72]
pub const MAX_CERCANOS: usize = 32;

// [Tsubaki-G57DBC]
pub struct Cercanos {
    rx: Option<Receiver<Vecino>>,
    parar: Arc<AtomicBool>,
    pub lista: Vec<Vecino>,
    pub error: Option<String>,
}

impl Cercanos {
    // [Tsubaki-CC8HAK]
    pub fn iniciar(puerto: u16) -> Self {
        let (tx, rx) = mpsc::channel();
        let parar = Arc::new(AtomicBool::new(false));
        match descubrimiento::escuchar(puerto, tx, Arc::clone(&parar)) {
            Ok(_manija) => Self { rx: Some(rx), parar, lista: Vec::new(), error: None },
            Err(e) => Self { rx: None, parar, lista: Vec::new(), error: Some(e.to_string()) },
        }
    }

    // [Tsubaki-WKD3CJ]
    pub fn revisar(&mut self, ahora: Instant) {
        if let Some(rx) = &self.rx {
            self.lista.extend(rx.try_iter());
        }
        descubrimiento::vigentes(&mut self.lista, ahora);
        self.lista.truncate(MAX_CERCANOS);
    }

    // [Tsubaki-FW4B8X]
    pub fn quitar_propio(&mut self, huella_propia: &str) {
        self.lista.retain(|v| v.anuncio.huella != huella_propia);
    }
}

impl Drop for Cercanos {
    // [Tsubaki-N3V83R]
    fn drop(&mut self) {
        self.parar.store(true, Ordering::Relaxed);
    }
}

// [Tsubaki-6B9EV8]
pub fn leer_ip(texto: &str) -> Result<Ipv4Addr, &'static str> {
    let texto = texto.trim();
    if texto.is_empty() {
        return Err("Escribe la dirección IP del otro equipo.");
    }
    let ip: Ipv4Addr = texto.parse().map_err(|_| "Eso no es una IP válida (por ejemplo, 192.168.1.20).")?;
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err("Esa dirección no es de un solo equipo.");
    }
    Ok(ip)
}

// [Tsubaki-RV8JBX]
pub fn posicion_en_radar(huella: &str) -> (f32, f32) {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in huella.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let angulo = (h % 3600) as f32 / 3600.0 * std::f32::consts::TAU;
    let distancia = 0.4 + ((h >> 16) % 1000) as f32 / 1000.0 * 0.45;
    (angulo, distancia)
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Duration;
    use tsubakidrop::red::descubrimiento::{codificar, Anuncio, APP};

    const HUELLA: &str = "0072 4806 87EF 17FF 7520 6A09 FFB9 F91C";

    #[test]
    fn no_se_lista_a_si_mismo() {
        let vecino = |ultimo: u8, huella: &str| Vecino {
            ip: Ipv4Addr::new(192, 168, 1, ultimo),
            anuncio: Anuncio { app: APP.into(), nombre: "equipo".into(), puerto: 7878, huella: huella.into() },
            visto: Instant::now(),
        };
        let otra = "1111 2222 3333 4444 5555 6666 7777 8888";
        let mut c = Cercanos { rx: None, parar: Arc::new(AtomicBool::new(false)), lista: vec![vecino(1, HUELLA), vecino(2, otra)], error: None };
        c.quitar_propio(HUELLA);
        assert_eq!(c.lista.len(), 1);
        assert_eq!(c.lista[0].anuncio.huella, otra);
    }

    #[test]
    fn un_anuncio_recibido_aparece_en_la_lista() {
        let puerto = 47_871;
        let mut cercanos = Cercanos::iniciar(puerto);
        assert!(cercanos.error.is_none());

        let anuncio = Anuncio { app: APP.into(), nombre: "MacBook Air".into(), puerto: 7878, huella: HUELLA.into() };
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.send_to(&codificar(&anuncio), ("127.0.0.1", puerto)).unwrap();

        let limite = Instant::now() + Duration::from_secs(3);
        while cercanos.lista.is_empty() && Instant::now() < limite {
            cercanos.revisar(Instant::now());
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(cercanos.lista.len(), 1);
        assert_eq!(cercanos.lista[0].anuncio.nombre, "MacBook Air");
    }

    #[test]
    fn si_el_puerto_esta_ocupado_queda_el_error() {
        let ocupado = UdpSocket::bind("0.0.0.0:47872").unwrap();
        let cercanos = Cercanos::iniciar(47_872);
        assert!(cercanos.error.is_some());
        drop(ocupado);
    }

    #[test]
    fn los_que_dejan_de_anunciarse_desaparecen() {
        let mut cercanos = Cercanos::iniciar(47_873);
        let anuncio = Anuncio { app: APP.into(), nombre: "Vieja".into(), puerto: 7878, huella: HUELLA.into() };
        let hace_rato = Instant::now() - Duration::from_secs(10);
        cercanos.lista.push(Vecino { ip: Ipv4Addr::new(10, 0, 0, 2), anuncio, visto: hace_rato });
        cercanos.revisar(Instant::now());
        assert!(cercanos.lista.is_empty());
    }

    #[test]
    fn leer_ip_acepta_direcciones_normales() {
        assert_eq!(leer_ip("192.168.100.20"), Ok(Ipv4Addr::new(192, 168, 100, 20)));
        assert_eq!(leer_ip("  10.0.0.5 "), Ok(Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(leer_ip("127.0.0.1"), Ok(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn leer_ip_rechaza_lo_que_no_sirve_como_destino() {
        assert!(leer_ip("").is_err());
        assert!(leer_ip("192.168.1").is_err());
        assert!(leer_ip("300.1.1.1").is_err());
        assert!(leer_ip("hola").is_err());
        assert!(leer_ip("0.0.0.0").is_err());
        assert!(leer_ip("255.255.255.255").is_err());
        assert!(leer_ip("224.0.0.1").is_err());
    }

    #[test]
    fn la_posicion_en_el_radar_es_fija_y_cae_dentro() {
        let (a1, d1) = posicion_en_radar(HUELLA);
        let (a2, d2) = posicion_en_radar(HUELLA);
        assert_eq!((a1, d1), (a2, d2));
        assert!((0.0..std::f32::consts::TAU).contains(&a1));
        assert!((0.4..=0.85).contains(&d1), "distancia {d1}");
        assert_ne!(posicion_en_radar("9F3A 22C1 7B0E 4D55 A1C8 03F2 6E91 BB47"), (a1, d1));
    }

    #[test]
    fn la_lista_tiene_un_tope_aunque_lleguen_muchos_anuncios() {
        let mut cercanos = Cercanos::iniciar(47_874);
        for i in 0..200u8 {
            let anuncio = Anuncio { app: APP.into(), nombre: format!("falso {i}"), puerto: 7878, huella: HUELLA.into() };
            cercanos.lista.push(Vecino { ip: Ipv4Addr::new(10, 0, 1, i), anuncio, visto: Instant::now() });
        }
        cercanos.revisar(Instant::now());
        assert_eq!(cercanos.lista.len(), MAX_CERCANOS);
    }
}
