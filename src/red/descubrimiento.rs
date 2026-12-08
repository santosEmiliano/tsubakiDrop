// [Tsubaki-XS9SPW]

use crate::error::ErrorCanal;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// [Tsubaki-HYRENR]
pub const APP: &str = "tsubakidrop/1";
// [Tsubaki-J52Z3B]
const MAX_ANUNCIO: usize = 512;
// [Tsubaki-NSVSWZ]
const MAX_NOMBRE: usize = 32;
// [Tsubaki-LWNXUN]
pub const VIGENCIA: Duration = Duration::from_secs(4);

// [Tsubaki-LT4Q9R]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anuncio {
    pub app: String,
    pub nombre: String,
    pub puerto: u16,
    pub huella: String,
}

// [Tsubaki-NXP2H2]
pub struct Vecino {
    pub ip: Ipv4Addr,
    pub anuncio: Anuncio,
    pub visto: Instant,
}

// [Tsubaki-K72NAX]
pub fn codificar(anuncio: &Anuncio) -> Vec<u8> {
    serde_json::to_vec(anuncio).expect("un Anuncio siempre debería poder convertirse a JSON")
}

// [Tsubaki-ZBNDQL]
pub fn decodificar(bytes: &[u8]) -> Option<Anuncio> {
    if bytes.len() > MAX_ANUNCIO {
        return None;
    }

    let mut anuncio: Anuncio = serde_json::from_slice(bytes).ok()?;

    if anuncio.app != APP || anuncio.puerto == 0 || !huella_valida(&anuncio.huella) {
        return None;
    }

    anuncio.nombre = limpiar_nombre(&anuncio.nombre);
    Some(anuncio)
}

// [Tsubaki-JC9PCB]
fn huella_valida(huella: &str) -> bool {
    let grupos: Vec<&str> = huella.split(' ').collect();

    grupos.len() == 8 && grupos.iter().all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_hexdigit()))
}

// [Tsubaki-BFGD9G]
fn limpiar_nombre(nombre: &str) -> String {
    let limpio: String = nombre.chars().filter(|c| !c.is_control()).take(MAX_NOMBRE).collect();
    let limpio = limpio.trim().to_string();
    if limpio.is_empty() { "Equipo sin nombre".to_string() } else { limpio }
}

// [Tsubaki-Q6KKQ5]
fn ip_de_salida() -> Ipv4Addr {
    let ruta = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("192.0.2.1:9").and_then(|()| s.local_addr()));
    match ruta {
        Ok(SocketAddr::V4(local)) => *local.ip(),
        _ => Ipv4Addr::UNSPECIFIED,
    }
}

// [Tsubaki-NHCUQT]
fn abrir_anunciador(destino: SocketAddr) -> Result<UdpSocket, ErrorCanal> {
    let es_broadcast = matches!(destino, SocketAddr::V4(d) if d.ip().is_broadcast());
    let origen = if es_broadcast { ip_de_salida() } else { Ipv4Addr::UNSPECIFIED };
    let socket = UdpSocket::bind((origen, 0)).map_err(|e| ErrorCanal::Red(format!("no se pudo abrir el socket: {e}")))?;
    socket.set_broadcast(true).map_err(|e| ErrorCanal::Red(format!("no se pudo activar el broadcast: {e}")))?;
    Ok(socket)
}

// [Tsubaki-VTLBPV]
pub fn anunciar(anuncio: Anuncio, destino: SocketAddr, parar: Arc<AtomicBool>) -> Result<JoinHandle<()>, ErrorCanal> {
    abrir_anunciador(destino)?;

    let bytes = codificar(&anuncio);
    let manija = thread::spawn(move || {
        while !parar.load(Ordering::Relaxed) {
            if let Ok(socket) = abrir_anunciador(destino) {
                let _ = socket.send_to(&bytes, destino);
            }
            thread::sleep(Duration::from_secs(1));
        }
    });
    Ok(manija)
}

// [Tsubaki-G4PB9H]
pub fn escuchar(puerto: u16, avisos: Sender<Vecino>, parar: Arc<AtomicBool>) -> Result<JoinHandle<()>, ErrorCanal> {
    let socket = UdpSocket::bind(("0.0.0.0", puerto)).map_err(|e| ErrorCanal::Red(format!("no se pudo escuchar en el puerto {puerto}: {e}")))?;
    socket.set_read_timeout(Some(Duration::from_millis(500))).map_err(|e| ErrorCanal::Red(e.to_string()))?;

    let manija = thread::spawn(move || {
        let mut buffer = [0u8; 1024];
        while !parar.load(Ordering::Relaxed) {
            match socket.recv_from(&mut buffer) {
                Ok((cuantos, SocketAddr::V4(origen))) => {
                    if let Some(anuncio) = decodificar(&buffer[..cuantos]) {
                        let vecino = Vecino { ip: *origen.ip(), anuncio, visto: Instant::now() };
                        if avisos.send(vecino).is_err() {
                            break;
                        }
                    }
                }
                Ok(_) => {}
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => thread::sleep(Duration::from_millis(100)),
            }
        }
    });
    Ok(manija)
}

// [Tsubaki-BXUCX4]
pub fn vigentes(lista: &mut Vec<Vecino>, ahora: Instant) {
    lista.retain(|v| ahora.saturating_duration_since(v.visto) <= VIGENCIA);
    lista.sort_by(|a, b| b.visto.cmp(&a.visto));

    let mut ya_vistos = HashSet::new();

    lista.retain(|v| ya_vistos.insert((v.ip, v.anuncio.puerto)));
    lista.sort_by_key(|v| (v.ip, v.anuncio.puerto));
}

#[cfg(test)]
mod pruebas {
    use super::*;

    fn ejemplo() -> Anuncio {
        Anuncio {
            app: APP.to_string(),
            nombre: "Mac de prueba".to_string(),
            puerto: 7878,
            huella: "A1B2 C3D4 E5F6 0718 293A 4B5C 6D7E 8F90".to_string(),
        }
    }

    #[test]
    fn ida_y_vuelta() {
        assert_eq!(decodificar(&codificar(&ejemplo())), Some(ejemplo()));
    }

    #[test]
    fn rechaza_basura() {
        assert_eq!(decodificar(&[0xff, 0x00, 0x13, 0x37]), None);
        assert_eq!(decodificar(b"{}"), None);
        assert_eq!(decodificar(b"esto no es json"), None);

        let mut otro = ejemplo();
        otro.app = "otro-programa/1".to_string();
        assert_eq!(decodificar(&codificar(&otro)), None);

        let mut otro = ejemplo();
        otro.puerto = 0;
        assert_eq!(decodificar(&codificar(&otro)), None);

        let mut otro = ejemplo();
        otro.huella = "ZZZZ".to_string();
        assert_eq!(decodificar(&codificar(&otro)), None);

        let mut otro = ejemplo();
        otro.nombre = "a".repeat(600);
        assert_eq!(decodificar(&codificar(&otro)), None);
    }

    #[test]
    fn sanea_nombre() {
        let mut otro = ejemplo();
        otro.nombre = format!("a\nb{}", "z".repeat(60));
        let nombre = decodificar(&codificar(&otro)).unwrap().nombre;
        assert_eq!(nombre.chars().count(), 32);
        assert!(!nombre.contains('\n'));
    }

    #[test]
    fn nombre_vacio_tiene_reemplazo() {
        let mut otro = ejemplo();
        otro.nombre = "  \n ".to_string();
        assert_eq!(decodificar(&codificar(&otro)).unwrap().nombre, "Equipo sin nombre");
    }
    fn vecino(ultimo: u8, puerto: u16, nombre: &str, visto: Instant) -> Vecino {
        let mut anuncio = ejemplo();
        anuncio.puerto = puerto;
        anuncio.nombre = nombre.to_string();
        Vecino { ip: Ipv4Addr::new(192, 168, 1, ultimo), anuncio, visto }
    }

    #[test]
    fn quita_los_que_dejaron_de_anunciarse() {
        let base = Instant::now();
        let ahora = base + Duration::from_secs(5);
        let mut lista = vec![
            vecino(1, 7878, "viejo", base),
            vecino(2, 7878, "justo", base + Duration::from_secs(1)),
            vecino(3, 7878, "reciente", base + Duration::from_secs(4)),
        ];
        vigentes(&mut lista, ahora);
        let nombres: Vec<&str> = lista.iter().map(|v| v.anuncio.nombre.as_str()).collect();
        assert_eq!(nombres, ["justo", "reciente"]);
    }

    #[test]
    fn deja_uno_solo_por_equipo() {
        let base = Instant::now();
        let mut lista = vec![
            vecino(1, 7878, "reciente", base + Duration::from_secs(3)),
            vecino(1, 7878, "anterior", base + Duration::from_secs(1)),
        ];
        vigentes(&mut lista, base + Duration::from_secs(4));
        assert_eq!(lista.len(), 1);
        assert_eq!(lista[0].anuncio.nombre, "reciente");
    }

    #[test]
    fn mismo_ip_con_otro_puerto_no_es_repetido() {
        let base = Instant::now();
        let mut lista = vec![vecino(1, 7878, "a", base), vecino(1, 9000, "b", base)];
        vigentes(&mut lista, base);
        assert_eq!(lista.len(), 2);
    }

    #[test]
    fn el_orden_es_estable() {
        let base = Instant::now();
        let mut lista = vec![vecino(9, 7878, "z", base), vecino(2, 7878, "a", base + Duration::from_secs(1))];
        vigentes(&mut lista, base + Duration::from_secs(2));
        assert_eq!(lista[0].anuncio.nombre, "a");
        assert_eq!(lista[1].anuncio.nombre, "z");
    }
    fn puerto_libre() -> u16 {
        UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[test]
    fn el_anuncio_llega_por_loopback() {
        let puerto = puerto_libre();
        let (tx, rx) = std::sync::mpsc::channel();
        let parar = Arc::new(AtomicBool::new(false));
        let oyente = escuchar(puerto, tx, parar.clone()).unwrap();
        let anunciante = anunciar(ejemplo(), SocketAddr::from(([127, 0, 0, 1], puerto)), parar.clone()).unwrap();

        let vecino = rx.recv_timeout(Duration::from_secs(3)).expect("el anuncio no llegó en 3 s");
        assert_eq!(vecino.ip, Ipv4Addr::LOCALHOST);
        assert_eq!(vecino.anuncio, ejemplo());

        parar.store(true, Ordering::Relaxed);
        let inicio = Instant::now();
        oyente.join().unwrap();
        anunciante.join().unwrap();
        assert!(inicio.elapsed() < Duration::from_secs(2), "los hilos tardaron en parar");
    }

    #[test]
    fn ignora_la_basura_y_sigue_funcionando() {
        let puerto = puerto_libre();
        let (tx, rx) = std::sync::mpsc::channel();
        let parar = Arc::new(AtomicBool::new(false));
        let oyente = escuchar(puerto, tx, parar.clone()).unwrap();

        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let destino = SocketAddr::from(([127, 0, 0, 1], puerto));
        socket.send_to(b"esto es basura", destino).unwrap();
        socket.send_to(&codificar(&ejemplo()), destino).unwrap();

        let vecino = rx.recv_timeout(Duration::from_secs(3)).expect("el anuncio válido no llegó");
        assert_eq!(vecino.anuncio, ejemplo());
        assert!(rx.try_recv().is_err());

        parar.store(true, Ordering::Relaxed);
        oyente.join().unwrap();
    }

    #[test]
    fn puerto_ocupado_da_error() {
        let ocupado = UdpSocket::bind("0.0.0.0:0").unwrap();
        let puerto = ocupado.local_addr().unwrap().port();
        let (tx, _rx) = std::sync::mpsc::channel();
        let resultado = escuchar(puerto, tx, Arc::new(AtomicBool::new(false)));
        assert!(matches!(resultado, Err(ErrorCanal::Red(_))));
    }

    #[test]
    fn el_broadcast_sale_por_la_tarjeta_de_la_red() {
        let ip_de = |destino: &str| abrir_anunciador(destino.parse().unwrap()).unwrap().local_addr().unwrap().ip();
        assert_eq!(ip_de("255.255.255.255:7879"), std::net::IpAddr::V4(ip_de_salida()));
        assert!(!ip_de_salida().is_loopback());
        assert_eq!(ip_de("127.0.0.1:7879"), std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
}
