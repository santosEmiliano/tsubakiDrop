//! Anuncios por UDP broadcast para encontrar receptores.

use crate::error::ErrorCanal; // El tipo de error de error.rs
use serde::{Deserialize, Serialize}; // Para convertir el anuncio a JSON
use std::collections::HashSet;
use std::io::ErrorKind; // Para distinguir un tiempo agotado de un error de verdad
use std::net::{Ipv4Addr, SocketAddr, UdpSocket}; // IP y dirección con puerto
use std::sync::atomic::{AtomicBool, Ordering}; // Un booleano que varios hilos pueden leer y cambiar
use std::sync::mpsc::Sender; // Canal para mandar avisos a otro hilo
use std::sync::Arc; // Dato compartido entre hilos
use std::thread::{self, JoinHandle}; // El hilo en marcha
use std::time::{Duration, Instant}; // Instant es un momento, para medir cuánto pasó

pub const APP: &str = "tsubakidrop/1"; // Para ignorar anuncios de otros programas
const MAX_ANUNCIO: usize = 512; // Bytes máximos de un anuncio
const MAX_NOMBRE: usize = 32; // Caracteres máximos del nombre
pub const VIGENCIA: Duration = Duration::from_secs(4); // Sin anunciarse más tiempo que esto, un equipo se da por desaparecido

// Permite clonar, imprimir en consola, comparar con == y != y serializar y deserializar el struct
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
// Lo que un receptor avisa por broadcast cada segundo
pub struct Anuncio {
    pub app: String,
    pub nombre: String, // Cómo se llama el equipo
    pub puerto: u16, // Dónde está su servidor
    pub huella: String, // La de su llave pública
}

/// Un receptor visto en la red.
pub struct Vecino {
    pub ip: Ipv4Addr, // De dónde llegó el anuncio
    pub anuncio: Anuncio,
    pub visto: Instant, // Cuándo se vio por última vez
}

// De Anuncio a bytes (JSON)
pub fn codificar(anuncio: &Anuncio) -> Vec<u8> {
    serde_json::to_vec(anuncio).expect("un Anuncio siempre debería poder convertirse a JSON") // Texto JSON como bytes
}

// De bytes a Anuncio. None si no es válido
pub fn decodificar(bytes: &[u8]) -> Option<Anuncio> {
    if bytes.len() > MAX_ANUNCIO { // El anuncio es más grande que el máximo, así que se ignora sin leerlo
        return None;
    }

    let mut anuncio: Anuncio = serde_json::from_slice(bytes).ok()?; // Si no es un JSON con nuestros campos, da None

    // El anuncio es de otro programa, se recibe un puerto imposible o huella mal formada se retorna
    if anuncio.app != APP || anuncio.puerto == 0 || !huella_valida(&anuncio.huella) {
        return None;
    }

    anuncio.nombre = limpiar_nombre(&anuncio.nombre); // El nombre lo escribe cualquiera: se limpia
    Some(anuncio) // Some es la forma de decir "Si hay anuncio". Es lo que retorna la función
}

// Una huella válida son 8 grupos de 4 dígitos hexadecimales separados por espacio
fn huella_valida(huella: &str) -> bool {
    let grupos: Vec<&str> = huella.split(' ').collect(); // Parte el texto en los espacios

    // grupos.iter().all verifica que todos los elementos del vector cumplan la condición de dentro del paréntesis
    // |g| es una función sin nombre, g es el nombre por el cual se identifica al grupo que se esta iterando
    // de esta manera, se recorre cada grupo y se verifica que cumpla la condición
    grupos.len() == 8 && grupos.iter().all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_hexdigit()))
}

// Quita caracteres de control, corta a 32 caracteres y evita un nombre vacío
fn limpiar_nombre(nombre: &str) -> String {
    // Recorre letra por letra, descarta las de control y se queda con las primeras 32
    let limpio: String = nombre.chars().filter(|c| !c.is_control()).take(MAX_NOMBRE).collect();
    let limpio = limpio.trim().to_string(); // Quita espacios al inicio y al final
    if limpio.is_empty() { "Equipo sin nombre".to_string() } else { limpio }
}

// La IP de la tarjeta por la que este equipo sale a la red (la que tiene puerta de enlace)
// connect en UDP no manda nada: solo hace que el sistema elija la ruta, y local_addr dice desde qué IP saldría.
// 192.0.2.1 es una dirección reservada para ejemplos. Si no hay red, regresa 0.0.0.0 ("cualquiera")
fn ip_de_salida() -> Ipv4Addr {
    let ruta = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("192.0.2.1:9").and_then(|()| s.local_addr()));
    match ruta {
        Ok(SocketAddr::V4(local)) => *local.ip(),
        _ => Ipv4Addr::UNSPECIFIED,
    }
}

// El socket desde el que se manda un anuncio. Para un broadcast se fija la IP de salida: si no, Windows lo manda
// por una sola tarjeta y puede elegir una virtual (WSL, Hyper-V, VirtualBox, VPN), y nadie lo recibe
fn abrir_anunciador(destino: SocketAddr) -> Result<UdpSocket, ErrorCanal> {
    let es_broadcast = matches!(destino, SocketAddr::V4(d) if d.ip().is_broadcast());
    let origen = if es_broadcast { ip_de_salida() } else { Ipv4Addr::UNSPECIFIED };
    // Puerto 0 equivale a que el sistema elija uno libre para enviar
    let socket = UdpSocket::bind((origen, 0)).map_err(|e| ErrorCanal::Red(format!("no se pudo abrir el socket: {e}")))?;
    // Sin esto el sistema no deja mandar el broadcast
    socket.set_broadcast(true).map_err(|e| ErrorCanal::Red(format!("no se pudo activar el broadcast: {e}")))?;
    Ok(socket)
}

// Lo usa el receptor: arranca un hilo que se anuncia cada segundo hasta que `parar` sea true
pub fn anunciar(anuncio: Anuncio, destino: SocketAddr, parar: Arc<AtomicBool>) -> Result<JoinHandle<()>, ErrorCanal> {
    abrir_anunciador(destino)?; // Se prueba una vez aquí para avisar del error a quien llama

    let bytes = codificar(&anuncio); // El anuncio no cambia, así que se codifica una sola vez
    let manija = thread::spawn(move || { // Hilo nuevo, el move le pasa la propiedad de bytes y parar
        while !parar.load(Ordering::Relaxed) { // Mientras nadie ponga `parar` en true
            // Se abre en cada vuelta: así, si se cambia de red (otra IP), el siguiente anuncio ya sale bien
            if let Ok(socket) = abrir_anunciador(destino) {
                let _ = socket.send_to(&bytes, destino); // Si falla un envío se ignora y se intenta en el siguiente
            }
            thread::sleep(Duration::from_secs(1)); // Duerme un segundo
        }
    });
    Ok(manija) // La manija sirve para esperar a que el hilo termine
}

// Lo usa el emisor: arranca un hilo que manda cada Vecino por `avisos`
pub fn escuchar(puerto: u16, avisos: Sender<Vecino>, parar: Arc<AtomicBool>) -> Result<JoinHandle<()>, ErrorCanal> {
     // 0.0.0.0 recibe por cualquier tarjeta de red
    let socket = UdpSocket::bind(("0.0.0.0", puerto)).map_err(|e| ErrorCanal::Red(format!("no se pudo escuchar en el puerto {puerto}: {e}")))?;
     // Espera como máximo medio segundo, para poder revisar `parar`
    socket.set_read_timeout(Some(Duration::from_millis(500))).map_err(|e| ErrorCanal::Red(e.to_string()))?;

    let manija = thread::spawn(move || {
        let mut buffer = [0u8; 1024]; // Espacio donde cae cada mensaje, 1024 bytes es el doble del máximo válido
        while !parar.load(Ordering::Relaxed) {
            match socket.recv_from(&mut buffer) { // Espera un mensaje y dice cuántos bytes llegaron y de quién
                Ok((cuantos, SocketAddr::V4(origen))) => { // Llegó algo desde una dirección IPv4
                    if let Some(anuncio) = decodificar(&buffer[..cuantos]) { // Solo los primeros `cuantos` bytes, si es válido, entra
                        let vecino = Vecino { ip: *origen.ip(), anuncio, visto: Instant::now() }; // *origen.ip() saca la IP del préstamo
                        if avisos.send(vecino).is_err() { // Falla si nadie sigue leyendo el canal
                            break; // Entonces ya no tiene sentido seguir escuchando
                        }
                    }
                }
                Ok(_) => {} // Llegó desde una dirección IPv6, así que se ignora
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {} // Pasó el medio segundo sin nada, se vuelve a revisar `parar`
                Err(_) => thread::sleep(Duration::from_millis(100)), // Otro error, pausa corta para no girar a toda velocidad
            }
        }
    });
    Ok(manija)
}

// Quita de la lista a quien dejó de anunciarse
pub fn vigentes(lista: &mut Vec<Vecino>, ahora: Instant) {
    // retain conserva solo a quien cumple, saturating evita un error si `visto` es posterior a `ahora`
    lista.retain(|v| ahora.saturating_duration_since(v.visto) <= VIGENCIA);
    lista.sort_by(|a, b| b.visto.cmp(&a.visto)); // Primero los vistos más recientemente

    let mut ya_vistos = HashSet::new(); // Conjunto de (ip, puerto) que ya aparecieron

    // insert devuelve false si ya estaba, se descartan los repetidos y queda el más reciente
    lista.retain(|v| ya_vistos.insert((v.ip, v.anuncio.puerto)));
    lista.sort_by_key(|v| (v.ip, v.anuncio.puerto)); // Orden fijo para que la lista de la pantalla no salte
}

#[cfg(test)] // Solo se compila al correr los tests
mod pruebas {
    use super::*; // Trae todo lo de este archivo

    // Un anuncio válido de mentira para las pruebas
    fn ejemplo() -> Anuncio {
        Anuncio {
            app: APP.to_string(),
            nombre: "Mac de prueba".to_string(),
            puerto: 7878,
            huella: "A1B2 C3D4 E5F6 0718 293A 4B5C 6D7E 8F90".to_string(),
        }
    }

    #[test]
    // Lo que se codifica se recupera igual
    fn ida_y_vuelta() {
        assert_eq!(decodificar(&codificar(&ejemplo())), Some(ejemplo()));
    }

    #[test]
    // Basura, otros programas y datos imposibles se descartan
    fn rechaza_basura() {
        assert_eq!(decodificar(&[0xff, 0x00, 0x13, 0x37]), None); // Bytes sin sentido
        assert_eq!(decodificar(b"{}"), None); // JSON sin los campos
        assert_eq!(decodificar(b"esto no es json"), None);

        let mut otro = ejemplo();
        otro.app = "otro-programa/1".to_string();
        assert_eq!(decodificar(&codificar(&otro)), None); // Otra aplicación

        let mut otro = ejemplo();
        otro.puerto = 0;
        assert_eq!(decodificar(&codificar(&otro)), None); // Puerto 0

        let mut otro = ejemplo();
        otro.huella = "ZZZZ".to_string();
        assert_eq!(decodificar(&codificar(&otro)), None); // Huella mal formada

        let mut otro = ejemplo();
        otro.nombre = "a".repeat(600);
        assert_eq!(decodificar(&codificar(&otro)), None); // Más de 512 bytes
    }

    #[test]
    // El nombre pierde los saltos de línea y se corta a 32 caracteres
    fn sanea_nombre() {
        let mut otro = ejemplo();
        otro.nombre = format!("a\nb{}", "z".repeat(60));
        let nombre = decodificar(&codificar(&otro)).unwrap().nombre; // unwrap: si fuera None, la prueba falla
        assert_eq!(nombre.chars().count(), 32);
        assert!(!nombre.contains('\n'));
    }

    #[test]
    // Un nombre vacío se reemplaza por uno genérico
    fn nombre_vacio_tiene_reemplazo() {
        let mut otro = ejemplo();
        otro.nombre = "  \n ".to_string();
        assert_eq!(decodificar(&codificar(&otro)).unwrap().nombre, "Equipo sin nombre");
    }
    // Crea un Vecino de mentira, el último número de la IP, el puerto, el nombre y cuándo se vio
    fn vecino(ultimo: u8, puerto: u16, nombre: &str, visto: Instant) -> Vecino {
        let mut anuncio = ejemplo();
        anuncio.puerto = puerto;
        anuncio.nombre = nombre.to_string();
        Vecino { ip: Ipv4Addr::new(192, 168, 1, ultimo), anuncio, visto }
    }

    #[test]
    // Se va quien lleva más de 4 s sin anunciarse; el que está justo en 4 s se queda
    fn quita_los_que_dejaron_de_anunciarse() {
        let base = Instant::now();
        let ahora = base + Duration::from_secs(5); // Instant + Duration da un momento futuro
        let mut lista = vec![
            vecino(1, 7878, "viejo", base), // Visto hace 5 s
            vecino(2, 7878, "justo", base + Duration::from_secs(1)), // Hace 4 s
            vecino(3, 7878, "reciente", base + Duration::from_secs(4)), // Hace 1 s
        ];
        vigentes(&mut lista, ahora);
        let nombres: Vec<&str> = lista.iter().map(|v| v.anuncio.nombre.as_str()).collect(); // Solo los nombres, para comparar fácil
        assert_eq!(nombres, ["justo", "reciente"]);
    }

    #[test]
    // Si el mismo equipo (misma IP y puerto) aparece dos veces, queda el más reciente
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
    // Dos servidores en la misma IP pero con puertos distintos son equipos distintos
    fn mismo_ip_con_otro_puerto_no_es_repetido() {
        let base = Instant::now();
        let mut lista = vec![vecino(1, 7878, "a", base), vecino(1, 9000, "b", base)];
        vigentes(&mut lista, base);
        assert_eq!(lista.len(), 2);
    }

    #[test]
    // La lista sale siempre en el mismo orden (por IP)
    fn el_orden_es_estable() {
        let base = Instant::now();
        let mut lista = vec![vecino(9, 7878, "z", base), vecino(2, 7878, "a", base + Duration::from_secs(1))];
        vigentes(&mut lista, base + Duration::from_secs(2));
        assert_eq!(lista[0].anuncio.nombre, "a");
        assert_eq!(lista[1].anuncio.nombre, "z");
    }
    // Pide al sistema un puerto UDP libre y lo suelta, para usarlo en la prueba
    fn puerto_libre() -> u16 {
        UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[test]
    // Un anuncio sale de anunciar, llega a escuchar y ambos hilos paran cuando se les pide
    fn el_anuncio_llega_por_loopback() {
        let puerto = puerto_libre();
        let (tx, rx) = std::sync::mpsc::channel(); // tx manda, rx recibe
        let parar = Arc::new(AtomicBool::new(false));
        let oyente = escuchar(puerto, tx, parar.clone()).unwrap(); // clone de un Arc: otro dueño del mismo dato
        let anunciante = anunciar(ejemplo(), SocketAddr::from(([127, 0, 0, 1], puerto)), parar.clone()).unwrap();

        let vecino = rx.recv_timeout(Duration::from_secs(3)).expect("el anuncio no llegó en 3 s");
        assert_eq!(vecino.ip, Ipv4Addr::LOCALHOST);
        assert_eq!(vecino.anuncio, ejemplo());

        parar.store(true, Ordering::Relaxed); // Pide a los dos hilos que paren
        let inicio = Instant::now();
        oyente.join().unwrap(); // join espera a que el hilo termine
        anunciante.join().unwrap();
        assert!(inicio.elapsed() < Duration::from_secs(2), "los hilos tardaron en parar");
    }

    #[test]
    // Un mensaje basura no llega a la lista ni detiene al oyente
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
        assert!(rx.try_recv().is_err()); // De la basura no llegó nada

        parar.store(true, Ordering::Relaxed);
        oyente.join().unwrap();
    }

    #[test]
    // Escuchar en un puerto ocupado da un error normal, no un cierre del programa
    fn puerto_ocupado_da_error() {
        let ocupado = UdpSocket::bind("0.0.0.0:0").unwrap();
        let puerto = ocupado.local_addr().unwrap().port();
        let (tx, _rx) = std::sync::mpsc::channel();
        let resultado = escuchar(puerto, tx, Arc::new(AtomicBool::new(false)));
        assert!(matches!(resultado, Err(ErrorCanal::Red(_)))); // matches! comprueba que sea esa variante
    }

    #[test]
    // Un broadcast sale desde la IP de la tarjeta con salida a la red; lo demás (como las pruebas en 127.0.0.1) no se fija
    fn el_broadcast_sale_por_la_tarjeta_de_la_red() {
        let ip_de = |destino: &str| abrir_anunciador(destino.parse().unwrap()).unwrap().local_addr().unwrap().ip();
        assert_eq!(ip_de("255.255.255.255:7879"), std::net::IpAddr::V4(ip_de_salida()));
        assert!(!ip_de_salida().is_loopback());
        assert_eq!(ip_de("127.0.0.1:7879"), std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
}
