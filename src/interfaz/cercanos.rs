//! Equipos cercanos: escucha en otro hilo los anuncios de los receptores de la red.
//!
//! La red la hace la librería (`red::descubrimiento::escuchar`, de Santos): un hilo
//! que recibe los anuncios UDP y los manda por un canal. Aquí solo se juntan en una
//! lista y se quitan los que dejaron de anunciarse.

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::Instant;
use tsubakidrop::red::descubrimiento::{self, Vecino};

/// Lo más que se muestran: Así alguien que manda anuncios falsos desde muchas IP no llena la
/// memoria ni la pantalla. En una red de salón nunca hay tantos equipos con la app abierta.
pub const MAX_CERCANOS: usize = 32;

/// La escucha en curso.
pub struct Cercanos {
    rx: Option<Receiver<Vecino>>, // `None` si no se pudo abrir el puerto
    parar: Arc<AtomicBool>,       // Interruptor compartido con el hilo para apagarlo
    pub lista: Vec<Vecino>,       // Equipos vistos hace menos de 4 segundos
    pub error: Option<String>,    // Por qué no se puede escuchar, si es el caso
}

impl Cercanos {
    /// Empieza a escuchar anuncios en `puerto` (en la app, el 7879 del contrato).
    pub fn iniciar(puerto: u16) -> Self {
        let (tx, rx) = mpsc::channel(); // Tubo: el hilo de escucha mete, la ventana saca
        let parar = Arc::new(AtomicBool::new(false)); // Empieza en "no parar"
        // `Arc::clone` hace otra referencia al MISMO interruptor (no una copia del booleano)
        match descubrimiento::escuchar(puerto, tx, Arc::clone(&parar)) {
            // Se pudo abrir el puerto: el hilo ya está escuchando
            Ok(_manija) => Self { rx: Some(rx), parar, lista: Vec::new(), error: None },
            // No se pudo (por ejemplo, otra copia de la app ya usa el puerto)
            Err(e) => Self { rx: None, parar, lista: Vec::new(), error: Some(e.to_string()) },
        }
    }

    /// Recoge lo que llegó por el canal y quita a los que se fueron. Se llama en cada cuadro.
    pub fn revisar(&mut self, ahora: Instant) {
        // `if let Some(rx) = &self.rx` = solo si hay canal (si se pudo escuchar)
        if let Some(rx) = &self.rx {
            // `try_iter` saca todo lo que haya en el canal sin esperar, y se detiene cuando está vacío
            self.lista.extend(rx.try_iter());
        }
        // La función de Santos: quita a los que llevan más de 4 s sin anunciarse,
        // quita repetidos y ordena por IP para que la lista no salte
        descubrimiento::vigentes(&mut self.lista, ahora);
        self.lista.truncate(MAX_CERCANOS); // Si son más, se quedan los primeros (por IP) y el resto se ignora
    }

    /// Quita a este mismo equipo: La app se anuncia y escucha a la vez, así que se oye a sí misma.
    // Se compara la huella de la llave y no la IP, porque una computadora puede tener varias IP
    pub fn quitar_propio(&mut self, huella_propia: &str) {
        self.lista.retain(|v| v.anuncio.huella != huella_propia); // retain deja solo los que cumplen
    }
}

// `Drop` se ejecuta solo cuando el valor deja de existir (por ejemplo, al cerrar la ventana).
// Prendemos el interruptor para que el hilo de escucha termine en menos de medio segundo
impl Drop for Cercanos {
    fn drop(&mut self) {
        self.parar.store(true, Ordering::Relaxed);
    }
}

/// Lee lo que la persona escribió en "Dirección IP". Solo acepta una IPv4 a la que
/// tenga sentido mandarle algo.
pub fn leer_ip(texto: &str) -> Result<Ipv4Addr, &'static str> {
    let texto = texto.trim(); // Sin espacios al inicio ni al final
    if texto.is_empty() {
        return Err("Escribe la dirección IP del otro equipo.");
    }
    // `parse` intenta convertir el texto a Ipv4Addr; `map_err` cambia su error por nuestro mensaje
    let ip: Ipv4Addr = texto.parse().map_err(|_| "Eso no es una IP válida (por ejemplo, 192.168.1.20).")?;
    // Direcciones que existen pero no son un equipo al que se le pueda enviar
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err("Esa dirección no es de un solo equipo.");
    }
    Ok(ip)
}

/// Dónde va la flor de un equipo en el radar: (ángulo en radianes, distancia del
/// centro de 0 a 1). Sale de la huella, así cada equipo siempre cae en el mismo lugar
/// y no brinca de un cuadro a otro.
pub fn posicion_en_radar(huella: &str) -> (f32, f32) {
    // Hash FNV-1a: mezcla cada byte de la huella en un número de 64 bits.
    // No es criptográfico; solo se usa para repartir las flores de forma fija
    let mut h: u64 = 0xcbf2_9ce4_8422_2325; // Valor inicial del algoritmo
    for b in huella.bytes() {
        h ^= b as u64; // XOR con el byte
        h = h.wrapping_mul(0x0100_0000_01b3); // Multiplica; `wrapping` = si se desborda, da la vuelta
    }
    // Con una parte del número sacamos el ángulo (0 a una vuelta completa)...
    let angulo = (h % 3600) as f32 / 3600.0 * std::f32::consts::TAU;
    // ...y con otra parte la distancia, entre 0.4 y 0.85 del radio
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
    // El propio anuncio se quita de la lista y los de los demás se quedan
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
        let puerto = 47_871; // Puerto de prueba, para no chocar con la app abierta (7879)
        let mut cercanos = Cercanos::iniciar(puerto);
        assert!(cercanos.error.is_none());

        // Mandamos un anuncio como lo haría un receptor
        let anuncio = Anuncio { app: APP.into(), nombre: "MacBook Air".into(), puerto: 7878, huella: HUELLA.into() };
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.send_to(&codificar(&anuncio), ("127.0.0.1", puerto)).unwrap();

        // Le damos hasta 3 segundos para llegar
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
        let ocupado = UdpSocket::bind("0.0.0.0:47872").unwrap(); // Alguien ya lo tiene
        let cercanos = Cercanos::iniciar(47_872);
        assert!(cercanos.error.is_some());
        drop(ocupado);
    }

    #[test]
    fn los_que_dejan_de_anunciarse_desaparecen() {
        let mut cercanos = Cercanos::iniciar(47_873);
        let anuncio = Anuncio { app: APP.into(), nombre: "Vieja".into(), puerto: 7878, huella: HUELLA.into() };
        // Un vecino visto hace 10 segundos (la vigencia es de 4)
        let hace_rato = Instant::now() - Duration::from_secs(10);
        cercanos.lista.push(Vecino { ip: Ipv4Addr::new(10, 0, 0, 2), anuncio, visto: hace_rato });
        cercanos.revisar(Instant::now());
        assert!(cercanos.lista.is_empty());
    }

    #[test]
    fn leer_ip_acepta_direcciones_normales() {
        assert_eq!(leer_ip("192.168.100.20"), Ok(Ipv4Addr::new(192, 168, 100, 20)));
        assert_eq!(leer_ip("  10.0.0.5 "), Ok(Ipv4Addr::new(10, 0, 0, 5))); // Espacios de más
        assert_eq!(leer_ip("127.0.0.1"), Ok(Ipv4Addr::LOCALHOST)); // Para probar en la misma PC
    }

    #[test]
    fn leer_ip_rechaza_lo_que_no_sirve_como_destino() {
        assert!(leer_ip("").is_err());
        assert!(leer_ip("192.168.1").is_err()); // Incompleta
        assert!(leer_ip("300.1.1.1").is_err()); // Número fuera de rango
        assert!(leer_ip("hola").is_err());
        assert!(leer_ip("0.0.0.0").is_err()); // "Cualquiera": no es un equipo
        assert!(leer_ip("255.255.255.255").is_err()); // Broadcast: le llegaría a todos
        assert!(leer_ip("224.0.0.1").is_err()); // Multicast: también es para grupos
    }

    #[test]
    fn la_posicion_en_el_radar_es_fija_y_cae_dentro() {
        let (a1, d1) = posicion_en_radar(HUELLA);
        let (a2, d2) = posicion_en_radar(HUELLA);
        assert_eq!((a1, d1), (a2, d2)); // Misma huella, mismo lugar
        assert!((0.0..std::f32::consts::TAU).contains(&a1));
        // Ni encima de "Tu equipo" ni pegada a la orilla
        assert!((0.4..=0.85).contains(&d1), "distancia {d1}");
        // Otra huella casi siempre cae en otro lugar
        assert_ne!(posicion_en_radar("9F3A 22C1 7B0E 4D55 A1C8 03F2 6E91 BB47"), (a1, d1));
    }

    #[test]
    fn la_lista_tiene_un_tope_aunque_lleguen_muchos_anuncios() {
        // Alguien en la red manda anuncios falsos desde muchas IP para llenar la lista
        let mut cercanos = Cercanos::iniciar(47_874);
        for i in 0..200u8 {
            let anuncio = Anuncio { app: APP.into(), nombre: format!("falso {i}"), puerto: 7878, huella: HUELLA.into() };
            cercanos.lista.push(Vecino { ip: Ipv4Addr::new(10, 0, 1, i), anuncio, visto: Instant::now() });
        }
        cercanos.revisar(Instant::now());
        assert_eq!(cercanos.lista.len(), MAX_CERCANOS);
    }
}
