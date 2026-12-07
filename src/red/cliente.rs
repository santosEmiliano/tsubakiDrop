// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Cliente HTTP del emisor, con proxy opcional para Burp.

use crate::acuse::Acuse; // La respuesta del receptor
use crate::error::ErrorCanal; // El tipo de error de error.rs
use crate::red::PUERTO_SERVIDOR; // El puerto 7878, el que se usa si el destino no trae uno
use serde::Deserialize; // Para convertir el JSON que llega en un struct
use std::io::{self, Read}; // Read: el trait para leer bytes; io: errores de entrada/salida
use std::net::{Ipv4Addr, SocketAddrV4}; // Una IP versión 4, y una IP junto con su puerto
use std::path::Path; // Rutas de archivos
use std::time::Duration; // Duration: un lapso de tiempo

// Cuánto esperar a que un equipo conteste al conectar. Un equipo apagado o fuera de la red da error a los 5 s
const TIEMPO_CONEXION: Duration = Duration::from_secs(5);
// Cuánto esperar sin que llegue ni salga ni un byte. Es por inactividad, no por duración total: un archivo
// grande puede tardar minutos, pero el receptor puede tardar hasta 60 s en contestar si acepta el envío
const TIEMPO_INACTIVIDAD: Duration = Duration::from_secs(90);
// Lo más grande que se acepta como respuesta de /llave-publica: una llave RSA de 3072 bits en PEM mide ~0.7 KiB
const MAX_RESPUESTA_LLAVE: u64 = 16 * 1024;

// Lo más grande que acepta el receptor en POST /registro. Se revisa aquí también para dar un error claro
// en lugar de mandar algo que el servidor va a rechazar con 413
const MAX_PEM: usize = 16 * 1024;

// Lo que contesta GET /llave-publica: {"pem": "...", "huella": "..."}
#[derive(Deserialize)]
struct RespuestaLlave {
    pem: String,
    huella: String,
}

/// Valida el destino que escribió la persona y lo convierte en una dirección segura de usar.
/// Acepta "192.168.1.5" (usa el puerto 7878) o "192.168.1.5:9000". Solo IPv4, nunca nombres de equipo.
// Todo lo que sea texto raro se rechaza aquí, antes de armar una URL o de llamar a un comando como arp
pub fn validar_destino(destino: &str) -> Result<SocketAddrV4, ErrorCanal> {
    // parse intenta convertir el texto a ese tipo y da Err si no tiene la forma exacta (sin espacios ni extras)
    // Primero se prueba "IP:puerto"; si no, solo "IP" con el puerto por defecto
    let direccion = match destino.parse::<SocketAddrV4>() {
        Ok(direccion) => direccion,
        Err(_) => match destino.parse::<Ipv4Addr>() {
            Ok(ip) => SocketAddrV4::new(ip, PUERTO_SERVIDOR),
            Err(_) => return Err(destino_invalido(destino)),
        },
    };

    // Direcciones que son válidas como texto pero no son un equipo al que se pueda enviar
    let ip = direccion.ip();
    if direccion.port() == 0 || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err(destino_invalido(destino));
    }
    Ok(direccion)
}

// Arma la URL completa para una ruta, por ejemplo "http://192.168.1.5:7878/llave-publica"
// Valida el destino primero, así que lo que llega a la URL ya es una IP con puerto y nada más
fn url(destino: &str, ruta: &str) -> Result<String, ErrorCanal> {
    let direccion = validar_destino(destino)?;
    Ok(format!("http://{direccion}{ruta}"))
}

// Comprueba que el receptor contestó exactamente con el código esperado
// &ureq::Response: se presta la respuesta solo para mirar su código
fn exigir_codigo(respuesta: &ureq::Response, esperado: u16) -> Result<(), ErrorCanal> {
    if respuesta.status() == esperado {
        Ok(())
    } else {
        Err(ErrorCanal::Red(format!(
            "el receptor respondió con el código {} en lugar de {esperado}",
            respuesta.status()
        )))
    }
}

// Convierte un error de ureq en uno nuestro, con un mensaje que la persona entienda
fn error_de_red(error: ureq::Error) -> ErrorCanal {
    match error {
        // El receptor sí contestó, pero con un código de error (4xx o 5xx)
        ureq::Error::Status(codigo, _) => ErrorCanal::Red(format!("el receptor respondió con el código {codigo}")),
        // No se pudo ni hablar con él
        ureq::Error::Transport(transporte) => {
            // Dentro del error de ureq puede venir el error del sistema; de ahí se saca si fue por tiempo agotado
            // source() es "el error que causó este"; downcast_ref pregunta si es de cierto tipo
            let causa = std::error::Error::source(&transporte).and_then(|e| e.downcast_ref::<io::Error>());
            let se_acabo_el_tiempo = matches!(causa.map(|e| e.kind()), Some(io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock));

            let mensaje = if se_acabo_el_tiempo {
                "el equipo no contestó a tiempo".to_string()
            } else {
                match transporte.kind() {
                    ureq::ErrorKind::ConnectionFailed => {
                        "no se pudo conectar con el equipo (¿está apagado, en otra red o con otro puerto?)".to_string()
                    }
                    ureq::ErrorKind::ProxyConnect | ureq::ErrorKind::ProxyUnauthorized => {
                        "no se pudo usar el proxy (¿está encendido Burp?)".to_string()
                    }
                    _ => format!("falló la comunicación con el equipo: {transporte}"),
                }
            };
            ErrorCanal::Red(mensaje)
        }
    }
}

// El error de un destino inválido. Se recorta el texto para no llenar la bitácora si alguien pega algo enorme
fn destino_invalido(destino: &str) -> ErrorCanal {
    let recortado: String = destino.chars().filter(|c| !c.is_control()).take(40).collect();
    ErrorCanal::Formato(format!("destino inválido: «{recortado}», se esperaba una IP como 192.168.1.5 o 192.168.1.5:7878"))
}

// El emisor del lado de la red
pub struct Cliente {
    agente: ureq::Agent, // El que hace las peticiones HTTP; guarda los tiempos límite y el proxy
}

impl Cliente { // Métodos del cliente
    // Crea el cliente. Option: Some("127.0.0.1:8080") para pasar por Burp, None para ir directo
    pub fn nuevo(proxy: Option<&str>) -> Result<Self, ErrorCanal> {
        Self::con_tiempos(proxy, TIEMPO_CONEXION, TIEMPO_INACTIVIDAD)
    }

    // Igual que nuevo, pero eligiendo los tiempos. Las pruebas lo usan para no esperar 5 segundos de verdad
    fn con_tiempos(proxy: Option<&str>, conexion: Duration, inactividad: Duration) -> Result<Self, ErrorCanal> {
        let mut constructor = ureq::AgentBuilder::new() // El constructor se va armando paso a paso
            .redirects(0) // Un receptor no debe poder mandarnos a otra dirección: una redirección es un error
            .timeout_connect(conexion)
            .timeout_read(inactividad)
            .timeout_write(inactividad);

        // if let Some(x) = ...: solo si hay proxy se entra al bloque
        if let Some(direccion) = proxy {
            // El proxy debe ser exactamente IP:puerto, como el de Burp (127.0.0.1:8080). Se valida antes de
            // dárselo a ureq, que acepta casi cualquier texto sin quejarse
            let direccion: SocketAddrV4 = direccion
                .parse()
                .map_err(|_| ErrorCanal::Formato("el proxy debe ser una IP con puerto, como 127.0.0.1:8080".to_string()))?;
            // Proxy::new entiende "IP:puerto"; to_string vuelve a convertir la dirección en texto
            let proxy = ureq::Proxy::new(direccion.to_string()).map_err(|e| ErrorCanal::Formato(format!("proxy inválido: {e}")))?;
            constructor = constructor.proxy(proxy);
        }
        Ok(Self { agente: constructor.build() })
    }

    /// Devuelve (PEM, huella).
    // GET /llave-publica. Solo revisa que la respuesta tenga la forma correcta: comprobar que la huella
    // corresponda a la llave lo hace quien la usa (envio.rs), porque el cliente no hace criptografía
    pub fn obtener_llave(&self, destino: &str) -> Result<(String, String), ErrorCanal> {
        let url = url(destino, "/llave-publica")?; // Valida el destino antes de tocar la red
        let respuesta = self.agente.get(&url).call().map_err(error_de_red)?; // ? sale con el error si falló
        exigir_codigo(&respuesta, 200)?; // Los 4xx y 5xx ya llegaron como error; esto atrapa lo demás (un 302...)

        // take corta la lectura: un receptor malicioso no puede llenarnos la memoria con una respuesta enorme
        let mut cuerpo = Vec::new();
        respuesta
            .into_reader()
            .take(MAX_RESPUESTA_LLAVE + 1)
            .read_to_end(&mut cuerpo)
            .map_err(|e| ErrorCanal::Red(format!("se cortó la respuesta del receptor: {e}")))?;
        if cuerpo.len() as u64 > MAX_RESPUESTA_LLAVE {
            return Err(ErrorCanal::Formato("la respuesta del receptor es demasiado grande".to_string()));
        }

        let llave: RespuestaLlave = serde_json::from_slice(&cuerpo)
            .map_err(|_| ErrorCanal::Formato("el receptor no respondió con una llave pública".to_string()))?;
        // Revisión superficial de la forma; la llave de verdad se comprueba al convertirla desde PEM
        if !llave.pem.starts_with("-----BEGIN PUBLIC KEY-----") || llave.huella.trim().is_empty() {
            return Err(ErrorCanal::Formato("el receptor respondió una llave con formato inválido".to_string()));
        }
        Ok((llave.pem, llave.huella))
    }

    // POST /registro: manda nuestra llave pública. El receptor responde 202 y una persona la aprueba allá;
    // aquí solo se sabe que la solicitud llegó, no que ya fue aprobada
    pub fn registrar(&self, destino: &str, pem: &str) -> Result<(), ErrorCanal> {
        let url = url(destino, "/registro")?; // Valida el destino antes de tocar la red

        // Se revisa antes de mandar para dar un error claro, en lugar de esperar el 400 o el 413 del receptor
        if !pem.starts_with("-----BEGIN PUBLIC KEY-----") {
            return Err(ErrorCanal::Formato("la llave a registrar no es una llave pública en PEM".to_string()));
        }
        if pem.len() > MAX_PEM {
            return Err(ErrorCanal::Formato("la llave a registrar es demasiado grande".to_string()));
        }

        // json! arma {"pem": "..."} y se encarga de escapar los saltos de línea del PEM
        let cuerpo = serde_json::json!({ "pem": pem }).to_string();
        let respuesta = self
            .agente
            .post(&url)
            .set("Content-Type", "application/json")
            .send_string(&cuerpo) // Manda el texto como cuerpo (con su Content-Length)
            .map_err(error_de_red)?;
        exigir_codigo(&respuesta, 202) // El resultado de esta función es el de la revisión: Ok(()) o el error
    }

    // POST /mensaje: manda el paquete leyéndolo del disco y devuelve el acuse
    pub fn enviar(&self, destino: &str, cuerpo: &Path) -> Result<Acuse, ErrorCanal> {
        todo!("issue #10")
    }
}

#[cfg(test)]
mod pruebas { // Solo se compila al correr los tests
    use super::*;

    #[test]
    // Una IP sola usa el puerto 7878; con puerto, usa el que se escribió
    fn un_destino_valido_se_acepta() {
        let sola = validar_destino("192.168.1.5").unwrap();
        assert_eq!(sola, SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 5), 7878));
        let con_puerto = validar_destino("192.168.1.5:9000").unwrap();
        assert_eq!(con_puerto.port(), 9000);
        assert!(validar_destino("127.0.0.1:7878").is_ok()); // La propia máquina sí: se usa para probar y con Burp
    }

    #[test]
    // Todo lo que no sea exactamente una IP o IP:puerto se rechaza, incluido lo que parece un ataque
    fn un_destino_raro_se_rechaza() {
        for malo in [
            "", " ", " 192.168.1.5", "192.168.1.5 ", "192.168.1.5\n", // Vacío o con espacios
            "192.168.1.5; rm -rf /", "192.168.1.5 && echo hola", "$(whoami)", "`id`", // Intentos de meter un comando
            "http://192.168.1.5", "192.168.1.5/llave-publica", "192.168.1.5:7878/x", "user@192.168.1.5", // URL, no IP
            "equipo.local", "localhost", "::1", // Nombres e IPv6: no se aceptan
            "192.168.1", "192.168.1.5.6", "300.1.1.1", "-1.2.3.4", "010.0.0.1", // IP mal formada
            "192.168.1.5:", "192.168.1.5:0", "192.168.1.5:99999", "192.168.1.5:abc", // Puerto malo
            "0.0.0.0", "255.255.255.255", "224.0.0.1", // No son un equipo
        ] {
            assert!(
                matches!(validar_destino(malo), Err(ErrorCanal::Formato(_))),
                "debía rechazarse: {malo:?}"
            );
        }
    }

    #[test]
    // El mensaje de error recorta lo que se pegó y quita los caracteres de control
    fn el_error_no_repite_basura() {
        let mensaje = validar_destino(&format!("\u{1b}[31m{}", "a".repeat(500))).unwrap_err().to_string();
        assert!(!mensaje.contains('\u{1b}'));
        assert!(mensaje.len() < 200);
    }

    #[test]
    // Se puede crear el cliente sin proxy y con el de Burp; un proxy vacío o ilegible da error
    fn el_cliente_acepta_proxy_opcional() {
        assert!(Cliente::nuevo(None).is_ok());
        assert!(Cliente::nuevo(Some("127.0.0.1:8080")).is_ok());
        assert!(matches!(Cliente::nuevo(Some("")), Err(ErrorCanal::Formato(_))));
        assert!(matches!(Cliente::nuevo(Some("   ")), Err(ErrorCanal::Formato(_))));
        for malo in ["127.0.0.1:no-es-puerto", "127.0.0.1", "127.0.0.1:0x", "localhost:8080", "http://127.0.0.1:8080", "127.0.0.1:8080 "] {
            assert!(matches!(Cliente::nuevo(Some(malo)), Err(ErrorCanal::Formato(_))), "proxy: {malo:?}");
        }
    }

    // ---- Contra el servidor real y contra servidores de mentira ----

    use crate::acuse::Acuse;
    use crate::red::servidor::{AvisoServidor, Manejador, Servidor};
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::sync::{mpsc::channel, Arc};
    use std::thread::{self, JoinHandle};

    const PEM_OK: &str = "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----\n";

    // Manejador de mentira para el servidor real: entrega una llave fija y nunca procesa nada
    struct Falso;
    impl Manejador for Falso {
        fn llave_publica(&self) -> (String, String) {
            (PEM_OK.into(), "AAAA BBBB".into())
        }
        fn procesar(&self, _cuerpo: &Path) -> Acuse {
            unreachable!("estas pruebas no mandan paquetes") // Si llega aquí, la prueba está mal
        }
    }

    // Enciende el servidor real en un puerto libre y devuelve "127.0.0.1:puerto"
    fn servidor_real() -> (Servidor, String, std::sync::mpsc::Receiver<AvisoServidor>) {
        let (tx, rx) = channel();
        let servidor = Servidor::iniciar("127.0.0.1:0", Arc::new(Falso), tx, Duration::from_secs(2)).unwrap();
        let direccion = servidor.direccion().unwrap();
        (servidor, direccion, rx)
    }

    // Un "servidor" que atiende una sola conexión y contesta lo que se le diga. Sirve también de "proxy" falso.
    // Devuelve su dirección y un hilo que al terminar entrega (primera línea de la petición, cuerpo)
    fn servidor_falso(respuesta: Vec<u8>) -> (String, JoinHandle<(String, String)>) {
        let escucha = TcpListener::bind("127.0.0.1:0").unwrap();
        let direccion = escucha.local_addr().unwrap().to_string();
        let hilo = thread::spawn(move || {
            let (mut conexion, _) = escucha.accept().unwrap();
            let mut lector = BufReader::new(conexion.try_clone().unwrap());
            let mut primera = String::new();
            lector.read_line(&mut primera).unwrap();
            let mut largo = 0usize;
            loop {
                // Se leen las cabeceras hasta la línea vacía, apuntando el Content-Length si viene
                let mut linea = String::new();
                lector.read_line(&mut linea).unwrap();
                if linea == "\r\n" || linea.is_empty() {
                    break;
                }
                if let Some(valor) = linea.to_ascii_lowercase().strip_prefix("content-length:") {
                    largo = valor.trim().parse().unwrap();
                }
            }
            // Si llegó un cuerpo, se lee completo: cerrar con bytes sin leer haría que el sistema corte la conexión
            // y el cliente perdería la respuesta
            let mut cuerpo = vec![0u8; largo];
            lector.read_exact(&mut cuerpo).unwrap();
            conexion.write_all(&respuesta).unwrap();
            (primera.trim_end().to_string(), String::from_utf8_lossy(&cuerpo).to_string())
        });
        (direccion, hilo)
    }

    // Una respuesta HTTP 200 con un cuerpo JSON
    fn http_200(cuerpo: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cuerpo}", cuerpo.len())
            .into_bytes()
    }

    #[test]
    // Contra el servidor real: llegan el PEM y la huella tal cual los dio el manejador
    fn la_llave_se_obtiene_del_servidor_real() {
        let (servidor, direccion, _rx) = servidor_real();
        let cliente = Cliente::nuevo(None).unwrap();
        let (pem, huella) = cliente.obtener_llave(&direccion).unwrap();
        assert_eq!(pem, PEM_OK);
        assert_eq!(huella, "AAAA BBBB");
        servidor.detener();
    }

    #[test]
    // Un destino inválido da error de formato sin intentar conectarse a nada
    fn un_destino_invalido_no_toca_la_red() {
        let cliente = Cliente::nuevo(None).unwrap();
        let r = cliente.obtener_llave("equipo.local; id");
        assert!(matches!(r, Err(ErrorCanal::Formato(_))));
    }

    #[test]
    // Un equipo sin servidor (puerto cerrado) da un error claro y enseguida
    fn un_equipo_sin_servidor_da_error_claro() {
        let libre = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap(); // Se cierra al terminar la línea
        let inicio = std::time::Instant::now();
        let r = Cliente::nuevo(None).unwrap().obtener_llave(&libre.to_string());
        match r {
            Err(ErrorCanal::Red(m)) => assert!(m.contains("no se pudo conectar"), "mensaje: {m}"),
            otra => panic!("se esperaba error de red, llegó {otra:?}"),
        }
        assert!(inicio.elapsed() < Duration::from_secs(3));
    }

    #[test]
    // Un equipo que acepta la conexión pero no contesta da error por tiempo, sin quedarse colgado
    fn un_equipo_que_no_contesta_da_error_por_tiempo() {
        let escucha = TcpListener::bind("127.0.0.1:0").unwrap();
        let direccion = escucha.local_addr().unwrap().to_string();
        // Acepta y se queda callado un rato; la conexión se mantiene abierta mientras vive este hilo
        let _mudo = thread::spawn(move || {
            let _conexion = escucha.accept();
            thread::sleep(Duration::from_secs(3));
        });
        let cliente = Cliente::con_tiempos(None, Duration::from_secs(5), Duration::from_millis(300)).unwrap();
        let inicio = std::time::Instant::now();
        match cliente.obtener_llave(&direccion) {
            Err(ErrorCanal::Red(m)) => assert!(m.contains("no contestó a tiempo"), "mensaje: {m}"),
            otra => panic!("se esperaba error por tiempo, llegó {otra:?}"),
        }
        assert!(inicio.elapsed() < Duration::from_secs(2)); // Esperó ~300 ms, no los 90 s
    }

    #[test]
    // Un código de error del receptor se informa con el número
    fn un_codigo_de_error_se_informa() {
        let (direccion, hilo) = servidor_falso(b"HTTP/1.1 500 Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
        let r = Cliente::nuevo(None).unwrap().obtener_llave(&direccion);
        match r {
            Err(ErrorCanal::Red(m)) => assert!(m.contains("500"), "mensaje: {m}"),
            otra => panic!("se esperaba error de red, llegó {otra:?}"),
        }
        hilo.join().unwrap();
    }

    #[test]
    // Respuestas que no son una llave bien formada se rechazan: texto, JSON sin campos, PEM falso, huella vacía
    fn una_respuesta_que_no_es_una_llave_se_rechaza() {
        for cuerpo in [
            "hola".to_string(),
            r#"{"otra": 1}"#.to_string(),
            r#"{"pem": "no es pem", "huella": "AAAA"}"#.to_string(),
            serde_json::json!({ "pem": PEM_OK, "huella": "  " }).to_string(),
        ] {
            let (direccion, hilo) = servidor_falso(http_200(&cuerpo));
            let r = Cliente::nuevo(None).unwrap().obtener_llave(&direccion);
            assert!(matches!(r, Err(ErrorCanal::Formato(_))), "cuerpo: {cuerpo}");
            hilo.join().unwrap();
        }
    }

    #[test]
    // Una respuesta de más de 16 KiB se rechaza sin guardarla completa
    fn una_respuesta_enorme_se_rechaza() {
        let enorme = serde_json::json!({ "pem": PEM_OK, "huella": "a".repeat(20_000) }).to_string();
        let (direccion, hilo) = servidor_falso(http_200(&enorme));
        let r = Cliente::nuevo(None).unwrap().obtener_llave(&direccion);
        assert!(matches!(r, Err(ErrorCanal::Formato(_))));
        let _ = hilo.join(); // El servidor falso puede fallar al escribir si el cliente cierra antes: no importa
    }

    #[test]
    // Un receptor que manda una respuesta gigante no consigue que se lea completa: el cliente corta en 16 KiB
    fn una_respuesta_gigante_no_se_lee_completa() {
        let escucha = TcpListener::bind("127.0.0.1:0").unwrap();
        let direccion = escucha.local_addr().unwrap().to_string();
        let servidor = thread::spawn(move || {
            let (mut conexion, _) = escucha.accept().unwrap();
            let mut basura = [0u8; 1024];
            let _ = conexion.read(&mut basura); // Se lee la petición (no importa qué dice)
            let total: usize = 64 * 1024 * 1024; // 64 MiB, mucho más de lo que caben los búferes del sistema
            let cabecera = format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n");
            conexion.write_all(cabecera.as_bytes()).unwrap();
            let bloque = vec![b'a'; 1024 * 1024];
            // true si el cliente cortó la conexión antes de que se pudiera mandar todo
            (0..64).any(|_| conexion.write_all(&bloque).is_err())
        });
        let r = Cliente::nuevo(None).unwrap().obtener_llave(&direccion);
        assert!(matches!(r, Err(ErrorCanal::Formato(_))));
        assert!(servidor.join().unwrap(), "el cliente leyó los 64 MiB completos");
    }

    #[test]
    // Una redirección no se sigue: el cliente no va a la otra dirección y da error
    fn una_redireccion_no_se_sigue() {
        let otro = TcpListener::bind("127.0.0.1:0").unwrap();
        otro.set_nonblocking(true).unwrap(); // accept() no espera: da WouldBlock si nadie llegó
        let destino_otro = otro.local_addr().unwrap();
        let redireccion = format!(
            "HTTP/1.1 302 Found\r\nLocation: http://{destino_otro}/llave-publica\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let (direccion, hilo) = servidor_falso(redireccion.into_bytes());
        let r = Cliente::nuevo(None).unwrap().obtener_llave(&direccion);
        assert!(matches!(&r, Err(ErrorCanal::Red(m)) if m.contains("302")), "resultado: {r:?}");
        hilo.join().unwrap();
        assert!(otro.accept().is_err()); // Nadie se conectó al otro servidor
    }

    #[test]
    // Con proxy, la petición llega al proxy en forma absoluta (lo que Burp necesita para mostrarla)
    fn con_proxy_la_peticion_pasa_por_el_proxy() {
        let cuerpo = serde_json::json!({ "pem": PEM_OK, "huella": "AAAA BBBB" }).to_string();
        let (proxy, hilo) = servidor_falso(http_200(&cuerpo));
        let cliente = Cliente::nuevo(Some(&proxy)).unwrap();
        // El destino no existe de verdad: si la petición llega al "proxy", es que el cliente lo usó
        let (pem, _) = cliente.obtener_llave("10.9.8.7:7878").unwrap();
        assert_eq!(pem, PEM_OK);
        assert_eq!(hilo.join().unwrap().0, "GET http://10.9.8.7:7878/llave-publica HTTP/1.1");
    }

    // ---- registrar ----

    #[test]
    // Contra el servidor real: el registro llega a la interfaz con la misma llave
    fn el_registro_llega_al_servidor_real() {
        let (servidor, direccion, rx) = servidor_real();
        Cliente::nuevo(None).unwrap().registrar(&direccion, PEM_OK).unwrap();
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            AvisoServidor::RegistroPendiente { pem } => assert_eq!(pem, PEM_OK),
            _ => panic!("se esperaba RegistroPendiente"),
        }
        servidor.detener();
    }

    #[test]
    // Una llave que no es PEM o es enorme se rechaza antes de mandar nada
    fn una_llave_mala_no_se_manda() {
        let (servidor, direccion, rx) = servidor_real();
        let cliente = Cliente::nuevo(None).unwrap();
        let enorme = format!("-----BEGIN PUBLIC KEY-----{}", "a".repeat(MAX_PEM));
        for mala in ["", "hola", "-----BEGIN PRIVATE KEY-----", enorme.as_str()] {
            assert!(matches!(cliente.registrar(&direccion, mala), Err(ErrorCanal::Formato(_))), "llave: {mala:.30}");
        }
        assert!(rx.try_recv().is_err()); // Al servidor no llegó nada
        servidor.detener();
    }

    #[test]
    // Un destino inválido da error de formato sin tocar la red
    fn registrar_con_destino_invalido_no_toca_la_red() {
        let r = Cliente::nuevo(None).unwrap().registrar("equipo.local", PEM_OK);
        assert!(matches!(r, Err(ErrorCanal::Formato(_))));
    }

    #[test]
    // Solo el 202 cuenta como éxito: un 200 o un 400 del receptor son error, con su código en el mensaje
    fn registrar_exige_el_202() {
        for (codigo, texto) in [(200, "OK"), (400, "Bad Request"), (503, "Service Unavailable")] {
            let (direccion, hilo) = servidor_falso(
                format!("HTTP/1.1 {codigo} {texto}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes(),
            );
            let r = Cliente::nuevo(None).unwrap().registrar(&direccion, PEM_OK);
            match r {
                Err(ErrorCanal::Red(m)) => assert!(m.contains(&codigo.to_string()), "código {codigo}, mensaje: {m}"),
                otra => panic!("con {codigo} se esperaba error de red, llegó {otra:?}"),
            }
            hilo.join().unwrap();
        }
    }

    #[test]
    // La petición va como POST /registro con un JSON {"pem": ...} (el PEM trae saltos de línea y debe sobrevivir)
    fn el_registro_manda_un_json_con_la_llave() {
        let (direccion, hilo) = servidor_falso(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
        Cliente::nuevo(None).unwrap().registrar(&direccion, PEM_OK).unwrap();
        let (linea, cuerpo) = hilo.join().unwrap();
        assert_eq!(linea, "POST /registro HTTP/1.1");
        let json: serde_json::Value = serde_json::from_str(&cuerpo).unwrap();
        assert_eq!(json["pem"], PEM_OK);
    }

    #[test]
    // Con proxy, el POST también pasa por él en forma absoluta
    fn registrar_pasa_por_el_proxy() {
        let (proxy, hilo) = servidor_falso(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec());
        Cliente::nuevo(Some(&proxy)).unwrap().registrar("10.9.8.7", PEM_OK).unwrap();
        assert_eq!(hilo.join().unwrap().0, "POST http://10.9.8.7:7878/registro HTTP/1.1");
    }
}
