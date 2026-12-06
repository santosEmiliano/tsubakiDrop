// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Servidor HTTP del receptor. No sabe de criptografía.

use crate::acuse::Acuse; // La respuesta que se devuelve al emisor
use crate::error::ErrorCanal; // El tipo de error de error.rs
use serde::Deserialize; // Para deserializar yconvertir el JSON que llega en un struct
use std::io::Read; // Read: es el trait que sirve para leer bytes de algo (archivo, red...)
use std::path::Path; // Rutas de archivos
use std::sync::mpsc::Sender; // Sender: extremo de un canal para mandar avisos a otro hilo
use std::sync::Arc; // Arc: un dato compartido entre hilos
// Tipos del crate tiny_http, incluyen el encabezado HTTP, método (GET, POST...) y respuesta
use tiny_http::{Header, Method, Response};
use std::thread::{self, JoinHandle}; // thread: sirve para crear hilos. JoinHandle para esperar a que uno termine
use std::time::Duration; // Duration: un lapso de tiempo

const MAX_REGISTRO: usize = 16 * 1024; // 16 KiB: una llave RSA de 3072 bits en PEM mide ~0.7 KiB

// Lo que el servidor le pide al receptor. Así el servidor no necesita saber de criptografía
pub trait Manejador: Send + Sync {
    /// (PEM, huella) de la llave pública del receptor.
    // Para responder GET /llave-publica
    fn llave_publica(&self) -> (String, String);
    /// Procesa el cuerpo de POST /mensaje, ya guardado en disco
    // Para responder POST /mensaje
    fn procesar(&self, cuerpo: &Path) -> Acuse;
}

// Lo que el servidor le cuenta a la interfaz
pub enum AvisoServidor {
    // Alguien quiere enviar: la interfaz responde true o false por `responder`
    Solicitud { ip: String, huella_emisor: Option<String>, tamano: u64, responder: Sender<bool> },
    RegistroPendiente { pem: String }, // Un emisor quiere registrarse
    Recibiendo { hechos: u64, total: u64 }, // Avance de la descarga
    Error(String), // Algo salió mal
}

/// Servidor en marcha.
// El servidor ya encendido, para poder apagarlo
pub struct Servidor {
    // El servidor de tiny_http. Arc porque lo usan este struct y el hilo, y se necesita compartir datos
    http: Arc<tiny_http::Server>,
    hilo: JoinHandle<()>, // El hilo que recibe peticiones, para esperarlo al apagar
}

impl Servidor { // Métodos del servidor
    // Enciende el servidor y lo deja atendiendo en otro hilo
    pub fn iniciar(
        direccion: &str, // Por ejemplo "0.0.0.0:7878"
        manejador: Arc<dyn Manejador>, // Quién procesa los paquetes
        avisos: Sender<AvisoServidor>, // Canal por donde se avisa a la interfaz
        espera: Duration, // Cuánto esperar la respuesta de la persona
    ) -> Result<Self, ErrorCanal> {
        // Server::http abre el puerto. map_err convierte el error de tiny_http al error ErrorCanal del proyecto
        // y el ? sale de la función con ese error si falló (es como un return anticipado)
        let http = tiny_http::Server::http(direccion).map_err(|e| ErrorCanal::Red(e.to_string()))?;
        let http = Arc::new(http);
        let para_el_hilo = Arc::clone(&http);

        let hilo = thread::spawn(move || {
            // incoming_requests() entrega peticiones una por una y termina cuando se apaga el servidor
            for peticion in para_el_hilo.incoming_requests() {
                // Un hilo por petición, así, si una espera 60 s a que la persona acepte, las demás no se congelan
                let manejador = Arc::clone(&manejador);
                let avisos = avisos.clone();
                thread::spawn(move || atender(peticion, manejador, avisos, espera));
            }
        });

        Ok(Self { http, hilo })
    }

    /// Dirección en la que escucha, por ejemplo "127.0.0.1:7878". Sirve para las pruebas con puerto 0.
    // &self solo lee. Se usa Option porque tiny_http también soporta sockets que no son IP
    pub fn direccion(&self) -> Option<String> {
        self.http.server_addr().to_ip().map(|d| d.to_string())
    }

    // Apaga el servidor. self sin & significa que se consume el servidor real, después ya no existe
    pub fn detener(self) {
        self.http.unblock(); // Despierta al hilo que espera peticiones para que termine su ciclo
        let _ = self.hilo.join(); // Espera a que termine el servidor, el _ ignora el resultado a propósito
    }
}

// Atiende una petición: mira el método y la ruta y la manda a la función que le toca
fn atender(
    peticion: tiny_http::Request,
    manejador: Arc<dyn Manejador>,
    avisos: Sender<AvisoServidor>,
    espera: Duration,
) {
    let metodo = peticion.method().clone();
    // split('?').next() se queda con lo que va antes del "?", así se ignoran parámetros como "?x=1"
    let ruta = peticion.url().split('?').next().unwrap_or("").to_string();

    // match compara varias cosas a la vez, como un switch pero con patrones. _ es "cualquier otra"
    // Aquí se ponen las llamadas a las funciones de cada endpoint.
    match (metodo, ruta.as_str()) {
        (Method::Get, "/llave-publica") => llave_publica(peticion, manejador.as_ref()),
        (Method::Post, "/registro") => registro(peticion, &avisos),
        _ => responder_vacio(peticion, 404), // Ruta o método desconocido
    }
}

// GET /llave-publica: entrega la llave pública del receptor y su huella
// &dyn Manejador: se presta el manejador sin quedárselo, y dyn es "cualquiera que cumpla el trait"
fn llave_publica(peticion: tiny_http::Request, manejador: &dyn Manejador) {
    let (pem, huella) = manejador.llave_publica(); // Una tupla que separa en dos variables el manejador
    // json! arma un JSON con la forma que pide docs/contratos.md
    responder_json(peticion, 200, serde_json::json!({ "pem": pem, "huella": huella }));
}

// Lo que debe traer el cuerpo de POST /registro: {"pem": "..."}
// Deserialize deja que serde_json convierta el JSON en este struct
#[derive(Deserialize)]
struct SolicitudRegistro {
    pem: String,
}

// POST /registro: un emisor pide que el receptor lo conozca. Aquí solo se avisa a la interfaz.
// Aprobar o no es decisión de la persona y se maneja fuera del servidor
// &Sender: se presta el canal para mandar el aviso sin quedárselo
fn registro(mut peticion: tiny_http::Request, avisos: &Sender<AvisoServidor>) {
    // leer_cuerpo devuelve Ok(bytes) o Err(código HTTP). match decide qué hacer con cada caso
    let cuerpo = match leer_cuerpo(&mut peticion, MAX_REGISTRO) {
        Ok(bytes) => bytes,
        Err(codigo) => return responder_vacio(peticion, codigo), // return sale de la función
    };

    // from_slice convierte los bytes en el struct; si el JSON está mal o falta "pem", da error
    let solicitud: SolicitudRegistro = match serde_json::from_slice(&cuerpo) {
        Ok(s) => s,
        Err(_) => return rechazar(peticion, avisos, 400, "registro con JSON inválido"),
    };

    // Revisión superficial: el servidor no hace criptografía, solo descarta lo que claramente no es una llave
    if !solicitud.pem.starts_with("-----BEGIN PUBLIC KEY-----") {
        return rechazar(peticion, avisos, 400, "registro sin una llave pública en PEM");
    }

    // send puede fallar si la interfaz ya cerró su extremo del canal; sin quién apruebe, se responde 503
    if avisos.send(AvisoServidor::RegistroPendiente { pem: solicitud.pem }).is_err() {
        return responder_vacio(peticion, 503);
    }
    responder_vacio(peticion, 202); // 202 Accepted: recibido, falta que una persona lo apruebe
}

// Lee el cuerpo completo de una petición pequeña, sin pasar de `limite` bytes
// Err trae el código HTTP con el que hay que responder
fn leer_cuerpo(peticion: &mut tiny_http::Request, limite: usize) -> Result<Vec<u8>, u16> {
    let mut bytes = Vec::new();
    // take(n) corta la lectura en n bytes, así un cuerpo enorme no llena la memoria.
    // Se leen limite + 1 para poder notar si había más de lo permitido
    let leidos = peticion.as_reader().take(limite as u64 + 1).read_to_end(&mut bytes);
    if leidos.is_err() {
        return Err(400); // La conexión se cortó o llegó incompleto
    }
    if bytes.len() > limite {
        return Err(413); // 413: el cuerpo es demasiado grande
    }
    Ok(bytes)
}

// Responde con un código de error y deja constancia en la bitácora de la interfaz
fn rechazar(peticion: tiny_http::Request, avisos: &Sender<AvisoServidor>, codigo: u16, motivo: &str) {
    let _ = avisos.send(AvisoServidor::Error(motivo.to_string())); // Si nadie escucha, no pasa nada
    responder_vacio(peticion, codigo);
}

// Responde con un código y sin cuerpo
fn responder_vacio(peticion: tiny_http::Request, codigo: u16) {
    // let _ = ignora si no se pudo responder (por ejemplo, que el cliente ya se fue)
    let _ = peticion.respond(Response::empty(codigo));
}

// Responde con un código y un JSON en el cuerpo
fn responder_json(peticion: tiny_http::Request, codigo: u16, valor: serde_json::Value) {
    let mut respuesta = Response::from_string(valor.to_string()).with_status_code(codigo);
    // El encabezado Content-Type avisa que el cuerpo es JSON. if let: solo si se pudo crear
    if let Ok(cabecera) = Header::from_bytes("Content-Type", "application/json") {
        respuesta.add_header(cabecera);
    }
    let _ = peticion.respond(respuesta);
}

#[cfg(test)]
mod pruebas { // Solo se compila al correr los tests
    use super::*;
    use std::sync::mpsc::channel;

    // Manejador de mentira: devuelve datos fijos y no hace criptografía
    struct Falso;
    impl Manejador for Falso {
        fn llave_publica(&self) -> (String, String) {
            ("PEM-DE-PRUEBA".into(), "HUELLA-DE-PRUEBA".into())
        }
        fn procesar(&self, _cuerpo: &Path) -> Acuse {
            Acuse {
                id: "id".into(),
                sha512_paquete: "hash".into(),
                ok: true,
                paso_fallido: None,
                eventos: vec![],
                firma: "firma".into(),
            }
        }
    }

    // Enciende un servidor en un puerto libre (el 0 le pide uno al sistema operativo)
    fn encender() -> (Servidor, String, std::sync::mpsc::Receiver<AvisoServidor>) {
        let (tx, rx) = channel();
        let servidor = Servidor::iniciar("127.0.0.1:0", Arc::new(Falso), tx, Duration::from_secs(2)).unwrap();
        let base = format!("http://{}", servidor.direccion().unwrap());
        (servidor, base, rx)
    }

    #[test]
    // Una ruta que no existe da 404
    fn una_ruta_desconocida_da_404() {
        let (servidor, base, _rx) = encender();
        let respuesta = ureq::get(&format!("{base}/nada")).call();
        // ureq trata los códigos 4xx como error; Error::Status trae el código
        assert!(matches!(respuesta, Err(ureq::Error::Status(404, _))));
        servidor.detener();
    }

    #[test]
    // Apagar el servidor cierra el puerto: ya no se puede conectar
    fn detener_cierra_el_puerto() {
        let (servidor, base, _rx) = encender();
        servidor.detener();
        assert!(ureq::get(&format!("{base}/nada")).call().is_err());
    }

    #[test]
    // GET /llave-publica devuelve el pem y la huella que da el manejador
    fn la_llave_publica_se_entrega() {
        let (servidor, base, _rx) = encender();
        let respuesta = ureq::get(&format!("{base}/llave-publica")).call().unwrap();
        assert_eq!(respuesta.status(), 200);
        let json: serde_json::Value = serde_json::from_str(&respuesta.into_string().unwrap()).unwrap();
        assert_eq!(json["pem"], "PEM-DE-PRUEBA");
        assert_eq!(json["huella"], "HUELLA-DE-PRUEBA");
        servidor.detener();
    }

    #[test]
    // La ruta existe solo para GET: con POST debe dar 404
    fn la_llave_publica_no_acepta_post() {
        let (servidor, base, _rx) = encender();
        let respuesta = ureq::post(&format!("{base}/llave-publica")).send_string("");
        assert!(matches!(respuesta, Err(ureq::Error::Status(404, _))));
        servidor.detener();
    }

    // PEM mínimo que pasa la revisión superficial del servidor
    const PEM_OK: &str = "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----\n";

    #[test]
    // Un registro válido responde 202 y le avisa a la interfaz con la llave recibida
    fn un_registro_valido_avisa_a_la_interfaz() {
        let (servidor, base, rx) = encender();
        let cuerpo = serde_json::json!({ "pem": PEM_OK }).to_string();
        let respuesta = ureq::post(&format!("{base}/registro")).send_string(&cuerpo).unwrap();
        assert_eq!(respuesta.status(), 202);
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            AvisoServidor::RegistroPendiente { pem } => assert_eq!(pem, PEM_OK),
            _ => panic!("se esperaba RegistroPendiente"),
        }
        servidor.detener();
    }

    #[test]
    // Un JSON roto o sin llave da 400, avisa el error y no deja nada pendiente de aprobar
    fn un_registro_malformado_da_400() {
        let (servidor, base, rx) = encender();
        for cuerpo in ["no es json", "{\"otra\": 1}", "{\"pem\": \"hola\"}"] {
            let r = ureq::post(&format!("{base}/registro")).send_string(cuerpo);
            assert!(matches!(r, Err(ureq::Error::Status(400, _))), "cuerpo: {cuerpo}");
            // Lo que llega a la interfaz debe ser un Error, nunca un RegistroPendiente
            assert!(matches!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), AvisoServidor::Error(_)));
        }
        servidor.detener();
    }

    #[test]
    // Un cuerpo de más de 16 KiB se rechaza con 413 sin guardarlo
    fn un_registro_enorme_da_413() {
        let (servidor, base, rx) = encender();
        let enorme = "a".repeat(MAX_REGISTRO + 1);
        let r = ureq::post(&format!("{base}/registro")).send_string(&enorme);
        assert!(matches!(r, Err(ureq::Error::Status(413, _))));
        assert!(rx.try_recv().is_err()); // No llegó ningún aviso
        servidor.detener();
    }
}
