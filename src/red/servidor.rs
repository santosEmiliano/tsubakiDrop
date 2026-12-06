// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Servidor HTTP del receptor. No sabe de criptografía.

use crate::acuse::Acuse; // La respuesta que se devuelve al emisor
use crate::error::ErrorCanal; // El tipo de error de error.rs
use std::path::Path; // Rutas de archivos
use std::sync::mpsc::Sender; // Sender: extremo de un canal para mandar avisos a otro hilo
use std::sync::Arc; // Arc: un dato compartido entre hilos
// Tipos del crate tiny_http, incluyen el encabezado HTTP, método (GET, POST...) y respuesta
use tiny_http::{Header, Method, Response};
use std::thread::{self, JoinHandle}; // thread: sirve para crear hilos. JoinHandle para esperar a que uno termine
use std::time::Duration; // Duration: un lapso de tiempo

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
}
