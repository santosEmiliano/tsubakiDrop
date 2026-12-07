//! Servidor HTTP del receptor. No sabe de criptografía.

use crate::acuse::Acuse; // La respuesta que se devuelve al emisor
use crate::error::ErrorCanal; // El tipo de error de error.rs
use crate::paquete::{Encabezado, MAX_CONTENIDO, MAX_ENCABEZADO, TAM_BLOQUE, TAM_ETIQUETA}; // Medidas y encabezado del paquete
use crate::red::emparejamiento; // El compromiso y el código de 6 dígitos
use base64::{engine::general_purpose::STANDARD, Engine}; // Base64 estándar; Engine da encode y decode
use rand::{rngs::OsRng, RngCore}; // OsRng: números al azar del sistema operativo, aptos para criptografía
use subtle::ConstantTimeEq; // ct_eq: compara sin que el tiempo que tarda delate dónde difieren
use serde::Deserialize; // Para deserializar yconvertir el JSON que llega en un struct
use std::fs::{self, File}; // File: un archivo abierto; fs: operaciones como borrar un archivo
use std::io::{self, Read, Write}; // Read y Write: los traits para leer y escribir bytes (archivo, red...)
use std::path::{Path, PathBuf}; // Rutas de archivos; PathBuf es una ruta que se puede guardar y modificar
use std::sync::mpsc::{channel, Sender}; // Sender: extremo de un canal para mandar avisos a otro hilo
use std::sync::{Arc, Mutex}; // Arc: un dato compartido entre hilos; Mutex: candado para que solo un hilo lo toque a la vez
// Tipos del crate tiny_http, incluyen el encabezado HTTP, método (GET, POST...) y respuesta
use tiny_http::{Header, Method, Response};
use std::thread::{self, JoinHandle}; // thread: sirve para crear hilos. JoinHandle para esperar a que uno termine
use std::time::{Duration, Instant}; // Duration: un lapso de tiempo; Instant: un momento en el reloj

const MAX_REGISTRO: usize = 16 * 1024; // 16 KiB: una llave RSA de 3072 bits en PEM mide ~0.7 KiB

// Lo más grande que puede medir un POST /mensaje completo: el contenido máximo, más el largo (4 bytes),
// el encabezado, la etiqueta de 16 bytes de cada bloque y un margen de 64 KiB para el nombre del archivo
pub const MAX_PAQUETE: u64 = MAX_CONTENIDO
    + 4
    + MAX_ENCABEZADO as u64
    + (MAX_CONTENIDO / TAM_BLOQUE as u64 + 1) * TAM_ETIQUETA as u64
    + 64 * 1024;

// Cuánto dura un emparejamiento a medias antes de olvidarse: tiempo de sobra para que alguien teclee el código
const VIDA_SESION: Duration = Duration::from_secs(5 * 60);

// Un emparejamiento en marcha
struct Sesion {
    id: String,
    pem_emisor: String,
    compromiso: [u8; 32],           // SHA-256 del número del emisor, recibido antes de verlo
    nonce_receptor: [u8; 32],       // Nuestro número al azar
    nonce_emisor: Option<[u8; 32]>, // Some cuando el emisor ya lo reveló y coincidió
    creada: Instant,
}

// Solo se guarda un emparejamiento a la vez: uno nuevo reemplaza al anterior, así nadie puede llenar la memoria
type SesionActual = Mutex<Option<Sesion>>;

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
    // Un emisor reveló su número: hay que mostrar este código para que lo teclee allá
    Emparejando { ip: String, pem_emisor: String, codigo: String },
    // El emisor ya tecleó el código y firmó: la persona confirma por `responder`. Si dice que sí,
    // la interfaz debe aprobar la llave `pem_emisor`, igual que en un registro
    ConfirmarEmparejamiento { ip: String, pem_emisor: String, codigo: String, responder: Sender<bool> },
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
        let sesion: Arc<SesionActual> = Arc::new(Mutex::new(None)); // El emparejamiento en marcha, si hay

        let hilo = thread::spawn(move || {
            // incoming_requests() entrega peticiones una por una y termina cuando se apaga el servidor
            for peticion in para_el_hilo.incoming_requests() {
                // Un hilo por petición, así, si una espera 60 s a que la persona acepte, las demás no se congelan
                let manejador = Arc::clone(&manejador);
                let avisos = avisos.clone();
                let sesion = Arc::clone(&sesion);
                thread::spawn(move || atender(peticion, manejador, avisos, sesion, espera));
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
    sesion: Arc<SesionActual>,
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
        (Method::Post, "/emparejar/inicio") => emparejar_inicio(peticion, manejador.as_ref(), &avisos, &sesion),
        (Method::Post, "/emparejar/revelar") => emparejar_revelar(peticion, manejador.as_ref(), &avisos, &sesion),
        (Method::Post, "/emparejar/confirmar") => {
            emparejar_confirmar(peticion, manejador.as_ref(), &avisos, &sesion, espera)
        }
        (Method::Post, "/mensaje") => mensaje(peticion, manejador.as_ref(), &avisos, espera),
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

// Lo que trae POST /emparejar/inicio
#[derive(Deserialize)]
struct PeticionInicio {
    pem: String,
    compromiso: String, // SHA-256 en hexadecimal
}

// Lo que trae POST /emparejar/revelar
#[derive(Deserialize)]
struct PeticionRevelar {
    sesion: String,
    nonce: String, // 32 bytes en base64
}

// Paso 1 del emparejamiento: el emisor manda su llave y el compromiso; se le contesta con nuestra llave,
// un número al azar nuestro y el identificador de la sesión
fn emparejar_inicio(
    mut peticion: tiny_http::Request,
    manejador: &dyn Manejador,
    avisos: &Sender<AvisoServidor>,
    sesion: &SesionActual,
) {
    let cuerpo = match leer_cuerpo(&mut peticion, MAX_REGISTRO) {
        Ok(bytes) => bytes,
        Err(codigo) => return responder_vacio(peticion, codigo),
    };
    let pedido: PeticionInicio = match serde_json::from_slice(&cuerpo) {
        Ok(p) => p,
        Err(_) => return rechazar(peticion, avisos, 400, "emparejamiento con JSON inválido"),
    };
    if !pedido.pem.starts_with("-----BEGIN PUBLIC KEY-----") {
        return rechazar(peticion, avisos, 400, "emparejamiento sin una llave pública en PEM");
    }
    // and_then encadena: solo si el hexadecimal se pudo leer, se intenta convertir a exactamente 32 bytes
    let compromiso = match hex::decode(&pedido.compromiso).ok().and_then(|v| <[u8; 32]>::try_from(v).ok()) {
        Some(c) => c,
        None => return rechazar(peticion, avisos, 400, "emparejamiento con un compromiso inválido"),
    };

    let mut nonce_receptor = [0u8; 32];
    OsRng.fill_bytes(&mut nonce_receptor); // Llena el arreglo con bytes al azar
    let id = uuid::Uuid::new_v4().to_string();

    // lock() pide el candado; into_inner usa el dato aunque otro hilo haya fallado teniéndolo
    // El * escribe dentro del candado: la sesión anterior, si había, se descarta
    *sesion.lock().unwrap_or_else(|e| e.into_inner()) = Some(Sesion {
        id: id.clone(),
        pem_emisor: pedido.pem,
        compromiso,
        nonce_receptor,
        nonce_emisor: None,
        creada: Instant::now(),
    });

    let (pem, _huella) = manejador.llave_publica();
    responder_json(peticion, 200, serde_json::json!({ "sesion": id, "pem": pem, "nonce": STANDARD.encode(nonce_receptor) }));
}

// Paso 2: el emisor revela su número. Si coincide con el compromiso, ya se puede calcular el código
fn emparejar_revelar(
    mut peticion: tiny_http::Request,
    manejador: &dyn Manejador,
    avisos: &Sender<AvisoServidor>,
    sesion: &SesionActual,
) {
    let cuerpo = match leer_cuerpo(&mut peticion, MAX_REGISTRO) {
        Ok(bytes) => bytes,
        Err(codigo) => return responder_vacio(peticion, codigo),
    };
    let pedido: PeticionRevelar = match serde_json::from_slice(&cuerpo) {
        Ok(p) => p,
        Err(_) => return rechazar(peticion, avisos, 400, "revelación con JSON inválido"),
    };
    let nonce_emisor = match STANDARD.decode(&pedido.nonce).ok().and_then(|v| <[u8; 32]>::try_from(v).ok()) {
        Some(n) => n,
        None => return rechazar(peticion, avisos, 400, "revelación con un número inválido"),
    };
    let (pem_receptor, _huella) = manejador.llave_publica();

    // El candado se toma solo dentro de este bloque: al cerrar la llave se suelta, antes de responder por la red
    let resultado = {
        let mut guardada = sesion.lock().unwrap_or_else(|e| e.into_inner());
        revelar(&mut guardada, &pedido.sesion, nonce_emisor, &pem_receptor)
    };
    match resultado {
        Ok((pem_emisor, codigo)) => {
            let ip = ip_de(&peticion);
            if avisos.send(AvisoServidor::Emparejando { ip, pem_emisor, codigo }).is_err() {
                return responder_vacio(peticion, 503); // Sin interfaz no hay quién vea el código
            }
            responder_vacio(peticion, 200);
        }
        Err((codigo, motivo)) => rechazar(peticion, avisos, codigo, motivo),
    }
}

// Lo que trae POST /emparejar/confirmar
#[derive(Deserialize)]
struct PeticionConfirmar {
    sesion: String,
    firma: String, // En base64
}

// Lo que hace falta de una sesión para pedir la confirmación
struct PorConfirmar {
    pem_emisor: String,
    codigo: String,
}

// Paso 3: el emisor tecleó el código y manda su firma. Si la firma es buena, la persona del receptor
// tiene la última palabra
fn emparejar_confirmar(
    mut peticion: tiny_http::Request,
    manejador: &dyn Manejador,
    avisos: &Sender<AvisoServidor>,
    sesion: &SesionActual,
    espera: Duration,
) {
    let cuerpo = match leer_cuerpo(&mut peticion, MAX_REGISTRO) {
        Ok(bytes) => bytes,
        Err(codigo) => return responder_vacio(peticion, codigo),
    };
    let pedido: PeticionConfirmar = match serde_json::from_slice(&cuerpo) {
        Ok(p) => p,
        Err(_) => return rechazar(peticion, avisos, 400, "confirmación con JSON inválido"),
    };
    let firma = match STANDARD.decode(&pedido.firma) {
        Ok(f) => f,
        Err(_) => return rechazar(peticion, avisos, 400, "confirmación con una firma que no es base64"),
    };
    let (pem_receptor, _huella) = manejador.llave_publica();

    let resultado = {
        let mut guardada = sesion.lock().unwrap_or_else(|e| e.into_inner());
        confirmar(&mut guardada, &pedido.sesion, &firma, &pem_receptor)
    }; // El candado se suelta aquí: no se queda tomado mientras la persona decide
    let pendiente = match resultado {
        Ok(p) => p,
        Err((codigo, motivo)) => return rechazar(peticion, avisos, codigo, motivo),
    };

    // Igual que con un envío: un canal de un solo uso para la respuesta de la persona
    let (tx, rx) = channel::<bool>();
    let aviso = AvisoServidor::ConfirmarEmparejamiento {
        ip: ip_de(&peticion),
        pem_emisor: pendiente.pem_emisor,
        codigo: pendiente.codigo,
        responder: tx,
    };
    if avisos.send(aviso).is_err() {
        return responder_vacio(peticion, 503);
    }
    match rx.recv_timeout(espera) {
        Ok(true) => responder_vacio(peticion, 200),
        _ => rechazar(peticion, avisos, 403, "el emparejamiento no se confirmó en el receptor"),
    }
}

// La decisión de la confirmación, sin red. La sesión se usa una sola vez: con firma buena o mala, se descarta
fn confirmar(
    guardada: &mut Option<Sesion>,
    id: &str,
    firma: &[u8],
    pem_receptor: &str,
) -> Result<PorConfirmar, (u16, &'static str)> {
    let nonce_emisor = match guardada {
        Some(s) if s.id == id && vigente(s.creada, Instant::now()) => s.nonce_emisor,
        _ => return Err((404, "emparejamiento desconocido o vencido")),
    };
    let Some(nonce_emisor) = nonce_emisor else {
        return Err((409, "falta revelar el número antes de confirmar"));
    };
    // take() saca la sesión y deja None en su lugar: ya no se puede volver a usar
    let Some(usada) = guardada.take() else {
        return Err((404, "emparejamiento desconocido o vencido"));
    };

    let texto = emparejamiento::texto_a_firmar(&usada.pem_emisor, pem_receptor, &nonce_emisor, &usada.nonce_receptor);
    if !emparejamiento::firma_valida(&usada.pem_emisor, &texto, firma) {
        return Err((403, "la firma del emparejamiento no es válida: posible manipulación"));
    }
    let codigo = emparejamiento::codigo(&usada.pem_emisor, pem_receptor, &nonce_emisor, &usada.nonce_receptor);
    Ok(PorConfirmar { pem_emisor: usada.pem_emisor, codigo })
}

// La decisión de la revelación, sin red: devuelve (llave del emisor, código) o (código HTTP, motivo)
// &mut Option<Sesion>: puede modificar la sesión guardada, o borrarla
fn revelar(
    guardada: &mut Option<Sesion>,
    id: &str,
    nonce_emisor: [u8; 32],
    pem_receptor: &str,
) -> Result<(String, String), (u16, &'static str)> {
    // match con condición (if): la sesión debe existir, ser la que piden y no haber vencido
    let actual = match guardada {
        Some(s) if s.id == id && vigente(s.creada, Instant::now()) => s,
        _ => return Err((404, "emparejamiento desconocido o vencido")),
    };
    if actual.nonce_emisor.is_some() {
        return Err((409, "ese emparejamiento ya se había revelado")); // Solo hay un intento por sesión
    }
    // Se compara en tiempo constante, como todos los hashes del proyecto
    if !bool::from(emparejamiento::compromiso(&nonce_emisor).ct_eq(&actual.compromiso)) {
        *guardada = None; // Hizo trampa o alguien alteró el mensaje: la sesión se destruye
        return Err((403, "el número revelado no coincide con el compromiso: posible manipulación"));
    }
    actual.nonce_emisor = Some(nonce_emisor);
    let codigo = emparejamiento::codigo(&actual.pem_emisor, pem_receptor, &nonce_emisor, &actual.nonce_receptor);
    Ok((actual.pem_emisor.clone(), codigo))
}

// ¿La sesión sigue dentro de su tiempo de vida?
fn vigente(creada: Instant, ahora: Instant) -> bool {
    ahora.duration_since(creada) < VIDA_SESION
}

// La IP de quien hizo la petición, para mostrarla
fn ip_de(peticion: &tiny_http::Request) -> String {
    match peticion.remote_addr() {
        Some(direccion) => direccion.ip().to_string(),
        None => "desconocida".to_string(),
    }
}

// POST /mensaje: llega un paquete. Se lee el encabezado y se pregunta a la persona si lo acepta;
// solo si dice que sí se guardan los bloques en disco y se le entrega el archivo al Manejador
fn mensaje(
    mut peticion: tiny_http::Request,
    manejador: &dyn Manejador,
    avisos: &Sender<AvisoServidor>,
    espera: Duration,
) {
    // body_length() es el Content-Length. Si no viene (envío por partes), no se puede validar el tamaño
    let tamano = match peticion.body_length() {
        Some(t) => t as u64,
        None => return rechazar(peticion, avisos, 400, "envío sin Content-Length"),
    };
    if tamano > MAX_PAQUETE {
        return rechazar(peticion, avisos, 413, "envío más grande de lo permitido");
    }

    // Se leen el largo y el encabezado juntos (prefijo); Err trae el motivo del rechazo
    let prefijo = match leer_encabezado(&mut peticion, tamano) {
        Ok(bytes) => bytes,
        Err(motivo) => return rechazar(peticion, avisos, 400, motivo),
    };

    // La huella es lo que el emisor DICE ser, sin verificar. Si el JSON no se entiende, queda None:
    // la persona decide igual y el receptor reportará el fallo de formato más adelante
    // &prefijo[4..] es el pedazo del encabezado, sin los 4 bytes del largo
    let huella_emisor = serde_json::from_slice::<Encabezado>(&prefijo[4..])
        .ok() // Convierte el Result en Option: Ok(x) -> Some(x), Err -> None
        .map(|e| limpiar_huella(&e.huella_emisor)); // map aplica la función a lo que haya dentro del Some
    let ip = ip_de(&peticion);

    // Un canal de un solo uso: la interfaz contesta true o false por `tx`, y aquí se espera en `rx`
    let (tx, rx) = channel::<bool>();
    let solicitud = AvisoServidor::Solicitud { ip, huella_emisor, tamano, responder: tx };
    if avisos.send(solicitud).is_err() {
        return responder_vacio(peticion, 503); // Sin interfaz no hay quién acepte
    }

    // recv_timeout espera la respuesta como máximo `espera`. Ok(true) es el único camino que sigue;
    // Ok(false) es un "no" y Err es que se acabó el tiempo o la interfaz se cerró: todo eso es rechazo
    match rx.recv_timeout(espera) {
        Ok(true) => {}
        Ok(false) => return rechazar(peticion, avisos, 403, "envío rechazado por la persona"),
        Err(_) => return rechazar(peticion, avisos, 403, "sin respuesta a tiempo, se rechaza el envío"),
    }

    // Desde aquí la persona aceptó: recién ahora se toca el disco. El archivo va en la carpeta temporal
    // del sistema y con un nombre al azar (uuid), para que dos envíos a la vez no se pisen
    let ruta = std::env::temp_dir().join(format!("tsubakidrop-{}.bin", uuid::Uuid::new_v4()));
    let mut archivo = match File::create(&ruta) {
        Ok(f) => f,
        Err(e) => return rechazar(peticion, avisos, codigo_de_escritura(&e), "no se pudo crear el archivo temporal"),
    };
    // Mientras `temporal` exista, el archivo existe; al terminar la función (por donde sea) se borra solo
    let temporal = Temporal(ruta);

    // Primero se escribe lo que ya se leyó (largo y encabezado) y luego se copia el resto del cuerpo
    if let Err(e) = archivo.write_all(&prefijo) {
        return rechazar(peticion, avisos, codigo_de_escritura(&e), "no se pudo guardar el envío");
    }
    if let Err((codigo, motivo)) = guardar_cuerpo(peticion.as_reader(), &mut archivo, prefijo.len() as u64, tamano, avisos) {
        return rechazar(peticion, avisos, codigo, &motivo);
    }
    drop(archivo); // Cierra el archivo para que el Manejador lo pueda abrir sin problemas (en Windows importa)

    // El servidor no sabe qué hay dentro: el Manejador valida, descifra y arma el acuse
    let acuse = manejador.procesar(&temporal.0);
    drop(temporal); // Se borra ya, antes de responder, y no cuando termine la función

    // 200 si todo salió bien y 400 si alguna validación falló; en los dos casos el cuerpo es el acuse
    let codigo = if acuse.ok { 200 } else { 400 };
    match serde_json::to_value(&acuse) {
        Ok(json) => responder_json(peticion, codigo, json),
        Err(_) => rechazar(peticion, avisos, 500, "no se pudo armar el acuse"),
    }
}

// Un archivo temporal que se borra solo. Es como un objeto de C++ con destructor: Rust llama a `drop`
// cuando la variable sale de su alcance, aunque la función termine por un return, un error o un panic
struct Temporal(PathBuf);

impl Drop for Temporal {
    fn drop(&mut self) {
        // Si el Manejador ya lo borró (borrar el cifrado es parte de su trabajo), el error se ignora
        let _ = fs::remove_file(&self.0);
    }
}

// Copia al archivo lo que falta del cuerpo, por bloques de 1 MiB, para no cargar el envío en memoria.
// `hechos` arranca en lo que ya se leyó. Err trae (código HTTP, motivo)
fn guardar_cuerpo(
    lector: &mut dyn Read,
    destino: &mut File,
    ya_leidos: u64,
    tamano: u64,
    avisos: &Sender<AvisoServidor>,
) -> Result<(), (u16, String)> {
    let mut buffer = vec![0u8; TAM_BLOQUE]; // El único espacio que se usa, 1 MiB sin importar el tamaño del envío
    let mut hechos = ya_leidos;
    let mut ultimo_aviso = hechos;

    while hechos < tamano {
        // Se lee como máximo lo que falta, nunca más: un cliente no puede colar bytes de sobra
        let faltan = (tamano - hechos).min(buffer.len() as u64) as usize;
        let leidos = match lector.read(&mut buffer[..faltan]) {
            Ok(0) => return Err((400, "el envío se cortó antes de terminar".to_string())), // Ok(0) es fin de datos
            Ok(n) => n,
            Err(e) => return Err((400, format!("error al recibir el envío: {e}"))),
        };
        // Si el disco se llena, falla aquí y el código sale de codigo_de_escritura (507)
        destino
            .write_all(&buffer[..leidos])
            .map_err(|e| (codigo_de_escritura(&e), format!("no se pudo guardar el envío: {e}")))?;
        hechos += leidos as u64;

        // Se avisa cada 1 MiB (y al final) para no inundar a la interfaz con miles de mensajes
        if hechos - ultimo_aviso >= TAM_BLOQUE as u64 || hechos == tamano {
            ultimo_aviso = hechos;
            let _ = avisos.send(AvisoServidor::Recibiendo { hechos, total: tamano });
        }
    }
    Ok(())
}

// Qué código HTTP corresponde a un fallo al escribir en disco: 507 si no hay espacio, 500 en otro caso
// El espacio no se comprueba antes: se detecta cuando la escritura falla
fn codigo_de_escritura(error: &io::Error) -> u16 {
    if error.kind() == io::ErrorKind::StorageFull {
        507
    } else {
        500
    }
}

// Lee [u32 largo][encabezado] del cuerpo y devuelve esos mismos bytes, tal cual, para guardarlos después
// Err trae el motivo, para la bitácora
fn leer_encabezado(peticion: &mut tiny_http::Request, tamano: u64) -> Result<Vec<u8>, &'static str> {
    let lector = peticion.as_reader();

    let mut cuatro = [0u8; 4]; // Un arreglo de 4 bytes en cero
    // read_exact llena el arreglo completo o falla si el cuerpo se acaba antes
    if lector.read_exact(&mut cuatro).is_err() {
        return Err("envío demasiado corto para tener encabezado");
    }
    let largo = u32::from_be_bytes(cuatro) as u64; // big-endian, como pide docs/contratos.md

    if largo == 0 || largo > MAX_ENCABEZADO as u64 {
        return Err("largo de encabezado inválido");
    }
    if 4 + largo > tamano {
        return Err("el encabezado no cabe en el envío"); // El largo declarado es mayor que todo el cuerpo
    }

    let mut encabezado = vec![0u8; largo as usize]; // Ya se sabe que son ≤ 64 KiB
    if lector.read_exact(&mut encabezado).is_err() {
        return Err("encabezado incompleto");
    }
    let mut prefijo = cuatro.to_vec(); // Los 4 bytes del largo...
    prefijo.extend(encabezado); // ...seguidos del encabezado
    Ok(prefijo)
}

// La huella llega de un desconocido y se le muestra a una persona: se dejan solo letras, números,
// espacio, ":" y "-", y se corta a 64 caracteres, para que no cuele saltos de línea ni texto enorme
fn limpiar_huella(huella: &str) -> String {
    huella
        .chars() // Recorre el texto carácter por carácter
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | ':' | '-')) // Se queda con los que cumplen
        .take(64) // Corta a 64
        .collect() // Junta lo que quedó en un String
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

    // Manejador de mentira: devuelve datos fijos, no hace criptografía y recuerda lo que le llegó
    struct Falso {
        ok: bool, // Si el acuse que devuelve dice que todo salió bien
        // (ruta, contenido) de cada archivo que recibió en procesar. Mutex: se usa desde varios hilos
        visto: std::sync::Mutex<Vec<(std::path::PathBuf, Vec<u8>)>>,
    }
    impl Falso {
        fn nuevo(ok: bool) -> Arc<Self> {
            Arc::new(Self { ok, visto: Default::default() })
        }
    }
    impl Manejador for Falso {
        fn llave_publica(&self) -> (String, String) {
            ("PEM-DE-PRUEBA".into(), "HUELLA-DE-PRUEBA".into())
        }
        fn procesar(&self, cuerpo: &Path) -> Acuse {
            // Lee el archivo completo (en las pruebas es chico) y lo guarda para compararlo después
            let contenido = std::fs::read(cuerpo).unwrap();
            self.visto.lock().unwrap().push((cuerpo.to_path_buf(), contenido));
            Acuse {
                id: "id".into(),
                sha512_paquete: "hash".into(),
                ok: self.ok,
                paso_fallido: if self.ok { None } else { Some("9 Blake2".into()) },
                eventos: vec![],
                firma: "firma".into(),
            }
        }
    }

    // Nombres de los archivos del servidor que hay ahora en la carpeta temporal, ordenados
    fn archivos_temporales() -> Vec<String> {
        let mut nombres: Vec<String> = std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(|e| e.ok()) // filter_map se queda con los Ok y descarta los errores
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("tsubakidrop-") && n.ends_with(".bin") && !n.starts_with("tsubakidrop-cliente-"))
            .collect();
        nombres.sort();
        nombres
    }

    // Archivos que aparecieron después de `antes` y SIGUEN ahí tras esperar. Otras pruebas corren a la vez y
    // crean temporales que desaparecen solos en seguida; una fuga de verdad es la que se queda
    fn archivos_que_se_quedaron(antes: &[String]) -> Vec<String> {
        let mut nuevos: Vec<String> = archivos_temporales().into_iter().filter(|n| !antes.contains(n)).collect();
        for _ in 0..50 {
            if nuevos.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
            let ahora = archivos_temporales();
            nuevos.retain(|n| ahora.contains(n)); // retain deja solo los que cumplen: los que todavía existen
        }
        nuevos
    }

    // Enciende un servidor en un puerto libre (el 0 le pide uno al sistema operativo)
    fn encender() -> (Servidor, String, std::sync::mpsc::Receiver<AvisoServidor>) {
        encender_con(Duration::from_secs(2))
    }

    // Igual, pero eligiendo cuánto espera el servidor la respuesta de la persona
    fn encender_con(espera: Duration) -> (Servidor, String, std::sync::mpsc::Receiver<AvisoServidor>) {
        encender_con_manejador(Falso::nuevo(true), espera)
    }

    // Igual, pero con el manejador que se le pase (para poder revisarlo después)
    fn encender_con_manejador(
        manejador: Arc<Falso>,
        espera: Duration,
    ) -> (Servidor, String, std::sync::mpsc::Receiver<AvisoServidor>) {
        let (tx, rx) = channel();
        let servidor = Servidor::iniciar("127.0.0.1:0", manejador, tx, espera).unwrap();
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

    // ---- POST /mensaje ----

    // Arma un paquete como lo manda el emisor: [u32 largo][encabezado JSON][relleno en lugar de bloques]
    fn paquete(huella: &str, relleno: usize) -> Vec<u8> {
        let encabezado = Encabezado {
            version: 1,
            id: "id".into(),
            fecha: "fecha".into(),
            nonce: "n".into(),
            password_cifrado: "p".into(),
            sha384_original: "a".into(),
            sha512_cifrado: "b".into(),
            blake2_password: "c".into(),
            huella_emisor: huella.into(),
            firma: "f".into(),
        };
        let json = serde_json::to_vec(&encabezado).unwrap();
        let mut cuerpo = (json.len() as u32).to_be_bytes().to_vec();
        cuerpo.extend(json);
        cuerpo.extend(vec![7u8; relleno]);
        cuerpo
    }

    // Hace de "interfaz": espera la Solicitud, contesta `decision` y devuelve lo que la Solicitud traía
    fn contestar_solicitud(
        rx: std::sync::mpsc::Receiver<AvisoServidor>,
        decision: bool,
    ) -> JoinHandle<(String, Option<String>, u64)> {
        thread::spawn(move || match rx.recv_timeout(Duration::from_secs(3)).unwrap() {
            AvisoServidor::Solicitud { ip, huella_emisor, tamano, responder } => {
                responder.send(decision).unwrap();
                (ip, huella_emisor, tamano)
            }
            _ => panic!("se esperaba Solicitud"),
        })
    }

    // Manda una petición HTTP escrita a mano y devuelve la primera línea de la respuesta
    fn peticion_cruda(direccion: &str, texto: &str) -> String {
        let mut conexion = std::net::TcpStream::connect(direccion).unwrap();
        conexion.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        std::io::Write::write_all(&mut conexion, texto.as_bytes()).unwrap();
        let mut linea = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(conexion), &mut linea).unwrap();
        linea
    }

    #[test]
    // Si la persona acepta, la Solicitud trae la IP, la huella declarada y el tamaño exacto del cuerpo
    fn la_solicitud_trae_ip_huella_y_tamano() {
        let (servidor, base, rx) = encender();
        let cuerpo = paquete("AAAA:BBBB", 1000);
        let interfaz = contestar_solicitud(rx, true);
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&cuerpo);
        assert!(!matches!(r, Err(ureq::Error::Status(403, _)))); // No se rechazó
        let (ip, huella, tamano) = interfaz.join().unwrap();
        assert_eq!(ip, "127.0.0.1");
        assert_eq!(huella, Some("AAAA:BBBB".to_string()));
        assert_eq!(tamano, cuerpo.len() as u64);
        servidor.detener();
    }

    #[test]
    // Si la persona dice que no, 403
    fn un_envio_rechazado_da_403() {
        let (servidor, base, rx) = encender();
        let interfaz = contestar_solicitud(rx, false);
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&paquete("H", 1000));
        assert!(matches!(r, Err(ureq::Error::Status(403, _))));
        interfaz.join().unwrap();
        servidor.detener();
    }

    #[test]
    // Si nadie contesta en el tiempo límite, también 403 (aquí 300 ms en lugar de 60 s)
    fn sin_respuesta_a_tiempo_se_rechaza() {
        let (servidor, base, rx) = encender_con(Duration::from_millis(300));
        let inicio = std::time::Instant::now();
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&paquete("H", 1000));
        assert!(matches!(r, Err(ureq::Error::Status(403, _))));
        assert!(inicio.elapsed() >= Duration::from_millis(300)); // De verdad esperó
        assert!(matches!(rx.recv().unwrap(), AvisoServidor::Solicitud { .. })); // La interfaz sí fue avisada
        servidor.detener();
    }

    #[test]
    // Un encabezado que no es JSON no frena la pregunta: llega con huella None
    fn un_encabezado_ilegible_llega_sin_huella() {
        let (servidor, base, rx) = encender();
        let mut cuerpo = 9u32.to_be_bytes().to_vec();
        cuerpo.extend(b"no es json");
        let interfaz = contestar_solicitud(rx, false);
        let _ = ureq::post(&format!("{base}/mensaje")).send_bytes(&cuerpo);
        assert_eq!(interfaz.join().unwrap().1, None);
        servidor.detener();
    }

    #[test]
    // La huella declarada se limpia antes de mostrarse
    fn la_huella_declarada_se_limpia() {
        let sucia = format!("AB\nCD\u{1b}[31m{}", "x".repeat(200));
        let limpia = limpiar_huella(&sucia);
        assert!(!limpia.contains('\n') && !limpia.contains('\u{1b}'));
        assert_eq!(limpia.chars().count(), 64);
    }

    #[test]
    // Un largo de encabezado mayor a 64 KiB, cero, o mayor que el cuerpo: 400 y sin preguntar a nadie
    fn un_largo_de_encabezado_invalido_da_400() {
        let (servidor, base, rx) = encender();
        // (largo declarado, bytes que de verdad vienen después). El caso del medio trae bytes de sobra:
        // sin la revisión del largo máximo, el servidor sí los leería y preguntaría a la persona
        let casos = [(0u32, 100usize), (MAX_ENCABEZADO as u32 + 1, MAX_ENCABEZADO + 1), (5000, 100)];
        for (largo, reales) in casos {
            let mut cuerpo = largo.to_be_bytes().to_vec();
            cuerpo.extend(vec![b'{'; reales]);
            let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&cuerpo);
            assert!(matches!(r, Err(ureq::Error::Status(400, _))), "largo: {largo}");
            assert!(matches!(rx.recv().unwrap(), AvisoServidor::Error(_))); // Solo un error, nunca Solicitud
        }
        servidor.detener();
    }

    #[test]
    // Un Content-Length mayor al máximo da 413 sin esperar el cuerpo (no hace falta mandar 4 GiB)
    fn un_envio_mayor_al_maximo_da_413() {
        let (servidor, _base, rx) = encender();
        let direccion = servidor.direccion().unwrap();
        let texto = format!("POST /mensaje HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", MAX_PAQUETE + 1);
        assert!(peticion_cruda(&direccion, &texto).contains(" 413 "));
        assert!(matches!(rx.recv().unwrap(), AvisoServidor::Error(_)));
        servidor.detener();
    }

    #[test]
    // Sin Content-Length (envío por partes) da 400
    fn un_envio_sin_content_length_da_400() {
        let (servidor, _base, _rx) = encender();
        let direccion = servidor.direccion().unwrap();
        let texto = "POST /mensaje HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(peticion_cruda(&direccion, texto).contains(" 400 "));
        servidor.detener();
    }

    // ---- Guardar el envío y entregarlo al Manejador ----

    #[test]
    // El Manejador recibe el paquete idéntico byte por byte, el acuse llega como JSON con 200
    // y el archivo temporal ya no existe cuando se responde
    fn un_envio_aceptado_llega_igual_al_manejador() {
        let falso = Falso::nuevo(true);
        let (servidor, base, rx) = encender_con_manejador(falso.clone(), Duration::from_secs(2));
        let cuerpo = paquete("H", 3000);
        let interfaz = contestar_solicitud(rx, true);
        let respuesta = ureq::post(&format!("{base}/mensaje")).send_bytes(&cuerpo).unwrap();
        assert_eq!(respuesta.status(), 200);
        let acuse: Acuse = serde_json::from_str(&respuesta.into_string().unwrap()).unwrap();
        assert!(acuse.ok);
        interfaz.join().unwrap();

        let visto = falso.visto.lock().unwrap();
        assert_eq!(visto.len(), 1);
        assert_eq!(visto[0].1, cuerpo); // Los mismos bytes que se mandaron
        assert!(!visto[0].0.exists()); // Y el temporal ya se borró
        servidor.detener();
    }

    #[test]
    // Si el acuse trae un fallo, la respuesta es 400 y el cuerpo sigue siendo el acuse
    fn un_acuse_con_fallo_da_400() {
        let falso = Falso::nuevo(false);
        let (servidor, base, rx) = encender_con_manejador(falso.clone(), Duration::from_secs(2));
        let interfaz = contestar_solicitud(rx, true);
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&paquete("H", 100));
        match r {
            Err(ureq::Error::Status(400, respuesta)) => {
                let acuse: Acuse = serde_json::from_str(&respuesta.into_string().unwrap()).unwrap();
                assert!(!acuse.ok);
                assert_eq!(acuse.paso_fallido.as_deref(), Some("9 Blake2"));
            }
            otra => panic!("se esperaba 400, llegó {:?}", otra.map(|r| r.status())),
        }
        interfaz.join().unwrap();
        servidor.detener();
    }

    #[test]
    // Un envío que se corta a la mitad da 400, no llega al Manejador y deja un aviso de error
    fn un_envio_cortado_da_400_y_no_llega_al_manejador() {
        let falso = Falso::nuevo(true);
        let (servidor, _base, rx) = encender_con_manejador(falso.clone(), Duration::from_secs(2));
        let direccion = servidor.direccion().unwrap();
        let cuerpo = paquete("H", 1000);
        // Se promete 5000 bytes más de los que se mandan y luego se cierra el envío
        let mut texto = format!("POST /mensaje HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", cuerpo.len() + 5000).into_bytes();
        texto.extend(&cuerpo);
        let interfaz = std::thread::spawn(move || {
            // Contesta que sí y luego junta los avisos hasta ver el Error
            if let AvisoServidor::Solicitud { responder, .. } = rx.recv().unwrap() {
                responder.send(true).unwrap();
            }
            matches!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), AvisoServidor::Error(_))
        });
        let mut conexion = std::net::TcpStream::connect(&direccion).unwrap();
        conexion.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        std::io::Write::write_all(&mut conexion, &texto).unwrap();
        conexion.shutdown(std::net::Shutdown::Write).unwrap(); // "Ya no mando nada más"
        let mut linea = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(conexion), &mut linea).unwrap();
        assert!(linea.contains(" 400 "), "respuesta: {linea}");
        assert!(interfaz.join().unwrap()); // Llegó el aviso de error
        assert!(falso.visto.lock().unwrap().is_empty()); // El Manejador nunca fue llamado
        servidor.detener();
    }

    #[test]
    // El avance llega en aumento, con el total correcto, y el último aviso es "todo recibido"
    fn el_avance_llega_hasta_el_total() {
        let (servidor, base, rx) = encender();
        let cuerpo = paquete("H", 3 * TAM_BLOQUE); // 3 MiB y un poco más
        let total = cuerpo.len() as u64;
        let interfaz = std::thread::spawn(move || {
            if let AvisoServidor::Solicitud { responder, .. } = rx.recv().unwrap() {
                responder.send(true).unwrap();
            }
            let mut hechos_vistos = vec![];
            loop {
                match rx.recv_timeout(Duration::from_secs(3)).unwrap() {
                    AvisoServidor::Recibiendo { hechos, total: t } => {
                        assert_eq!(t, total);
                        hechos_vistos.push(hechos);
                        if hechos == t {
                            return hechos_vistos;
                        }
                    }
                    _ => panic!("se esperaba Recibiendo"),
                }
            }
        });
        ureq::post(&format!("{base}/mensaje")).send_bytes(&cuerpo).unwrap();
        let vistos = interfaz.join().unwrap();
        assert!(vistos.len() >= 3, "avisos: {vistos:?}"); // Uno por cada MiB, más o menos
        assert!(vistos.windows(2).all(|par| par[0] < par[1])); // Siempre en aumento
        servidor.detener();
    }

    #[test]
    // Solo "sin espacio" es 507; cualquier otro fallo de escritura es 500
    fn sin_espacio_en_disco_es_507() {
        let sin_espacio = io::Error::from(io::ErrorKind::StorageFull);
        let otro = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(codigo_de_escritura(&sin_espacio), 507);
        assert_eq!(codigo_de_escritura(&otro), 500);
    }

    // ---- Rechazos y envíos grandes ----

    #[test]
    // Ningún tipo de rechazo deja un archivo en la carpeta temporal: ni el "no" de la persona,
    // ni el tiempo agotado, ni un encabezado inválido, ni un envío demasiado grande
    fn un_envio_rechazado_no_deja_nada_en_disco() {
        let antes = archivos_temporales();

        // 1. La persona dice que no
        let (servidor, base, rx) = encender();
        let interfaz = contestar_solicitud(rx, false);
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&paquete("H", 5000));
        assert!(matches!(r, Err(ureq::Error::Status(403, _))));
        interfaz.join().unwrap();
        servidor.detener();

        // 2. Nadie contesta (rx se queda vivo para que el servidor sí espere)
        let (servidor, base, _rx) = encender_con(Duration::from_millis(200));
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&paquete("H", 5000));
        assert!(matches!(r, Err(ureq::Error::Status(403, _))));
        servidor.detener();

        // 3. Largo de encabezado inválido, y 4. Content-Length mayor al máximo
        let (servidor, base, _rx) = encender();
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&[0, 0, 0, 0, 1, 2, 3]);
        assert!(matches!(r, Err(ureq::Error::Status(400, _))));
        let texto = format!("POST /mensaje HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", MAX_PAQUETE + 1);
        assert!(peticion_cruda(&servidor.direccion().unwrap(), &texto).contains(" 413 "));
        servidor.detener();

        assert_eq!(archivos_que_se_quedaron(&antes), Vec::<String>::new());
    }

    // Lee los bytes de un paquete sin tenerlos en memoria: primero el prefijo (largo y encabezado)
    // y después `restante` bytes de relleno, que se inventan sobre la marcha
    struct Generador {
        prefijo: Vec<u8>,
        posicion: usize,
        restante: u64,
    }

    impl Read for Generador {
        fn read(&mut self, destino: &mut [u8]) -> io::Result<usize> {
            if self.posicion < self.prefijo.len() {
                let n = (self.prefijo.len() - self.posicion).min(destino.len());
                destino[..n].copy_from_slice(&self.prefijo[self.posicion..self.posicion + n]);
                self.posicion += n;
                return Ok(n);
            }
            let n = self.restante.min(destino.len() as u64) as usize;
            destino[..n].fill(7); // fill llena la porción con el mismo byte
            self.restante -= n as u64;
            Ok(n)
        }
    }

    // Manejador que solo mide el archivo (el Falso lo leería entero a memoria y arruinaría la medición)
    struct Medidor {
        tamano: std::sync::atomic::AtomicU64,
        ruta: std::sync::Mutex<Option<std::path::PathBuf>>,
    }

    impl Manejador for Medidor {
        fn llave_publica(&self) -> (String, String) {
            (String::new(), String::new())
        }
        fn procesar(&self, cuerpo: &Path) -> Acuse {
            let tamano = std::fs::metadata(cuerpo).unwrap().len();
            self.tamano.store(tamano, std::sync::atomic::Ordering::SeqCst);
            *self.ruta.lock().unwrap() = Some(cuerpo.to_path_buf());
            Acuse { id: "id".into(), sha512_paquete: "hash".into(), ok: true, paso_fallido: None, eventos: vec![], firma: "f".into() }
        }
    }

    // Memoria que usa este proceso ahora, en KB, preguntándosela a `ps` (macOS y Linux)
    #[cfg(unix)]
    fn memoria_kb() -> u64 {
        let salida = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&salida.stdout).trim().parse().unwrap()
    }

    #[test]
    #[ignore] // Tarda y escribe 2 GB en disco. A mano: cargo test --release --lib recibe_2_gb -- --ignored --nocapture
    #[cfg(unix)]
    fn recibe_2_gb_sin_que_crezca_la_memoria() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        const DOS_GIB: u64 = 2 * 1024 * 1024 * 1024;

        let medidor = Arc::new(Medidor { tamano: AtomicU64::new(0), ruta: Default::default() });
        let (tx, rx) = channel();
        let servidor = Servidor::iniciar("127.0.0.1:0", medidor.clone(), tx, Duration::from_secs(10)).unwrap();
        let url = format!("http://{}/mensaje", servidor.direccion().unwrap());
        let interfaz = contestar_solicitud(rx, true);

        // Un hilo que mide la memoria cada 50 ms y se queda con el máximo
        let base_kb = memoria_kb();
        let terminar = Arc::new(AtomicBool::new(false));
        let maximo = Arc::new(AtomicU64::new(base_kb));
        let vigilante = {
            let (terminar, maximo) = (terminar.clone(), maximo.clone());
            thread::spawn(move || {
                while !terminar.load(Ordering::SeqCst) {
                    maximo.fetch_max(memoria_kb(), Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(50));
                }
            })
        };

        let prefijo = paquete("H", 0); // Solo el largo y el encabezado
        let total = prefijo.len() as u64 + DOS_GIB;
        let generador = Generador { prefijo, posicion: 0, restante: DOS_GIB };
        // Con Content-Length puesto a mano, ureq manda el cuerpo tal cual y no "por partes"
        let respuesta = ureq::post(&url)
            .set("Content-Length", &total.to_string())
            .timeout(Duration::from_secs(600))
            .send(generador)
            .unwrap();
        assert_eq!(respuesta.status(), 200);

        terminar.store(true, Ordering::SeqCst);
        vigilante.join().unwrap();
        interfaz.join().unwrap();

        let crecimiento_mb = (maximo.load(Ordering::SeqCst) - base_kb) / 1024;
        println!("Recibidos {total} bytes; la memoria subió como máximo {crecimiento_mb} MB");
        assert_eq!(medidor.tamano.load(Ordering::SeqCst), total); // Llegó completo
        assert!(crecimiento_mb < 150, "la memoria subió {crecimiento_mb} MB");
        // Y el temporal de 2 GB ya no está
        let ruta = medidor.ruta.lock().unwrap().clone().unwrap();
        assert!(!ruta.exists());
        servidor.detener();
    }

    // ---- Emparejamiento: inicio y revelar ----

    const NONCE_EMISOR: [u8; 32] = [9; 32];

    // POST con un JSON; devuelve el código HTTP y el cuerpo (Null si vino vacío), sea éxito o error
    fn post_json(base: &str, ruta: &str, json: serde_json::Value) -> (u16, serde_json::Value) {
        let respuesta = match ureq::post(&format!("{base}{ruta}")).send_string(&json.to_string()) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("fallo de red: {e}"),
        };
        let codigo = respuesta.status();
        let texto = respuesta.into_string().unwrap();
        (codigo, serde_json::from_str(&texto).unwrap_or(serde_json::Value::Null))
    }

    // Hace el paso 1 con un compromiso correcto; devuelve (sesion, nonce del receptor)
    fn iniciar_emparejamiento(base: &str) -> (String, [u8; 32]) {
        iniciar_con_llave(base, PEM_OK)
    }

    // Igual, con la llave de emisor que se indique
    fn iniciar_con_llave(base: &str, pem: &str) -> (String, [u8; 32]) {
        let compromiso = hex::encode(emparejamiento::compromiso(&NONCE_EMISOR));
        let (codigo, r) = post_json(base, "/emparejar/inicio", serde_json::json!({ "pem": pem, "compromiso": compromiso }));
        assert_eq!(codigo, 200);
        assert_eq!(r["pem"], "PEM-DE-PRUEBA"); // La llave del receptor, la que da el manejador
        let nonce = STANDARD.decode(r["nonce"].as_str().unwrap()).unwrap();
        (r["sesion"].as_str().unwrap().to_string(), nonce.try_into().unwrap())
    }

    fn revelar_con(base: &str, sesion: &str, nonce: &[u8; 32]) -> u16 {
        post_json(base, "/emparejar/revelar", serde_json::json!({ "sesion": sesion, "nonce": STANDARD.encode(nonce) })).0
    }

    #[test]
    // Camino bueno: tras revelar, la interfaz recibe el código que ambos lados pueden calcular
    fn inicio_y_revelacion_dan_el_codigo() {
        let (servidor, base, rx) = encender();
        let (sesion, nonce_receptor) = iniciar_emparejamiento(&base);
        assert_eq!(revelar_con(&base, &sesion, &NONCE_EMISOR), 200);
        match rx.recv_timeout(Duration::from_secs(2)).unwrap() {
            AvisoServidor::Emparejando { ip, pem_emisor, codigo } => {
                assert_eq!(ip, "127.0.0.1");
                assert_eq!(pem_emisor, PEM_OK);
                assert_eq!(codigo, emparejamiento::codigo(PEM_OK, "PEM-DE-PRUEBA", &NONCE_EMISOR, &nonce_receptor));
            }
            _ => panic!("se esperaba Emparejando"),
        }
        servidor.detener();
    }

    #[test]
    // Un número que no corresponde al compromiso: 403, no se muestra código y la sesión se destruye
    fn un_compromiso_que_no_coincide_destruye_la_sesion() {
        let (servidor, base, rx) = encender();
        let (sesion, _) = iniciar_emparejamiento(&base);
        let mut otro = NONCE_EMISOR;
        otro[0] ^= 1; // Un solo bit distinto
        assert_eq!(revelar_con(&base, &sesion, &otro), 403);
        assert!(matches!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), AvisoServidor::Error(_)));
        // Ni con el número correcto se puede reintentar
        assert_eq!(revelar_con(&base, &sesion, &NONCE_EMISOR), 404);
        servidor.detener();
    }

    #[test]
    // Solo se puede revelar una vez
    fn no_se_puede_revelar_dos_veces() {
        let (servidor, base, _rx) = encender();
        let (sesion, _) = iniciar_emparejamiento(&base);
        assert_eq!(revelar_con(&base, &sesion, &NONCE_EMISOR), 200);
        assert_eq!(revelar_con(&base, &sesion, &NONCE_EMISOR), 409);
        servidor.detener();
    }

    #[test]
    // Una sesión inventada, o la anterior a un inicio nuevo, no existe; el número del receptor cambia cada vez
    fn un_inicio_nuevo_reemplaza_al_anterior() {
        let (servidor, base, _rx) = encender();
        assert_eq!(revelar_con(&base, "no-existe", &NONCE_EMISOR), 404);
        let (vieja, nonce_a) = iniciar_emparejamiento(&base);
        let (nueva, nonce_b) = iniciar_emparejamiento(&base);
        assert_ne!(vieja, nueva);
        assert_ne!(nonce_a, nonce_b);
        assert_eq!(revelar_con(&base, &vieja, &NONCE_EMISOR), 404);
        assert_eq!(revelar_con(&base, &nueva, &NONCE_EMISOR), 200);
        servidor.detener();
    }

    #[test]
    // Datos mal formados dan 400 y uno enorme 413, sin mostrar ningún código
    fn el_emparejamiento_rechaza_datos_malos() {
        let (servidor, base, rx) = encender();
        let bueno = hex::encode([0u8; 32]);
        for cuerpo in [
            serde_json::json!({ "pem": "no es pem", "compromiso": bueno }),
            serde_json::json!({ "pem": PEM_OK, "compromiso": "zz" }),
            serde_json::json!({ "pem": PEM_OK, "compromiso": "abcd" }),
            serde_json::json!({ "pem": PEM_OK }),
        ] {
            assert_eq!(post_json(&base, "/emparejar/inicio", cuerpo.clone()).0, 400, "inicio: {cuerpo}");
        }
        for nonce in ["***", "YWJj", ""] {
            let cuerpo = serde_json::json!({ "sesion": "x", "nonce": nonce });
            assert_eq!(post_json(&base, "/emparejar/revelar", cuerpo).0, 400, "nonce: {nonce:?}");
        }
        let enorme = serde_json::json!({ "pem": "a".repeat(MAX_REGISTRO), "compromiso": bueno });
        assert_eq!(post_json(&base, "/emparejar/inicio", enorme).0, 413);
        assert!(rx.try_iter().all(|aviso| matches!(aviso, AvisoServidor::Error(_))));
        servidor.detener();
    }

    #[test]
    // Una sesión vence a los 5 minutos
    fn una_sesion_vieja_vence() {
        let creada = Instant::now();
        assert!(vigente(creada, creada + Duration::from_secs(299)));
        assert!(!vigente(creada, creada + Duration::from_secs(300)));
    }

    #[test]
    // La decisión de revelar también respeta el vencimiento (sin esperar 5 minutos de verdad)
    fn no_se_revela_una_sesion_vencida() {
        let hace_rato = Instant::now().checked_sub(VIDA_SESION);
        // En un equipo recién encendido el reloj puede no llegar tan atrás; en ese caso no hay qué probar
        let Some(creada) = hace_rato else { return };
        let mut guardada = Some(Sesion {
            id: "s".into(),
            pem_emisor: PEM_OK.into(),
            compromiso: emparejamiento::compromiso(&NONCE_EMISOR),
            nonce_receptor: [1; 32],
            nonce_emisor: None,
            creada,
        });
        assert_eq!(revelar(&mut guardada, "s", NONCE_EMISOR, "R").unwrap_err().0, 404);
    }

    // ---- Emparejamiento: confirmar ----

    use crate::cripto::rsa_llaves::{self, Identidad};

    // Un par de llaves de verdad para firmar. Generarlo tarda, así que se hace una vez para todas las pruebas
    fn identidad() -> &'static Identidad {
        static IDENTIDAD: std::sync::OnceLock<Identidad> = std::sync::OnceLock::new();
        IDENTIDAD.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("tsubakidrop-emparejar-{}", uuid::Uuid::new_v4()));
            let nueva = Identidad::cargar_o_generar(&dir).unwrap();
            let _ = std::fs::remove_dir_all(&dir); // Ya está en memoria, no se deja en disco
            nueva
        })
    }

    // Hace los pasos 1 y 2 con la llave real; devuelve (sesion, firma correcta en base64, código esperado)
    fn emparejar_hasta_revelar(base: &str) -> (String, String, String) {
        let pem = rsa_llaves::publica_a_pem(&identidad().publica).unwrap();
        let (sesion, nonce_receptor) = iniciar_con_llave(base, &pem);
        assert_eq!(revelar_con(base, &sesion, &NONCE_EMISOR), 200);
        let texto = emparejamiento::texto_a_firmar(&pem, "PEM-DE-PRUEBA", &NONCE_EMISOR, &nonce_receptor);
        let firma = STANDARD.encode(rsa_llaves::firmar_pss(&identidad().privada, &texto).unwrap());
        let codigo = emparejamiento::codigo(&pem, "PEM-DE-PRUEBA", &NONCE_EMISOR, &nonce_receptor);
        (sesion, firma, codigo)
    }

    fn confirmar_con(base: &str, sesion: &str, firma: &str) -> u16 {
        post_json(base, "/emparejar/confirmar", serde_json::json!({ "sesion": sesion, "firma": firma })).0
    }

    // Hace de persona: espera la petición de confirmación, contesta `decision` y devuelve (llave, código)
    fn persona_que_responde(
        rx: std::sync::mpsc::Receiver<AvisoServidor>,
        decision: bool,
    ) -> JoinHandle<(String, String)> {
        thread::spawn(move || loop {
            // El primer aviso es Emparejando (el código); se sigue hasta el de confirmar
            if let AvisoServidor::ConfirmarEmparejamiento { pem_emisor, codigo, responder, .. } =
                rx.recv_timeout(Duration::from_secs(5)).unwrap()
            {
                responder.send(decision).unwrap();
                return (pem_emisor, codigo);
            }
        })
    }

    #[test]
    // Camino bueno: firma válida y la persona dice que sí; la interfaz recibe la llave a aprobar y el código
    fn confirmar_con_firma_buena_y_aprobacion() {
        let (servidor, base, rx) = encender();
        let (sesion, firma, codigo_esperado) = emparejar_hasta_revelar(&base);
        let persona = persona_que_responde(rx, true);
        assert_eq!(confirmar_con(&base, &sesion, &firma), 200);
        let (pem, codigo) = persona.join().unwrap();
        assert_eq!(pem, rsa_llaves::publica_a_pem(&identidad().publica).unwrap());
        assert_eq!(codigo, codigo_esperado);
        assert_eq!(confirmar_con(&base, &sesion, &firma), 404); // La sesión no se reutiliza
        servidor.detener();
    }

    #[test]
    // Si la persona dice que no, 403
    fn confirmar_rechazado_por_la_persona() {
        let (servidor, base, rx) = encender();
        let (sesion, firma, _) = emparejar_hasta_revelar(&base);
        let persona = persona_que_responde(rx, false);
        assert_eq!(confirmar_con(&base, &sesion, &firma), 403);
        persona.join().unwrap();
        servidor.detener();
    }

    #[test]
    // Si nadie contesta a tiempo, también 403
    fn confirmar_sin_respuesta_se_rechaza() {
        let (servidor, base, _rx) = encender_con(Duration::from_millis(300));
        let (sesion, firma, _) = emparejar_hasta_revelar(&base);
        assert_eq!(confirmar_con(&base, &sesion, &firma), 403);
        servidor.detener();
    }

    #[test]
    // Una firma sobre otro texto no se le pregunta a nadie: 403 y la sesión se pierde
    fn una_firma_mala_no_llega_a_la_persona() {
        let (servidor, base, rx) = encender();
        let (sesion, buena, _) = emparejar_hasta_revelar(&base);
        let mala = STANDARD.encode(rsa_llaves::firmar_pss(&identidad().privada, b"otro texto").unwrap());
        assert_eq!(confirmar_con(&base, &sesion, &mala), 403);
        assert_eq!(confirmar_con(&base, &sesion, &buena), 404); // No hay segundo intento
        assert!(rx.try_iter().all(|a| !matches!(a, AvisoServidor::ConfirmarEmparejamiento { .. })));
        servidor.detener();
    }

    #[test]
    // Confirmar antes de revelar da 409; una sesión inventada 404; datos ilegibles 400
    fn confirmar_fuera_de_orden_o_con_datos_malos() {
        let (servidor, base, _rx) = encender();
        let (sesion, _) = iniciar_emparejamiento(&base);
        assert_eq!(confirmar_con(&base, &sesion, "YWJj"), 409);
        assert_eq!(revelar_con(&base, &sesion, &NONCE_EMISOR), 200); // El 409 no destruyó la sesión
        assert_eq!(confirmar_con(&base, "no-existe", "YWJj"), 404);
        assert_eq!(confirmar_con(&base, &sesion, "***"), 400);
        // PEM_OK no es una llave de verdad: ninguna firma puede ser válida
        assert_eq!(confirmar_con(&base, &sesion, "YWJj"), 403);
        servidor.detener();
    }
}
