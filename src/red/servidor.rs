// [Tsubaki-ZNKNU5]

use crate::acuse::Acuse;
use crate::error::ErrorCanal;
use crate::paquete::{Encabezado, MAX_CONTENIDO, MAX_ENCABEZADO, TAM_BLOQUE, TAM_ETIQUETA};
use crate::red::emparejamiento;
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::{rngs::OsRng, RngCore};
use subtle::ConstantTimeEq;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex};
use tiny_http::{Header, Method, Response};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// [Tsubaki-QQ64R5]
const MAX_REGISTRO: usize = 16 * 1024;

// [Tsubaki-YB4B3R]
pub const MAX_PAQUETE: u64 = MAX_CONTENIDO
    + 4
    + MAX_ENCABEZADO as u64
    + (MAX_CONTENIDO / TAM_BLOQUE as u64 + 1) * TAM_ETIQUETA as u64
    + 64 * 1024;

// [Tsubaki-YHGVKD]
const VIDA_SESION: Duration = Duration::from_secs(5 * 60);

// [Tsubaki-F8X9EA]
struct Sesion {
    id: String,
    pem_emisor: String,
    compromiso: [u8; 32],
    nonce_receptor: [u8; 32],
    nonce_emisor: Option<[u8; 32]>,
    creada: Instant,
}

type SesionActual = Mutex<Option<Sesion>>;

// [Tsubaki-92UKD4]
pub trait Manejador: Send + Sync {
    // [Tsubaki-R6EH37]
    fn llave_publica(&self) -> (String, String);
    // [Tsubaki-9M9HHX]
    fn procesar(&self, cuerpo: &Path) -> Acuse;
}

// [Tsubaki-G2L9BG]
pub enum AvisoServidor {
    Solicitud { ip: String, huella_emisor: Option<String>, tamano: u64, responder: Sender<bool> },
    RegistroPendiente { pem: String },
    Recibiendo { hechos: u64, total: u64 },
    Emparejando { ip: String, pem_emisor: String, codigo: String },
    ConfirmarEmparejamiento { ip: String, pem_emisor: String, codigo: String, responder: Sender<bool> },
    Error(String),
}

// [Tsubaki-KCYEA6]
pub struct Servidor {
    http: Arc<tiny_http::Server>,
    hilo: JoinHandle<()>,
}

impl Servidor {
    // [Tsubaki-TGTB7E]
    pub fn iniciar(
        direccion: &str,
        manejador: Arc<dyn Manejador>,
        avisos: Sender<AvisoServidor>,
        espera: Duration,
    ) -> Result<Self, ErrorCanal> {
        let http = tiny_http::Server::http(direccion).map_err(|e| ErrorCanal::Red(e.to_string()))?;
        let http = Arc::new(http);
        let para_el_hilo = Arc::clone(&http);
        let sesion: Arc<SesionActual> = Arc::new(Mutex::new(None));

        let hilo = thread::spawn(move || {
            for peticion in para_el_hilo.incoming_requests() {
                let manejador = Arc::clone(&manejador);
                let avisos = avisos.clone();
                let sesion = Arc::clone(&sesion);
                thread::spawn(move || atender(peticion, manejador, avisos, sesion, espera));
            }
        });

        Ok(Self { http, hilo })
    }

    // [Tsubaki-4UJ4DA]
    pub fn direccion(&self) -> Option<String> {
        self.http.server_addr().to_ip().map(|d| d.to_string())
    }

    // [Tsubaki-V958VJ]
    pub fn detener(self) {
        self.http.unblock();
        let _ = self.hilo.join();
    }
}

// [Tsubaki-AMC96Q]
fn atender(
    peticion: tiny_http::Request,
    manejador: Arc<dyn Manejador>,
    avisos: Sender<AvisoServidor>,
    sesion: Arc<SesionActual>,
    espera: Duration,
) {
    let metodo = peticion.method().clone();
    let ruta = peticion.url().split('?').next().unwrap_or("").to_string();

    match (metodo, ruta.as_str()) {
        (Method::Get, "/llave-publica") => llave_publica(peticion, manejador.as_ref()),
        (Method::Post, "/registro") => registro(peticion, &avisos),
        (Method::Post, "/emparejar/inicio") => emparejar_inicio(peticion, manejador.as_ref(), &avisos, &sesion),
        (Method::Post, "/emparejar/revelar") => emparejar_revelar(peticion, manejador.as_ref(), &avisos, &sesion),
        (Method::Post, "/emparejar/confirmar") => {
            emparejar_confirmar(peticion, manejador.as_ref(), &avisos, &sesion, espera)
        }
        (Method::Post, "/mensaje") => mensaje(peticion, manejador.as_ref(), &avisos, espera),
        _ => responder_vacio(peticion, 404),
    }
}

// [Tsubaki-396A6X]
fn llave_publica(peticion: tiny_http::Request, manejador: &dyn Manejador) {
    let (pem, huella) = manejador.llave_publica();
    responder_json(peticion, 200, serde_json::json!({ "pem": pem, "huella": huella }));
}

// [Tsubaki-HK3P3D]
#[derive(Deserialize)]
struct SolicitudRegistro {
    pem: String,
}

// [Tsubaki-GUEZZ8]
fn registro(mut peticion: tiny_http::Request, avisos: &Sender<AvisoServidor>) {
    let cuerpo = match leer_cuerpo(&mut peticion, MAX_REGISTRO) {
        Ok(bytes) => bytes,
        Err(codigo) => return responder_vacio(peticion, codigo),
    };

    let solicitud: SolicitudRegistro = match serde_json::from_slice(&cuerpo) {
        Ok(s) => s,
        Err(_) => return rechazar(peticion, avisos, 400, "registro con JSON inválido"),
    };

    if !solicitud.pem.starts_with("-----BEGIN PUBLIC KEY-----") {
        return rechazar(peticion, avisos, 400, "registro sin una llave pública en PEM");
    }

    if avisos.send(AvisoServidor::RegistroPendiente { pem: solicitud.pem }).is_err() {
        return responder_vacio(peticion, 503);
    }
    responder_vacio(peticion, 202);
}

// [Tsubaki-H8TZDL]
#[derive(Deserialize)]
struct PeticionInicio {
    pem: String,
    compromiso: String,
}

// [Tsubaki-E64PSR]
#[derive(Deserialize)]
struct PeticionRevelar {
    sesion: String,
    nonce: String,
}

// [Tsubaki-A4RCVG]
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
    let compromiso = match hex::decode(&pedido.compromiso).ok().and_then(|v| <[u8; 32]>::try_from(v).ok()) {
        Some(c) => c,
        None => return rechazar(peticion, avisos, 400, "emparejamiento con un compromiso inválido"),
    };

    let mut nonce_receptor = [0u8; 32];
    OsRng.fill_bytes(&mut nonce_receptor);
    let id = uuid::Uuid::new_v4().to_string();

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

// [Tsubaki-4F3QNB]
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

    let resultado = {
        let mut guardada = sesion.lock().unwrap_or_else(|e| e.into_inner());
        revelar(&mut guardada, &pedido.sesion, nonce_emisor, &pem_receptor)
    };
    match resultado {
        Ok((pem_emisor, codigo)) => {
            let ip = ip_de(&peticion);
            if avisos.send(AvisoServidor::Emparejando { ip, pem_emisor, codigo }).is_err() {
                return responder_vacio(peticion, 503);
            }
            responder_vacio(peticion, 200);
        }
        Err((codigo, motivo)) => rechazar(peticion, avisos, codigo, motivo),
    }
}

// [Tsubaki-V5HL7G]
#[derive(Deserialize)]
struct PeticionConfirmar {
    sesion: String,
    firma: String,
}

// [Tsubaki-GQQ7LR]
struct PorConfirmar {
    pem_emisor: String,
    codigo: String,
}

// [Tsubaki-CP6BG3]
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
    };
    let pendiente = match resultado {
        Ok(p) => p,
        Err((codigo, motivo)) => return rechazar(peticion, avisos, codigo, motivo),
    };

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

// [Tsubaki-4P7TQD]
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

// [Tsubaki-7EUPGR]
fn revelar(
    guardada: &mut Option<Sesion>,
    id: &str,
    nonce_emisor: [u8; 32],
    pem_receptor: &str,
) -> Result<(String, String), (u16, &'static str)> {
    let actual = match guardada {
        Some(s) if s.id == id && vigente(s.creada, Instant::now()) => s,
        _ => return Err((404, "emparejamiento desconocido o vencido")),
    };
    if actual.nonce_emisor.is_some() {
        return Err((409, "ese emparejamiento ya se había revelado"));
    }
    if !bool::from(emparejamiento::compromiso(&nonce_emisor).ct_eq(&actual.compromiso)) {
        *guardada = None;
        return Err((403, "el número revelado no coincide con el compromiso: posible manipulación"));
    }
    actual.nonce_emisor = Some(nonce_emisor);
    let codigo = emparejamiento::codigo(&actual.pem_emisor, pem_receptor, &nonce_emisor, &actual.nonce_receptor);
    Ok((actual.pem_emisor.clone(), codigo))
}

// [Tsubaki-3XHV6W]
fn vigente(creada: Instant, ahora: Instant) -> bool {
    ahora.duration_since(creada) < VIDA_SESION
}

// [Tsubaki-JZQ4PQ]
fn ip_de(peticion: &tiny_http::Request) -> String {
    match peticion.remote_addr() {
        Some(direccion) => direccion.ip().to_string(),
        None => "desconocida".to_string(),
    }
}

// [Tsubaki-APJCYD]
fn mensaje(
    mut peticion: tiny_http::Request,
    manejador: &dyn Manejador,
    avisos: &Sender<AvisoServidor>,
    espera: Duration,
) {
    let tamano = match peticion.body_length() {
        Some(t) => t as u64,
        None => return rechazar(peticion, avisos, 400, "envío sin Content-Length"),
    };
    if tamano > MAX_PAQUETE {
        return rechazar(peticion, avisos, 413, "envío más grande de lo permitido");
    }

    let prefijo = match leer_encabezado(&mut peticion, tamano) {
        Ok(bytes) => bytes,
        Err(motivo) => return rechazar(peticion, avisos, 400, motivo),
    };

    let huella_emisor = serde_json::from_slice::<Encabezado>(&prefijo[4..])
        .ok()
        .map(|e| limpiar_huella(&e.huella_emisor));
    let ip = ip_de(&peticion);

    let (tx, rx) = channel::<bool>();
    let solicitud = AvisoServidor::Solicitud { ip, huella_emisor, tamano, responder: tx };
    if avisos.send(solicitud).is_err() {
        return responder_vacio(peticion, 503);
    }

    match rx.recv_timeout(espera) {
        Ok(true) => {}
        Ok(false) => return rechazar(peticion, avisos, 403, "envío rechazado por la persona"),
        Err(_) => return rechazar(peticion, avisos, 403, "sin respuesta a tiempo, se rechaza el envío"),
    }

    let ruta = std::env::temp_dir().join(format!("tsubakidrop-{}.bin", uuid::Uuid::new_v4()));
    let mut archivo = match File::create(&ruta) {
        Ok(f) => f,
        Err(e) => return rechazar(peticion, avisos, codigo_de_escritura(&e), "no se pudo crear el archivo temporal"),
    };
    let temporal = Temporal(ruta);

    if let Err(e) = archivo.write_all(&prefijo) {
        return rechazar(peticion, avisos, codigo_de_escritura(&e), "no se pudo guardar el envío");
    }
    if let Err((codigo, motivo)) = guardar_cuerpo(peticion.as_reader(), &mut archivo, prefijo.len() as u64, tamano, avisos) {
        return rechazar(peticion, avisos, codigo, &motivo);
    }
    drop(archivo);

    let acuse = manejador.procesar(&temporal.0);
    drop(temporal);

    let codigo = if acuse.ok { 200 } else { 400 };
    match serde_json::to_value(&acuse) {
        Ok(json) => responder_json(peticion, codigo, json),
        Err(_) => rechazar(peticion, avisos, 500, "no se pudo armar el acuse"),
    }
}

// [Tsubaki-PQE2VW]
struct Temporal(PathBuf);

impl Drop for Temporal {
    // [Tsubaki-4NVNDD]
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

// [Tsubaki-RB4EAX]
fn guardar_cuerpo(
    lector: &mut dyn Read,
    destino: &mut File,
    ya_leidos: u64,
    tamano: u64,
    avisos: &Sender<AvisoServidor>,
) -> Result<(), (u16, String)> {
    let mut buffer = vec![0u8; TAM_BLOQUE];
    let mut hechos = ya_leidos;
    let mut ultimo_aviso = hechos;

    while hechos < tamano {
        let faltan = (tamano - hechos).min(buffer.len() as u64) as usize;
        let leidos = match lector.read(&mut buffer[..faltan]) {
            Ok(0) => return Err((400, "el envío se cortó antes de terminar".to_string())),
            Ok(n) => n,
            Err(e) => return Err((400, format!("error al recibir el envío: {e}"))),
        };
        destino
            .write_all(&buffer[..leidos])
            .map_err(|e| (codigo_de_escritura(&e), format!("no se pudo guardar el envío: {e}")))?;
        hechos += leidos as u64;

        if hechos - ultimo_aviso >= TAM_BLOQUE as u64 || hechos == tamano {
            ultimo_aviso = hechos;
            let _ = avisos.send(AvisoServidor::Recibiendo { hechos, total: tamano });
        }
    }
    Ok(())
}

// [Tsubaki-9UM5FT]
fn codigo_de_escritura(error: &io::Error) -> u16 {
    if error.kind() == io::ErrorKind::StorageFull {
        507
    } else {
        500
    }
}

// [Tsubaki-L224JA]
fn leer_encabezado(peticion: &mut tiny_http::Request, tamano: u64) -> Result<Vec<u8>, &'static str> {
    let lector = peticion.as_reader();

    let mut cuatro = [0u8; 4];
    if lector.read_exact(&mut cuatro).is_err() {
        return Err("envío demasiado corto para tener encabezado");
    }
    let largo = u32::from_be_bytes(cuatro) as u64;

    if largo == 0 || largo > MAX_ENCABEZADO as u64 {
        return Err("largo de encabezado inválido");
    }
    if 4 + largo > tamano {
        return Err("el encabezado no cabe en el envío");
    }

    let mut encabezado = vec![0u8; largo as usize];
    if lector.read_exact(&mut encabezado).is_err() {
        return Err("encabezado incompleto");
    }
    let mut prefijo = cuatro.to_vec();
    prefijo.extend(encabezado);
    Ok(prefijo)
}

// [Tsubaki-4MQZ38]
fn limpiar_huella(huella: &str) -> String {
    huella
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | ':' | '-'))
        .take(64)
        .collect()
}

// [Tsubaki-93LESQ]
fn leer_cuerpo(peticion: &mut tiny_http::Request, limite: usize) -> Result<Vec<u8>, u16> {
    let mut bytes = Vec::new();
    let leidos = peticion.as_reader().take(limite as u64 + 1).read_to_end(&mut bytes);
    if leidos.is_err() {
        return Err(400);
    }
    if bytes.len() > limite {
        return Err(413);
    }
    Ok(bytes)
}

// [Tsubaki-33YVRD]
fn rechazar(peticion: tiny_http::Request, avisos: &Sender<AvisoServidor>, codigo: u16, motivo: &str) {
    let _ = avisos.send(AvisoServidor::Error(motivo.to_string()));
    responder_vacio(peticion, codigo);
}

// [Tsubaki-WGMMLM]
fn responder_vacio(peticion: tiny_http::Request, codigo: u16) {
    let _ = peticion.respond(Response::empty(codigo));
}

// [Tsubaki-AYHKJX]
fn responder_json(peticion: tiny_http::Request, codigo: u16, valor: serde_json::Value) {
    let mut respuesta = Response::from_string(valor.to_string()).with_status_code(codigo);
    if let Ok(cabecera) = Header::from_bytes("Content-Type", "application/json") {
        respuesta.add_header(cabecera);
    }
    let _ = peticion.respond(respuesta);
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::sync::mpsc::channel;

    struct Falso {
        ok: bool,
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

    fn archivos_temporales() -> Vec<String> {
        let mut nombres: Vec<String> = std::fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("tsubakidrop-") && n.ends_with(".bin") && !n.starts_with("tsubakidrop-cliente-"))
            .collect();
        nombres.sort();
        nombres
    }

    fn archivos_que_se_quedaron(antes: &[String]) -> Vec<String> {
        let mut nuevos: Vec<String> = archivos_temporales().into_iter().filter(|n| !antes.contains(n)).collect();
        for _ in 0..50 {
            if nuevos.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
            let ahora = archivos_temporales();
            nuevos.retain(|n| ahora.contains(n));
        }
        nuevos
    }

    fn encender() -> (Servidor, String, std::sync::mpsc::Receiver<AvisoServidor>) {
        encender_con(Duration::from_secs(2))
    }

    fn encender_con(espera: Duration) -> (Servidor, String, std::sync::mpsc::Receiver<AvisoServidor>) {
        encender_con_manejador(Falso::nuevo(true), espera)
    }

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
    fn una_ruta_desconocida_da_404() {
        let (servidor, base, _rx) = encender();
        let respuesta = ureq::get(&format!("{base}/nada")).call();
        assert!(matches!(respuesta, Err(ureq::Error::Status(404, _))));
        servidor.detener();
    }

    #[test]
    fn detener_cierra_el_puerto() {
        let (servidor, base, _rx) = encender();
        servidor.detener();
        assert!(ureq::get(&format!("{base}/nada")).call().is_err());
    }

    #[test]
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
    fn la_llave_publica_no_acepta_post() {
        let (servidor, base, _rx) = encender();
        let respuesta = ureq::post(&format!("{base}/llave-publica")).send_string("");
        assert!(matches!(respuesta, Err(ureq::Error::Status(404, _))));
        servidor.detener();
    }

    const PEM_OK: &str = "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----\n";

    #[test]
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
    fn un_registro_malformado_da_400() {
        let (servidor, base, rx) = encender();
        for cuerpo in ["no es json", "{\"otra\": 1}", "{\"pem\": \"hola\"}"] {
            let r = ureq::post(&format!("{base}/registro")).send_string(cuerpo);
            assert!(matches!(r, Err(ureq::Error::Status(400, _))), "cuerpo: {cuerpo}");
            assert!(matches!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), AvisoServidor::Error(_)));
        }
        servidor.detener();
    }

    #[test]
    fn un_registro_enorme_da_413() {
        let (servidor, base, rx) = encender();
        let enorme = "a".repeat(MAX_REGISTRO + 1);
        let r = ureq::post(&format!("{base}/registro")).send_string(&enorme);
        assert!(matches!(r, Err(ureq::Error::Status(413, _))));
        assert!(rx.try_recv().is_err());
        servidor.detener();
    }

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

    fn peticion_cruda(direccion: &str, texto: &str) -> String {
        let mut conexion = std::net::TcpStream::connect(direccion).unwrap();
        conexion.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        std::io::Write::write_all(&mut conexion, texto.as_bytes()).unwrap();
        let mut linea = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(conexion), &mut linea).unwrap();
        linea
    }

    #[test]
    fn la_solicitud_trae_ip_huella_y_tamano() {
        let (servidor, base, rx) = encender();
        let cuerpo = paquete("AAAA:BBBB", 1000);
        let interfaz = contestar_solicitud(rx, true);
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&cuerpo);
        assert!(!matches!(r, Err(ureq::Error::Status(403, _))));
        let (ip, huella, tamano) = interfaz.join().unwrap();
        assert_eq!(ip, "127.0.0.1");
        assert_eq!(huella, Some("AAAA:BBBB".to_string()));
        assert_eq!(tamano, cuerpo.len() as u64);
        servidor.detener();
    }

    #[test]
    fn un_envio_rechazado_da_403() {
        let (servidor, base, rx) = encender();
        let interfaz = contestar_solicitud(rx, false);
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&paquete("H", 1000));
        assert!(matches!(r, Err(ureq::Error::Status(403, _))));
        interfaz.join().unwrap();
        servidor.detener();
    }

    #[test]
    fn sin_respuesta_a_tiempo_se_rechaza() {
        let (servidor, base, rx) = encender_con(Duration::from_millis(300));
        let inicio = std::time::Instant::now();
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&paquete("H", 1000));
        assert!(matches!(r, Err(ureq::Error::Status(403, _))));
        assert!(inicio.elapsed() >= Duration::from_millis(300));
        assert!(matches!(rx.recv().unwrap(), AvisoServidor::Solicitud { .. }));
        servidor.detener();
    }

    #[test]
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
    fn la_huella_declarada_se_limpia() {
        let sucia = format!("AB\nCD\u{1b}[31m{}", "x".repeat(200));
        let limpia = limpiar_huella(&sucia);
        assert!(!limpia.contains('\n') && !limpia.contains('\u{1b}'));
        assert_eq!(limpia.chars().count(), 64);
    }

    #[test]
    fn un_largo_de_encabezado_invalido_da_400() {
        let (servidor, base, rx) = encender();
        let casos = [(0u32, 100usize), (MAX_ENCABEZADO as u32 + 1, MAX_ENCABEZADO + 1), (5000, 100)];
        for (largo, reales) in casos {
            let mut cuerpo = largo.to_be_bytes().to_vec();
            cuerpo.extend(vec![b'{'; reales]);
            let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&cuerpo);
            assert!(matches!(r, Err(ureq::Error::Status(400, _))), "largo: {largo}");
            assert!(matches!(rx.recv().unwrap(), AvisoServidor::Error(_)));
        }
        servidor.detener();
    }

    #[test]
    fn un_envio_mayor_al_maximo_da_413() {
        let (servidor, _base, rx) = encender();
        let direccion = servidor.direccion().unwrap();
        let texto = format!("POST /mensaje HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", MAX_PAQUETE + 1);
        assert!(peticion_cruda(&direccion, &texto).contains(" 413 "));
        assert!(matches!(rx.recv().unwrap(), AvisoServidor::Error(_)));
        servidor.detener();
    }

    #[test]
    fn un_envio_sin_content_length_da_400() {
        let (servidor, _base, _rx) = encender();
        let direccion = servidor.direccion().unwrap();
        let texto = "POST /mensaje HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(peticion_cruda(&direccion, texto).contains(" 400 "));
        servidor.detener();
    }

    #[test]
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
        assert_eq!(visto[0].1, cuerpo);
        assert!(!visto[0].0.exists());
        servidor.detener();
    }

    #[test]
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
    fn un_envio_cortado_da_400_y_no_llega_al_manejador() {
        let falso = Falso::nuevo(true);
        let (servidor, _base, rx) = encender_con_manejador(falso.clone(), Duration::from_secs(2));
        let direccion = servidor.direccion().unwrap();
        let cuerpo = paquete("H", 1000);
        let mut texto = format!("POST /mensaje HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", cuerpo.len() + 5000).into_bytes();
        texto.extend(&cuerpo);
        let interfaz = std::thread::spawn(move || {
            if let AvisoServidor::Solicitud { responder, .. } = rx.recv().unwrap() {
                responder.send(true).unwrap();
            }
            matches!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), AvisoServidor::Error(_))
        });
        let mut conexion = std::net::TcpStream::connect(&direccion).unwrap();
        conexion.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        std::io::Write::write_all(&mut conexion, &texto).unwrap();
        conexion.shutdown(std::net::Shutdown::Write).unwrap();
        let mut linea = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(conexion), &mut linea).unwrap();
        assert!(linea.contains(" 400 "), "respuesta: {linea}");
        assert!(interfaz.join().unwrap());
        assert!(falso.visto.lock().unwrap().is_empty());
        servidor.detener();
    }

    #[test]
    fn el_avance_llega_hasta_el_total() {
        let (servidor, base, rx) = encender();
        let cuerpo = paquete("H", 3 * TAM_BLOQUE);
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
        assert!(vistos.len() >= 3, "avisos: {vistos:?}");
        assert!(vistos.windows(2).all(|par| par[0] < par[1]));
        servidor.detener();
    }

    #[test]
    fn sin_espacio_en_disco_es_507() {
        let sin_espacio = io::Error::from(io::ErrorKind::StorageFull);
        let otro = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(codigo_de_escritura(&sin_espacio), 507);
        assert_eq!(codigo_de_escritura(&otro), 500);
    }

    #[test]
    fn un_envio_rechazado_no_deja_nada_en_disco() {
        let antes = archivos_temporales();

        let (servidor, base, rx) = encender();
        let interfaz = contestar_solicitud(rx, false);
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&paquete("H", 5000));
        assert!(matches!(r, Err(ureq::Error::Status(403, _))));
        interfaz.join().unwrap();
        servidor.detener();

        let (servidor, base, _rx) = encender_con(Duration::from_millis(200));
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&paquete("H", 5000));
        assert!(matches!(r, Err(ureq::Error::Status(403, _))));
        servidor.detener();

        let (servidor, base, _rx) = encender();
        let r = ureq::post(&format!("{base}/mensaje")).send_bytes(&[0, 0, 0, 0, 1, 2, 3]);
        assert!(matches!(r, Err(ureq::Error::Status(400, _))));
        let texto = format!("POST /mensaje HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", MAX_PAQUETE + 1);
        assert!(peticion_cruda(&servidor.direccion().unwrap(), &texto).contains(" 413 "));
        servidor.detener();

        assert_eq!(archivos_que_se_quedaron(&antes), Vec::<String>::new());
    }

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
            destino[..n].fill(7);
            self.restante -= n as u64;
            Ok(n)
        }
    }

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

    #[cfg(unix)]
    fn memoria_kb() -> u64 {
        let salida = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&salida.stdout).trim().parse().unwrap()
    }

    #[test]
    #[ignore]
    #[cfg(unix)]
    fn recibe_2_gb_sin_que_crezca_la_memoria() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        const DOS_GIB: u64 = 2 * 1024 * 1024 * 1024;

        let medidor = Arc::new(Medidor { tamano: AtomicU64::new(0), ruta: Default::default() });
        let (tx, rx) = channel();
        let servidor = Servidor::iniciar("127.0.0.1:0", medidor.clone(), tx, Duration::from_secs(10)).unwrap();
        let url = format!("http://{}/mensaje", servidor.direccion().unwrap());
        let interfaz = contestar_solicitud(rx, true);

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

        let prefijo = paquete("H", 0);
        let total = prefijo.len() as u64 + DOS_GIB;
        let generador = Generador { prefijo, posicion: 0, restante: DOS_GIB };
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
        assert_eq!(medidor.tamano.load(Ordering::SeqCst), total);
        assert!(crecimiento_mb < 150, "la memoria subió {crecimiento_mb} MB");
        let ruta = medidor.ruta.lock().unwrap().clone().unwrap();
        assert!(!ruta.exists());
        servidor.detener();
    }

    const NONCE_EMISOR: [u8; 32] = [9; 32];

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

    fn iniciar_emparejamiento(base: &str) -> (String, [u8; 32]) {
        iniciar_con_llave(base, PEM_OK)
    }

    fn iniciar_con_llave(base: &str, pem: &str) -> (String, [u8; 32]) {
        let compromiso = hex::encode(emparejamiento::compromiso(&NONCE_EMISOR));
        let (codigo, r) = post_json(base, "/emparejar/inicio", serde_json::json!({ "pem": pem, "compromiso": compromiso }));
        assert_eq!(codigo, 200);
        assert_eq!(r["pem"], "PEM-DE-PRUEBA");
        let nonce = STANDARD.decode(r["nonce"].as_str().unwrap()).unwrap();
        (r["sesion"].as_str().unwrap().to_string(), nonce.try_into().unwrap())
    }

    fn revelar_con(base: &str, sesion: &str, nonce: &[u8; 32]) -> u16 {
        post_json(base, "/emparejar/revelar", serde_json::json!({ "sesion": sesion, "nonce": STANDARD.encode(nonce) })).0
    }

    #[test]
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
    fn un_compromiso_que_no_coincide_destruye_la_sesion() {
        let (servidor, base, rx) = encender();
        let (sesion, _) = iniciar_emparejamiento(&base);
        let mut otro = NONCE_EMISOR;
        otro[0] ^= 1;
        assert_eq!(revelar_con(&base, &sesion, &otro), 403);
        assert!(matches!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), AvisoServidor::Error(_)));
        assert_eq!(revelar_con(&base, &sesion, &NONCE_EMISOR), 404);
        servidor.detener();
    }

    #[test]
    fn no_se_puede_revelar_dos_veces() {
        let (servidor, base, _rx) = encender();
        let (sesion, _) = iniciar_emparejamiento(&base);
        assert_eq!(revelar_con(&base, &sesion, &NONCE_EMISOR), 200);
        assert_eq!(revelar_con(&base, &sesion, &NONCE_EMISOR), 409);
        servidor.detener();
    }

    #[test]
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
    fn una_sesion_vieja_vence() {
        let creada = Instant::now();
        assert!(vigente(creada, creada + Duration::from_secs(299)));
        assert!(!vigente(creada, creada + Duration::from_secs(300)));
    }

    #[test]
    fn no_se_revela_una_sesion_vencida() {
        let hace_rato = Instant::now().checked_sub(VIDA_SESION);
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

    use crate::cripto::rsa_llaves::{self, Identidad};

    fn identidad() -> &'static Identidad {
        static IDENTIDAD: std::sync::OnceLock<Identidad> = std::sync::OnceLock::new();
        IDENTIDAD.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("tsubakidrop-emparejar-{}", uuid::Uuid::new_v4()));
            let nueva = Identidad::cargar_o_generar(&dir).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            nueva
        })
    }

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

    fn persona_que_responde(
        rx: std::sync::mpsc::Receiver<AvisoServidor>,
        decision: bool,
    ) -> JoinHandle<(String, String)> {
        thread::spawn(move || loop {
            if let AvisoServidor::ConfirmarEmparejamiento { pem_emisor, codigo, responder, .. } =
                rx.recv_timeout(Duration::from_secs(5)).unwrap()
            {
                responder.send(decision).unwrap();
                return (pem_emisor, codigo);
            }
        })
    }

    #[test]
    fn confirmar_con_firma_buena_y_aprobacion() {
        let (servidor, base, rx) = encender();
        let (sesion, firma, codigo_esperado) = emparejar_hasta_revelar(&base);
        let persona = persona_que_responde(rx, true);
        assert_eq!(confirmar_con(&base, &sesion, &firma), 200);
        let (pem, codigo) = persona.join().unwrap();
        assert_eq!(pem, rsa_llaves::publica_a_pem(&identidad().publica).unwrap());
        assert_eq!(codigo, codigo_esperado);
        assert_eq!(confirmar_con(&base, &sesion, &firma), 404);
        servidor.detener();
    }

    #[test]
    fn confirmar_rechazado_por_la_persona() {
        let (servidor, base, rx) = encender();
        let (sesion, firma, _) = emparejar_hasta_revelar(&base);
        let persona = persona_que_responde(rx, false);
        assert_eq!(confirmar_con(&base, &sesion, &firma), 403);
        persona.join().unwrap();
        servidor.detener();
    }

    #[test]
    fn confirmar_sin_respuesta_se_rechaza() {
        let (servidor, base, _rx) = encender_con(Duration::from_millis(300));
        let (sesion, firma, _) = emparejar_hasta_revelar(&base);
        assert_eq!(confirmar_con(&base, &sesion, &firma), 403);
        servidor.detener();
    }

    #[test]
    fn una_firma_mala_no_llega_a_la_persona() {
        let (servidor, base, rx) = encender();
        let (sesion, buena, _) = emparejar_hasta_revelar(&base);
        let mala = STANDARD.encode(rsa_llaves::firmar_pss(&identidad().privada, b"otro texto").unwrap());
        assert_eq!(confirmar_con(&base, &sesion, &mala), 403);
        assert_eq!(confirmar_con(&base, &sesion, &buena), 404);
        assert!(rx.try_iter().all(|a| !matches!(a, AvisoServidor::ConfirmarEmparejamiento { .. })));
        servidor.detener();
    }

    #[test]
    fn confirmar_fuera_de_orden_o_con_datos_malos() {
        let (servidor, base, _rx) = encender();
        let (sesion, _) = iniciar_emparejamiento(&base);
        assert_eq!(confirmar_con(&base, &sesion, "YWJj"), 409);
        assert_eq!(revelar_con(&base, &sesion, &NONCE_EMISOR), 200);
        assert_eq!(confirmar_con(&base, "no-existe", "YWJj"), 404);
        assert_eq!(confirmar_con(&base, &sesion, "***"), 400);
        assert_eq!(confirmar_con(&base, &sesion, "YWJj"), 403);
        servidor.detener();
    }
}
