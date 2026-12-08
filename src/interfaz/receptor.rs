// [Tsubaki-HGMTSJ]

use super::confianza::{self, Confiable};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Utc;
use eframe::egui;
use rsa::RsaPublicKey;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tsubakidrop::acuse::Acuse;
use tsubakidrop::cripto::hashes;
use tsubakidrop::cripto::rsa_llaves::{self, Identidad};
use tsubakidrop::emisor_flujo::{armar_paquete, Contenido};
use tsubakidrop::evento::{Avance, Evento};
use tsubakidrop::paquete::Encabezado;
use tsubakidrop::receptor_flujo::{self, ContextoReceptor};
use tsubakidrop::red::descubrimiento::{self, Anuncio};
use tsubakidrop::red::servidor::{AvisoServidor, Manejador, Servidor};
use tsubakidrop::red::PUERTO_DESCUBRIMIENTO;

// [Tsubaki-MRQ6PS]
const ESPERA: Duration = Duration::from_secs(60);

// [Tsubaki-FTZ46Y]
const TAM_DEMO: usize = 24 * 1024 * 1024;

// [Tsubaki-EEBPVG]
const ARCHIVO_DEMO: &str = "informe-demostracion.pdf";

// [Tsubaki-DS2VLJ]
const IP_DEMO: &str = "192.168.1.57 (simulado)";

// [Tsubaki-6X5W76]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Escenario {
    SinAlteracion,
    LlaveAlterada,
    CifradoAlterado,
    Sha384Alterado,
    HashesRecalculados,
}

impl Escenario {
    // [Tsubaki-TWU7V9]
    pub const TODOS: [Escenario; 5] = [
        Escenario::SinAlteracion,
        Escenario::LlaveAlterada,
        Escenario::CifradoAlterado,
        Escenario::Sha384Alterado,
        Escenario::HashesRecalculados,
    ];

    // [Tsubaki-H774E6]
    pub fn titulo(self) -> &'static str {
        match self {
            Escenario::SinAlteracion => "Sin alteración",
            Escenario::LlaveAlterada => "Llave cifrada alterada",
            Escenario::CifradoAlterado => "Cifrado alterado",
            Escenario::Sha384Alterado => "SHA-384 alterado",
            Escenario::HashesRecalculados => "Alterado y hashes recalculados",
        }
    }
}

// [Tsubaki-SMJJLS]
pub enum Orden {
    ModoDefensa(bool),
    Simular(Escenario),
    Registro { aprobar: bool },
    Responder(bool),
    Emparejamiento { aprobar: bool },
    Encender { direccion: String, anuncio: Option<String> },
    Apagar,
    Red(AvisoServidor),
    Procesar { ruta: PathBuf, acuse: Sender<Acuse> },
    Quitar { huella: String },
}

// [Tsubaki-CTQJSR]
pub enum Aviso {
    Listo,
    Servidor(Option<String>),
    RegistroPendiente { huella: String },
    Solicitud { ip: String, huella_emisor: String, tamano: u64 },
    Avance(Avance),
    Terminado { acuse: Acuse, ruta: Option<PathBuf> },
    Error(String),
    Codigo { ip: String, huella: String, codigo: String },
    ConfirmarCodigo { ip: String, huella: String, codigo: String },
    Emparejado { huella: String },
    Confianza(Vec<Confiable>),
}

// [Tsubaki-E7YJAU]
pub struct Receptor {
    ordenes: Sender<Orden>,
    avisos: Receiver<Aviso>,
}

impl Receptor {
    // [Tsubaki-8K4EMX]
    pub fn iniciar(identidad: Identidad, dir_datos: PathBuf, dir_recibidos: PathBuf, ventana: egui::Context) -> Self {
        let (tx_orden, rx_orden) = mpsc::channel();
        let (tx_aviso, rx_aviso) = mpsc::channel();
        let yo = tx_orden.clone();
        thread::spawn(move || trabajar(identidad, dir_datos, dir_recibidos, yo, rx_orden, tx_aviso, ventana));
        Self { ordenes: tx_orden, avisos: rx_aviso }
    }

    // [Tsubaki-3M9KFW]
    pub fn ordenar(&self, orden: Orden) {
        let _ = self.ordenes.send(orden);
    }

    // [Tsubaki-FRUMXR]
    pub fn avisos(&self) -> Vec<Aviso> {
        self.avisos.try_iter().collect()
    }
}

// [Tsubaki-9WJRKT]
pub fn carpetas() -> (PathBuf, PathBuf) {
    let datos = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".")).join("tsubakiDrop");
    let recibidos = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|casa| PathBuf::from(casa).join("Downloads").join("tsubakiDrop"))
        .unwrap_or_else(|| datos.join("recibidos"));
    (datos, recibidos)
}

// [Tsubaki-LUG84Y]
struct Hilo {
    ctx: ContextoReceptor,
    dir_datos: PathBuf,
    avisos: Sender<Aviso>,
    ventana: egui::Context,
    demo: Option<Identidad>,
    registro: Option<(String, RsaPublicKey)>,
    escenario_en_espera: Option<Escenario>,
    envio: Option<PathBuf>,
    yo: Sender<Orden>,
    servidor: Option<(Servidor, Arc<AtomicBool>)>,
    respuesta: Option<Sender<bool>>,
    rechazado: bool,
    emparejamiento: Option<(String, String, RsaPublicKey, Sender<bool>)>,
    confianza: Vec<Confiable>,
}

// [Tsubaki-SYX7US]
#[allow(clippy::too_many_arguments)]
fn trabajar(
    identidad: Identidad,
    dir_datos: PathBuf,
    dir_recibidos: PathBuf,
    yo: Sender<Orden>,
    ordenes: Receiver<Orden>,
    avisos: Sender<Aviso>,
    ventana: egui::Context,
) {
    let (lista, error) = match confianza::cargar(&dir_datos.join(confianza::ARCHIVO)) {
        Ok(lista) => (lista, None),
        Err(e) => (Vec::new(), Some(e)),
    };
    let emisores: HashMap<String, RsaPublicKey> = lista.iter().filter_map(|c| Some((c.huella.clone(), c.publica()?))).collect();
    let ctx = ContextoReceptor {
        identidad,
        emisores,
        vistos: HashSet::new(),
        modo_defensa: true,
        dir_recibidos,
    };
    let mut hilo = Hilo {
        ctx,
        dir_datos,
        avisos,
        ventana,
        demo: None,
        registro: None,
        escenario_en_espera: None,
        envio: None,
        yo,
        servidor: None,
        respuesta: None,
        rechazado: false,
        emparejamiento: None,
        confianza: lista,
    };
    hilo.avisar(Aviso::Listo);
    if let Some(e) = error {
        hilo.avisar(Aviso::Error(e));
    }
    hilo.avisar(Aviso::Confianza(hilo.confianza.clone()));

    for orden in ordenes {
        hilo.atender(orden);
    }
}

impl Hilo {
    // [Tsubaki-Q69RY8]
    fn avisar(&self, aviso: Aviso) {
        let _ = self.avisos.send(aviso);
        self.ventana.request_repaint();
    }

    // [Tsubaki-ZDXL6P]
    fn atender(&mut self, orden: Orden) {
        match orden {
            Orden::ModoDefensa(encendido) => self.ctx.modo_defensa = encendido,
            Orden::Simular(escenario) => self.simular(escenario),
            Orden::Registro { aprobar } => self.resolver_registro(aprobar),
            Orden::Responder(aceptar) => self.responder(aceptar),
            Orden::Emparejamiento { aprobar } => self.resolver_emparejamiento(aprobar),
            Orden::Encender { direccion, anuncio } => self.encender(&direccion, anuncio),
            Orden::Apagar => self.apagar(),
            Orden::Red(aviso) => self.de_la_red(aviso),
            Orden::Procesar { ruta, acuse } => {
                let _ = acuse.send(self.procesar(&ruta));
            }
            Orden::Quitar { huella } => self.quitar_confianza(&huella),
        }
    }

    // [Tsubaki-J38RU4]
    fn encender(&mut self, direccion: &str, anuncio: Option<String>) {
        if self.servidor.is_some() {
            return;
        }
        let huella = rsa_llaves::huella(&self.ctx.identidad.publica);
        let pem = match rsa_llaves::publica_a_pem(&self.ctx.identidad.publica) {
            Ok(pem) => pem,
            Err(e) => return self.avisar(Aviso::Error(format!("no se pudo preparar la llave pública: {e}"))),
        };
        let (tx_red, rx_red) = mpsc::channel();
        let yo = self.yo.clone();
        thread::spawn(move || {
            for aviso in rx_red {
                if yo.send(Orden::Red(aviso)).is_err() {
                    break;
                }
            }
        });
        let manejador = Arc::new(Puente { ordenes: self.yo.clone(), pem, huella: huella.clone() });
        let servidor = match Servidor::iniciar(direccion, manejador, tx_red, ESPERA) {
            Ok(servidor) => servidor,
            Err(e) => {
                self.avisar(Aviso::Error(format!("no se pudo encender el servidor: {e}")));
                return self.avisar(Aviso::Servidor(None));
            }
        };
        let escucha = servidor.direccion();
        let parar = Arc::new(AtomicBool::new(false));
        if let Some(nombre) = anuncio {
            let puerto = escucha.as_deref().and_then(|d| d.rsplit(':').next()).and_then(|p| p.parse().ok()).unwrap_or(0);
            let anuncio = Anuncio { app: descubrimiento::APP.to_string(), nombre, puerto, huella };
            let destino = SocketAddr::from(([255, 255, 255, 255], PUERTO_DESCUBRIMIENTO));
            if let Err(e) = descubrimiento::anunciar(anuncio, destino, Arc::clone(&parar)) {
                self.avisar(Aviso::Error(format!("el servidor está encendido, pero no se pudo anunciar en la red: {e}")));
            }
        }
        self.servidor = Some((servidor, parar));
        self.avisar(Aviso::Servidor(escucha));
    }

    // [Tsubaki-AJKTER]
    fn apagar(&mut self) {
        if let Some((servidor, parar)) = self.servidor.take() {
            parar.store(true, Ordering::Relaxed);
            let puerto = servidor.direccion().and_then(|d| d.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()));
            servidor.detener();
            if let Some(puerto) = puerto {
                let _ = TcpStream::connect(("127.0.0.1", puerto));
            }
        }
        self.avisar(Aviso::Servidor(None));
    }

    // [Tsubaki-7R9YLS]
    fn de_la_red(&mut self, aviso: AvisoServidor) {
        match aviso {
            AvisoServidor::Solicitud { ip, huella_emisor, tamano, responder } => {
                self.respuesta = Some(responder);
                let huella_emisor = huella_emisor.unwrap_or_else(|| "no se pudo leer".to_string());
                self.avisar(Aviso::Solicitud { ip, huella_emisor, tamano });
            }
            AvisoServidor::RegistroPendiente { pem } => match rsa_llaves::publica_desde_pem(&pem) {
                Ok(publica) => {
                    let huella = rsa_llaves::huella(&publica);
                    self.registro = Some((huella.clone(), publica));
                    self.avisar(Aviso::RegistroPendiente { huella });
                }
                Err(e) => self.avisar(Aviso::Error(format!("llegó un registro con una llave que no se puede leer: {e}"))),
            },
            AvisoServidor::Recibiendo { hechos, total } => self.avisar(Aviso::Avance(Avance::Bytes { hechos, total })),
            AvisoServidor::Emparejando { ip, pem_emisor, codigo } => match leer_llave(&pem_emisor) {
                Ok((huella, _)) => self.avisar(Aviso::Codigo { ip, huella, codigo }),
                Err(e) => self.avisar(Aviso::Error(e)),
            },
            AvisoServidor::ConfirmarEmparejamiento { ip, pem_emisor, codigo, responder } => match leer_llave(&pem_emisor) {
                Ok((huella, publica)) => {
                    self.emparejamiento = Some((ip.clone(), huella.clone(), publica, responder));
                    self.avisar(Aviso::ConfirmarCodigo { ip, huella, codigo });
                }
                Err(e) => self.avisar(Aviso::Error(e)),
            },
            AvisoServidor::Error(motivo) => {
                self.emparejamiento = None;
                self.respuesta = None;
                if !std::mem::take(&mut self.rechazado) {
                    self.avisar(Aviso::Error(motivo));
                }
            }
        }
    }

    // [Tsubaki-FQST4V]
    fn resolver_emparejamiento(&mut self, aprobar: bool) {
        let Some((ip, huella, publica, responder)) = self.emparejamiento.take() else {
            return self.avisar(Aviso::Error("el emparejamiento venció, hay que empezar de nuevo".to_string()));
        };
        if !aprobar {
            self.rechazado = true;
            let _ = responder.send(false);
            return;
        }
        if responder.send(true).is_err() {
            return self.avisar(Aviso::Error("el emparejamiento venció, hay que empezar de nuevo".to_string()));
        }
        self.aprobar(huella.clone(), publica, format!("Emparejado desde {ip}"));
        self.avisar(Aviso::Emparejado { huella });
    }

    // [Tsubaki-YDXK3K]
    fn aprobar(&mut self, huella: String, publica: RsaPublicKey, origen: String) {
        if let Ok(pem) = rsa_llaves::publica_a_pem(&publica) {
            let nuevo = Confiable { huella: huella.clone(), pem, origen, aprobado: confianza::ahora_legible() };
            confianza::agregar(&mut self.confianza, nuevo);
        }
        self.ctx.emisores.insert(huella, publica);
        self.guardar_confianza();
    }

    // [Tsubaki-AW57BL]
    fn quitar_confianza(&mut self, huella: &str) {
        self.ctx.emisores.remove(huella);
        if confianza::quitar(&mut self.confianza, huella) {
            self.guardar_confianza();
        }
    }

    // [Tsubaki-RPXSDL]
    fn guardar_confianza(&mut self) {
        if let Err(e) = confianza::guardar(&self.dir_datos.join(confianza::ARCHIVO), &self.confianza) {
            self.avisar(Aviso::Error(format!("no se pudo guardar la lista de confianza: {e}")));
        }
        self.avisar(Aviso::Confianza(self.confianza.clone()));
    }

    // [Tsubaki-T25HN7]
    fn simular(&mut self, escenario: Escenario) {
        let publica = match self.llaves_demo() {
            Ok(identidad) => identidad.publica.clone(),
            Err(e) => return self.avisar(Aviso::Error(e)),
        };
        let huella = rsa_llaves::huella(&publica);
        if !self.ctx.emisores.contains_key(&huella) {
            self.registro = Some((huella.clone(), publica));
            self.escenario_en_espera = Some(escenario);
            return self.avisar(Aviso::RegistroPendiente { huella });
        }
        self.armar_envio(escenario);
    }

    // [Tsubaki-87KWCR]
    fn resolver_registro(&mut self, aprobar: bool) {
        if let Some((huella, publica)) = self.registro.take() {
            if aprobar {
                let origen = if self.escenario_en_espera.is_some() { "Emisor de la demostración" } else { "Registro aprobado" };
                self.aprobar(huella, publica, origen.to_string());
            }
        }
        if let Some(escenario) = self.escenario_en_espera.take() {
            self.armar_envio(escenario);
        }
    }

    // [Tsubaki-U4TGUE]
    fn armar_envio(&mut self, escenario: Escenario) {
        match self.preparar_paquete(escenario) {
            Ok((ruta, huella_emisor)) => {
                let tamano = fs::metadata(&ruta).map(|m| m.len()).unwrap_or(0);
                self.envio = Some(ruta);
                self.avisar(Aviso::Solicitud { ip: IP_DEMO.to_string(), huella_emisor, tamano });
            }
            Err(e) => self.avisar(Aviso::Error(e)),
        }
    }

    // [Tsubaki-36EFU3]
    fn responder(&mut self, aceptar: bool) {
        if let Some(respuesta) = self.respuesta.take() {
            self.rechazado = !aceptar;
            let _ = respuesta.send(aceptar);
            return;
        }
        let Some(ruta) = self.envio.take() else { return };
        if !aceptar {
            let _ = fs::remove_file(&ruta);
            return;
        }
        self.procesar(&ruta);
    }

    // [Tsubaki-F6ABA5]
    fn procesar(&mut self, ruta: &Path) -> Acuse {
        let avisos = self.avisos.clone();
        let ventana = self.ventana.clone();
        let mut reenviar = |avance: Avance| {
            let _ = avisos.send(Aviso::Avance(avance));
            ventana.request_repaint();
        };
        match receptor_flujo::procesar(ruta, &mut self.ctx, Utc::now(), &mut reenviar) {
            Ok(resultado) => {
                let acuse = resultado.acuse.clone();
                self.avisar(Aviso::Terminado { acuse: resultado.acuse, ruta: resultado.ruta_guardada });
                acuse
            }
            Err(e) => {
                self.avisar(Aviso::Error(format!("no se pudo firmar el acuse: {e}")));
                acuse_sin_firma(&format!("no se pudo firmar el acuse: {e}"))
            }
        }
    }

    // [Tsubaki-HHY6CJ]
    fn llaves_demo(&mut self) -> Result<&Identidad, String> {
        if self.demo.is_none() {
            let identidad = Identidad::cargar_o_generar(&self.dir_datos.join("emisor-demo"))
                .map_err(|e| format!("no se pudieron crear las llaves del emisor de la demo: {e}"))?;
            self.demo = Some(identidad);
        }
        self.demo.as_ref().ok_or_else(|| "faltan las llaves del emisor de la demo".to_string())
    }

    // [Tsubaki-73MXSE]
    fn preparar_paquete(&mut self, escenario: Escenario) -> Result<(PathBuf, String), String> {
        let carpeta = self.dir_datos.join("demo");
        fs::create_dir_all(&carpeta).map_err(|e| e.to_string())?;
        let original = carpeta.join(ARCHIVO_DEMO);
        if !original.exists() {
            let contenido: Vec<u8> = (0..TAM_DEMO).map(|i| (i * 31 % 251) as u8).collect();
            fs::write(&original, contenido).map_err(|e| e.to_string())?;
        }
        let destino = carpeta.join(format!("{}.paquete", uuid::Uuid::new_v4()));
        let receptor = self.ctx.identidad.publica.clone();
        let emisor = self.llaves_demo()?;
        let huella = rsa_llaves::huella(&emisor.publica);
        armar_paquete(&Contenido::Archivo(original), &receptor, emisor, &destino, &mut |_| {})
            .map_err(|e| format!("el emisor de la demo no pudo armar el paquete: {e}"))?;
        alterar(&destino, escenario)?;
        Ok((destino, huella))
    }
}

// [Tsubaki-RTS3YQ]
struct Puente {
    ordenes: Sender<Orden>,
    pem: String,
    huella: String,
}

impl Manejador for Puente {
    // [Tsubaki-WM6J34]
    fn llave_publica(&self) -> (String, String) {
        (self.pem.clone(), self.huella.clone())
    }

    // [Tsubaki-DR83N9]
    fn procesar(&self, cuerpo: &Path) -> Acuse {
        let (tx, rx) = mpsc::channel();
        let _ = self.ordenes.send(Orden::Procesar { ruta: cuerpo.to_path_buf(), acuse: tx });
        rx.recv().unwrap_or_else(|_| acuse_sin_firma("el receptor se cerró antes de terminar"))
    }
}

// [Tsubaki-ZT9PFF]
fn acuse_sin_firma(motivo: &str) -> Acuse {
    Acuse {
        id: String::new(),
        sha512_paquete: String::new(),
        ok: false,
        paso_fallido: Some("Acuse".to_string()),
        eventos: vec![Evento::fallo("Acuse", motivo)],
        firma: String::new(),
    }
}

// [Tsubaki-Z6QPAQ]
fn alterar(ruta: &Path, escenario: Escenario) -> Result<(), String> {
    if escenario == Escenario::SinAlteracion {
        return Ok(());
    }
    let (mut encabezado, mut bloques) = abrir(ruta)?;
    match escenario {
        Escenario::SinAlteracion => {}
        Escenario::LlaveAlterada => {
            let mut password = STANDARD.decode(&encabezado.password_cifrado).map_err(|e| e.to_string())?;
            password[0] ^= 1;
            encabezado.password_cifrado = STANDARD.encode(password);
        }
        Escenario::CifradoAlterado => bloques[3] ^= 0xFF,
        Escenario::Sha384Alterado => {
            let nuevo = if encabezado.sha384_original.starts_with('0') { "1" } else { "0" };
            encabezado.sha384_original.replace_range(0..1, nuevo);
        }
        Escenario::HashesRecalculados => {
            bloques[3] ^= 0xFF;
            let mut prefijo_y_bloques = STANDARD.decode(&encabezado.nonce).map_err(|e| e.to_string())?;
            prefijo_y_bloques.extend_from_slice(&bloques);
            encabezado.sha512_cifrado = hashes::sha512_hex(&prefijo_y_bloques[..]).map_err(|e| e.to_string())?;
        }
    }
    guardar_paquete(ruta, &encabezado, &bloques)
}

// [Tsubaki-M9ZM2R]
fn abrir(ruta: &Path) -> Result<(Encabezado, Vec<u8>), String> {
    let bytes = fs::read(ruta).map_err(|e| e.to_string())?;
    if bytes.len() < 4 {
        return Err("el paquete de la demo está vacío".to_string());
    }
    let largo = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let json = bytes.get(4..4 + largo).ok_or("el paquete de la demo está cortado")?;
    let encabezado: Encabezado = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    Ok((encabezado, bytes[4 + largo..].to_vec()))
}

// [Tsubaki-5DYZB5]
fn guardar_paquete(ruta: &Path, encabezado: &Encabezado, bloques: &[u8]) -> Result<(), String> {
    let json = serde_json::to_vec(encabezado).map_err(|e| e.to_string())?;
    let mut bytes = (json.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(&json);
    bytes.extend_from_slice(bloques);
    fs::write(ruta, bytes).map_err(|e| e.to_string())
}

// [Tsubaki-NXSV5U]
fn leer_llave(pem: &str) -> Result<(String, RsaPublicKey), String> {
    let publica = rsa_llaves::publica_desde_pem(pem).map_err(|e| format!("llegó una llave que no se puede leer: {e}"))?;
    Ok((rsa_llaves::huella(&publica), publica))
}

#[cfg(test)]
#[path = "../pruebas/interfaz_receptor.rs"]
mod pruebas;
