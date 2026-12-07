//! Hilo del receptor: es dueño de las llaves, de los emisores aprobados y de lo ya recibido,
//! y corre `procesar` lejos de la ventana para que nunca se congele.
//!
//! Mientras no exista el servidor (#9), los envíos llegan de la demostración: se arma un
//! paquete real con el emisor de la librería, se altera como lo haría un atacante y se procesa.

// Quitar al conectar la pantalla Recibir (commit 3): hasta entonces nadie usa este módulo
#![allow(dead_code)]

use base64::{engine::general_purpose::STANDARD, Engine}; // Base64 estándar, como el resto del proyecto
use chrono::Utc; // La hora en que empieza a llegar un envío
use eframe::egui; // Para pedirle a la ventana que se vuelva a dibujar
use rsa::RsaPublicKey; // La llave pública del emisor que pide registrarse
use std::collections::{HashMap, HashSet}; // Emisores aprobados y lo ya visto
use std::fs; // Crear, leer y borrar archivos
use std::path::{Path, PathBuf}; // Rutas de archivos
use std::sync::mpsc::{self, Receiver, Sender}; // Canales para hablar entre hilos
use std::thread; // Para crear el hilo del receptor
use tsubakidrop::acuse::Acuse; // La respuesta firmada que regresa procesar
use tsubakidrop::cripto::hashes; // SHA-512 para recalcular el hash en la demo
use tsubakidrop::cripto::rsa_llaves::{self, Identidad}; // Llaves de este equipo y del emisor de la demo
use tsubakidrop::emisor_flujo::{armar_paquete, Contenido}; // El emisor real arma los paquetes de la demo
use tsubakidrop::evento::Avance; // Los avisos que manda procesar
use tsubakidrop::paquete::Encabezado; // Para alterar el encabezado en la demo
use tsubakidrop::receptor_flujo::{self, ContextoReceptor}; // El receptor de la librería

/// Tamaño del archivo de la demostración: suficiente para que se vea avanzar la barra.
const TAM_DEMO: usize = 24 * 1024 * 1024;

/// Nombre del archivo que manda el emisor de la demostración.
const ARCHIVO_DEMO: &str = "informe-demostracion.pdf";

/// IP que se muestra en la solicitud de la demostración.
const IP_DEMO: &str = "192.168.1.57 (simulado)";

/// Cómo altera el paquete el atacante de la demostración.
// Clone y Copy: es tan chico que se copia como un número; PartialEq y Eq: se compara con ==
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Escenario {
    SinAlteracion, // El paquete llega tal cual
    LlaveAlterada, // Se cambia un bit de la contraseña cifrada
    CifradoAlterado, // Se cambia un byte de los bloques cifrados
    Sha384Alterado, // Se cambia el SHA-384 del encabezado
    HashesRecalculados, // Se cambia un byte de los bloques y se recalcula el SHA-512
}

impl Escenario {
    /// Todos, en el orden en que aparecen en la pantalla.
    pub const TODOS: [Escenario; 5] = [
        Escenario::SinAlteracion,
        Escenario::LlaveAlterada,
        Escenario::CifradoAlterado,
        Escenario::Sha384Alterado,
        Escenario::HashesRecalculados,
    ];

    /// Texto del chip en la pantalla.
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

/// Lo que la ventana le pide al hilo del receptor.
pub enum Orden {
    ModoDefensa(bool), // Encender o apagar el modo defensa
    Simular(Escenario), // La demostración: armar un envío alterado así
    Registro { aprobar: bool }, // La respuesta de la persona al registro pendiente
    Responder(bool), // La respuesta de la persona al «¿Aceptar envío?»
}

/// Lo que el hilo del receptor le cuenta a la ventana.
pub enum Aviso {
    Listo { huella: String }, // Ya cargó sus llaves; esta es la huella de su llave pública
    RegistroPendiente { huella: String }, // Un emisor quiere registrarse; la huella la declara él
    Solicitud { ip: String, huella_emisor: String, tamano: u64 }, // Alguien quiere enviar; nada de esto está verificado
    Avance(Avance), // Un paso de procesar o el avance en bytes
    Terminado { acuse: Acuse, ruta: Option<PathBuf> }, // Terminó: el acuse firmado y dónde quedó el archivo
    Error(String), // Algo falló fuera de las validaciones (llaves, disco, la demo)
}

/// El lado de la ventana: por aquí manda órdenes y recoge avisos.
pub struct Receptor {
    ordenes: Sender<Orden>, // Extremo para mandar órdenes al hilo
    avisos: Receiver<Aviso>, // Extremo para recibir avisos del hilo
}

impl Receptor {
    /// Crea el hilo del receptor. `ventana` sirve para pedir que se redibuje al llegar un aviso.
    pub fn iniciar(dir_datos: PathBuf, dir_recibidos: PathBuf, ventana: egui::Context) -> Self {
        let (tx_orden, rx_orden) = mpsc::channel(); // Canal de la ventana hacia el hilo
        let (tx_aviso, rx_aviso) = mpsc::channel(); // Canal del hilo hacia la ventana
        // move: el hilo se lleva sus propias copias de todo lo que usa
        thread::spawn(move || trabajar(dir_datos, dir_recibidos, rx_orden, tx_aviso, ventana));
        Self { ordenes: tx_orden, avisos: rx_aviso }
    }

    /// Manda una orden al hilo. Si el hilo ya terminó, la orden se pierde sin tronar.
    pub fn ordenar(&self, orden: Orden) {
        let _ = self.ordenes.send(orden);
    }

    /// Todos los avisos que llegaron desde la última vez, sin esperar.
    // try_iter no se detiene: si no hay avisos, regresa una lista vacía y la ventana sigue dibujando
    pub fn avisos(&self) -> Vec<Aviso> {
        self.avisos.try_iter().collect()
    }
}

/// Las dos carpetas de la app: datos (llaves y demo) y recibidos.
// var_os regresa Option: None si la variable no existe
pub fn carpetas() -> (PathBuf, PathBuf) {
    let datos = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".")).join("tsubakiDrop");
    let recibidos = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(|casa| PathBuf::from(casa).join("Downloads").join("tsubakiDrop"))
        .unwrap_or_else(|| datos.join("recibidos"));
    (datos, recibidos)
}

/// Lo que el hilo recuerda mientras vive.
struct Hilo {
    ctx: ContextoReceptor, // Llaves, emisores aprobados, lo ya visto, modo defensa y carpeta
    dir_datos: PathBuf, // Donde viven las llaves y los archivos de la demo
    avisos: Sender<Aviso>, // Para contarle cosas a la ventana
    ventana: egui::Context, // Para pedirle que se redibuje
    demo: Option<Identidad>, // Las llaves del emisor de la demo; se cargan la primera vez
    registro: Option<(String, RsaPublicKey)>, // Huella y llave del emisor que espera aprobación
    escenario_en_espera: Option<Escenario>, // La demo que espera a que se resuelva el registro
    envio: Option<PathBuf>, // El paquete que espera el «¿Aceptar envío?»
}

// El cuerpo del hilo: carga las llaves y atiende órdenes hasta que se cierre la ventana
fn trabajar(dir_datos: PathBuf, dir_recibidos: PathBuf, ordenes: Receiver<Orden>, avisos: Sender<Aviso>, ventana: egui::Context) {
    // Las llaves de este equipo: si no existen, se crean (tarda unos segundos la primera vez)
    let identidad = match Identidad::cargar_o_generar(&dir_datos.join("llaves")) {
        Ok(identidad) => identidad,
        Err(e) => {
            let _ = avisos.send(Aviso::Error(format!("no se pudieron cargar las llaves: {e}")));
            ventana.request_repaint();
            return; // Sin llaves no hay receptor
        }
    };
    let huella = rsa_llaves::huella(&identidad.publica);
    let ctx = ContextoReceptor {
        identidad,
        emisores: HashMap::new(),
        vistos: HashSet::new(),
        modo_defensa: true, // Encendido por defecto: es lo seguro fuera de la demostración
        dir_recibidos,
    };
    let mut hilo = Hilo { ctx, dir_datos, avisos, ventana, demo: None, registro: None, escenario_en_espera: None, envio: None };
    hilo.avisar(Aviso::Listo { huella });

    // for sobre un Receiver espera cada orden; termina cuando la ventana se cierra y suelta su Sender
    for orden in ordenes {
        hilo.atender(orden);
    }
}

impl Hilo {
    // Manda un aviso y despierta a la ventana para que lo dibuje
    fn avisar(&self, aviso: Aviso) {
        let _ = self.avisos.send(aviso);
        self.ventana.request_repaint();
    }

    // Lo que se hace con cada orden de la ventana
    fn atender(&mut self, orden: Orden) {
        match orden {
            Orden::ModoDefensa(encendido) => self.ctx.modo_defensa = encendido,
            Orden::Simular(escenario) => self.simular(escenario),
            Orden::Registro { aprobar } => self.resolver_registro(aprobar),
            Orden::Responder(aceptar) => self.responder(aceptar),
        }
    }

    // La demo: si el emisor no está aprobado, primero pide registrarse; si no, arma el envío
    fn simular(&mut self, escenario: Escenario) {
        let publica = match self.llaves_demo() {
            Ok(identidad) => identidad.publica.clone(),
            Err(e) => return self.avisar(Aviso::Error(e)),
        };
        let huella = rsa_llaves::huella(&publica);
        if !self.ctx.emisores.contains_key(&huella) {
            // Como el POST /registro del contrato: la persona decide si confía en esa llave
            self.registro = Some((huella.clone(), publica));
            self.escenario_en_espera = Some(escenario);
            return self.avisar(Aviso::RegistroPendiente { huella });
        }
        self.armar_envio(escenario);
    }

    // La persona aprobó o rechazó el registro. Rechazado, el emisor manda de todos modos:
    // así se ve que con el modo defensa encendido el paso B lo detiene
    fn resolver_registro(&mut self, aprobar: bool) {
        if let Some((huella, publica)) = self.registro.take() {
            if aprobar {
                self.ctx.emisores.insert(huella, publica);
            }
        }
        if let Some(escenario) = self.escenario_en_espera.take() {
            self.armar_envio(escenario);
        }
    }

    // Arma el paquete con el emisor real, lo altera según el escenario y pregunta si se acepta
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

    // Respuesta al «¿Aceptar envío?»: aceptado, se procesa; rechazado, se borra sin abrirlo
    fn responder(&mut self, aceptar: bool) {
        let Some(ruta) = self.envio.take() else { return }; // let else: si no hay envío esperando, no hay nada que hacer
        if !aceptar {
            let _ = fs::remove_file(&ruta);
            return;
        }
        // Copias para la closure de avisos, así no choca con el préstamo de self.ctx
        let avisos = self.avisos.clone();
        let ventana = self.ventana.clone();
        let mut reenviar = |avance: Avance| {
            let _ = avisos.send(Aviso::Avance(avance));
            ventana.request_repaint();
        };
        match receptor_flujo::procesar(&ruta, &mut self.ctx, Utc::now(), &mut reenviar) {
            Ok(resultado) => self.avisar(Aviso::Terminado { acuse: resultado.acuse, ruta: resultado.ruta_guardada }),
            Err(e) => self.avisar(Aviso::Error(format!("no se pudo firmar el acuse: {e}"))),
        }
    }

    // Las llaves del emisor de la demo, generadas la primera vez y guardadas para las siguientes
    fn llaves_demo(&mut self) -> Result<&Identidad, String> {
        if self.demo.is_none() {
            let identidad = Identidad::cargar_o_generar(&self.dir_datos.join("emisor-demo"))
                .map_err(|e| format!("no se pudieron crear las llaves del emisor de la demo: {e}"))?;
            self.demo = Some(identidad);
        }
        // as_ref convierte &Option<Identidad> en Option<&Identidad>; ok_or lo vuelve Result
        self.demo.as_ref().ok_or_else(|| "faltan las llaves del emisor de la demo".to_string())
    }

    // Arma el paquete de la demo y lo altera. Regresa su ruta y la huella del emisor
    fn preparar_paquete(&mut self, escenario: Escenario) -> Result<(PathBuf, String), String> {
        let carpeta = self.dir_datos.join("demo");
        fs::create_dir_all(&carpeta).map_err(|e| e.to_string())?;
        let original = carpeta.join(ARCHIVO_DEMO);
        if !original.exists() {
            // Bytes que no se repiten, para que un bloque fuera de lugar se note
            let contenido: Vec<u8> = (0..TAM_DEMO).map(|i| (i * 31 % 251) as u8).collect();
            fs::write(&original, contenido).map_err(|e| e.to_string())?;
        }
        let destino = carpeta.join(format!("{}.paquete", uuid::Uuid::new_v4()));
        let receptor = self.ctx.identidad.publica.clone(); // El paquete se cierra para este equipo
        let emisor = self.llaves_demo()?;
        let huella = rsa_llaves::huella(&emisor.publica);
        armar_paquete(&Contenido::Archivo(original), &receptor, emisor, &destino, &mut |_| {})
            .map_err(|e| format!("el emisor de la demo no pudo armar el paquete: {e}"))?;
        alterar(&destino, escenario)?;
        Ok((destino, huella))
    }
}

/// Altera un paquete ya armado como lo haría un atacante en medio, con Burp.
fn alterar(ruta: &Path, escenario: Escenario) -> Result<(), String> {
    if escenario == Escenario::SinAlteracion {
        return Ok(());
    }
    let (mut encabezado, mut bloques) = abrir(ruta)?;
    match escenario {
        Escenario::SinAlteracion => {}
        Escenario::LlaveAlterada => {
            let mut password = STANDARD.decode(&encabezado.password_cifrado).map_err(|e| e.to_string())?;
            password[0] ^= 1; // ^ es XOR: invierte un solo bit
            encabezado.password_cifrado = STANDARD.encode(password);
        }
        Escenario::CifradoAlterado => bloques[3] ^= 0xFF, // Invierte los 8 bits de un byte del cifrado
        Escenario::Sha384Alterado => {
            // Cambia el primer carácter del hash por otro dígito hexadecimal
            let nuevo = if encabezado.sha384_original.starts_with('0') { "1" } else { "0" };
            encabezado.sha384_original.replace_range(0..1, nuevo);
        }
        Escenario::HashesRecalculados => {
            bloques[3] ^= 0xFF;
            // El atacante tapa su cambio: recalcula el SHA-512 del prefijo y los bloques
            let mut prefijo_y_bloques = STANDARD.decode(&encabezado.nonce).map_err(|e| e.to_string())?;
            prefijo_y_bloques.extend_from_slice(&bloques);
            encabezado.sha512_cifrado = hashes::sha512_hex(&prefijo_y_bloques[..]).map_err(|e| e.to_string())?;
        }
    }
    guardar_paquete(ruta, &encabezado, &bloques)
}

/// Separa un paquete en su encabezado y sus bloques cifrados.
fn abrir(ruta: &Path) -> Result<(Encabezado, Vec<u8>), String> {
    let bytes = fs::read(ruta).map_err(|e| e.to_string())?;
    if bytes.len() < 4 {
        return Err("el paquete de la demo está vacío".to_string());
    }
    let largo = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    // get regresa None si el rango se sale del arreglo, en vez de tronar
    let json = bytes.get(4..4 + largo).ok_or("el paquete de la demo está cortado")?;
    let encabezado: Encabezado = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    Ok((encabezado, bytes[4 + largo..].to_vec()))
}

/// Vuelve a escribir el paquete con el encabezado y los bloques dados.
fn guardar_paquete(ruta: &Path, encabezado: &Encabezado, bloques: &[u8]) -> Result<(), String> {
    let json = serde_json::to_vec(encabezado).map_err(|e| e.to_string())?;
    let mut bytes = (json.len() as u32).to_be_bytes().to_vec(); // El largo del JSON en 4 bytes big-endian
    bytes.extend_from_slice(&json);
    bytes.extend_from_slice(bloques);
    fs::write(ruta, bytes).map_err(|e| e.to_string())
}

#[cfg(test)] // Las pruebas solo se compilan al correr cargo test
#[path = "../pruebas/interfaz_receptor.rs"] // Viven en src/pruebas, como las del receptor
mod pruebas;
