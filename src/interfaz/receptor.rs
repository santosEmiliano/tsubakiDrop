//! Hilo del receptor: Es dueño de las llaves, de los emisores aprobados y de lo ya recibido,
//! y corre `procesar` lejos de la ventana para que nunca se congele.
//!
//! Los envíos llegan por dos caminos que terminan igual: El servidor de la red (#9), que le
//! entrega cada paquete al hilo con una orden, y la demostración, que arma un paquete real con
//! el emisor de la librería y lo altera como lo haría un atacante.

use super::confianza::{self, Confiable}; // La lista de emisores aprobados que se guarda en disco
use base64::{engine::general_purpose::STANDARD, Engine}; // Base64 estándar, como el resto del proyecto
use chrono::Utc; // La hora en que empieza a llegar un envío
use eframe::egui; // Para pedirle a la ventana que se vuelva a dibujar
use rsa::RsaPublicKey; // La llave pública del emisor que pide registrarse
use std::collections::{HashMap, HashSet}; // Emisores aprobados y lo ya visto
use std::fs; // Crear, leer y borrar archivos
use std::net::{SocketAddr, TcpStream}; // A dónde se manda el anuncio, y la conexión que despierta al servidor al apagarlo
use std::path::{Path, PathBuf}; // Rutas de archivos
use std::sync::atomic::{AtomicBool, Ordering}; // Bandera para detener el anuncio desde otro hilo
use std::sync::mpsc::{self, Receiver, Sender}; // Canales para hablar entre hilos
use std::sync::Arc; // Para compartir el Manejador y la bandera entre hilos
use std::thread; // Para crear el hilo del receptor
use std::time::Duration; // Cuánto espera el servidor a que la persona conteste
use tsubakidrop::acuse::Acuse; // La respuesta firmada que regresa procesar
use tsubakidrop::cripto::hashes; // SHA-512 para recalcular el hash en la demo
use tsubakidrop::cripto::rsa_llaves::{self, Identidad}; // Llaves de este equipo y del emisor de la demo
use tsubakidrop::emisor_flujo::{armar_paquete, Contenido}; // El emisor real arma los paquetes de la demo
use tsubakidrop::evento::{Avance, Evento}; // Los avisos que manda procesar
use tsubakidrop::paquete::Encabezado; // Para alterar el encabezado en la demo
use tsubakidrop::receptor_flujo::{self, ContextoReceptor}; // El receptor de la librería
use tsubakidrop::red::descubrimiento::{self, Anuncio}; // Para anunciarse en la red (de Santos)
use tsubakidrop::red::servidor::{AvisoServidor, Manejador, Servidor}; // El servidor HTTP (de Santos)
use tsubakidrop::red::PUERTO_DESCUBRIMIENTO; // Puerto UDP de los anuncios

/// Cuánto espera el servidor a que la persona acepte un envío, como pide el #9.
const ESPERA: Duration = Duration::from_secs(60);

/// Tamaño del archivo de la demostración: Suficiente para que se vea avanzar la barra.
const TAM_DEMO: usize = 24 * 1024 * 1024;

/// Nombre del archivo que manda el emisor de la demostración.
const ARCHIVO_DEMO: &str = "informe-demostracion.pdf";

/// IP que se muestra en la solicitud de la demostración.
const IP_DEMO: &str = "192.168.1.57 (simulado)";

/// Cómo altera el paquete el atacante de la demostración.
// Clone y Copy: Es tan chico que se copia como un número, PartialEq y Eq: Se compara con ==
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
    Simular(Escenario), // La demostración: Armar un envío alterado así
    Registro { aprobar: bool }, // La respuesta de la persona al registro pendiente
    Responder(bool), // La respuesta de la persona al «¿Aceptar envío?»
    Emparejamiento { aprobar: bool }, // La persona dijo si el código coincide
    Encender { direccion: String, anuncio: Option<String> }, // Enciende el servidor, con nombre, también se anuncia
    Apagar, // Apaga el servidor y deja de anunciarse
    Red(AvisoServidor), // Algo que contó el servidor (lo trae el hilo puente)
    Procesar { ruta: PathBuf, acuse: Sender<Acuse> }, // El servidor entrega un paquete y espera el acuse
    Quitar { huella: String }, // Quitar a un emisor de la lista de confianza (desde Llaves)
}

/// Lo que el hilo del receptor le cuenta a la ventana.
pub enum Aviso {
    Listo, // Ya está esperando órdenes
    Servidor(Option<String>), // Dónde escucha el servidor, o None si está apagado
    RegistroPendiente { huella: String }, // Un emisor quiere registrarse, la huella la declara él
    Solicitud { ip: String, huella_emisor: String, tamano: u64 }, // Alguien quiere enviar, nada de esto está verificado
    Avance(Avance), // Un paso de procesar o el avance en bytes
    Terminado { acuse: Acuse, ruta: Option<PathBuf> }, // Terminó: El acuse firmado y dónde quedó el archivo
    Error(String), // Algo falló fuera de las validaciones (llaves, disco, la demo)
    Codigo { ip: String, huella: String, codigo: String }, // Un emisor se empareja: Este es el código a dictarle
    ConfirmarCodigo { ip: String, huella: String, codigo: String }, // Ya lo tecleó: La persona confirma o rechaza
    Emparejado { huella: String }, // Su llave quedó aprobada
    Confianza(Vec<Confiable>), // La lista de emisores aprobados cambió (o se acaba de cargar)
}

/// El lado de la ventana: Por aquí manda órdenes y recoge avisos.
pub struct Receptor {
    ordenes: Sender<Orden>, // Extremo para mandar órdenes al hilo
    avisos: Receiver<Aviso>, // Extremo para recibir avisos del hilo
}

impl Receptor {
    /// Crea el hilo del receptor con las llaves de este equipo (las mismas que muestra Llaves).
    /// `ventana` sirve para pedir que se redibuje al llegar un aviso.
    pub fn iniciar(identidad: Identidad, dir_datos: PathBuf, dir_recibidos: PathBuf, ventana: egui::Context) -> Self {
        let (tx_orden, rx_orden) = mpsc::channel(); // Canal de la ventana hacia el hilo
        let (tx_aviso, rx_aviso) = mpsc::channel(); // Canal del hilo hacia la ventana
        let yo = tx_orden.clone(); // El hilo guarda una copia para dársela al servidor
        // move: El hilo se lleva sus propias copias de todo lo que usa
        thread::spawn(move || trabajar(identidad, dir_datos, dir_recibidos, yo, rx_orden, tx_aviso, ventana));
        Self { ordenes: tx_orden, avisos: rx_aviso }
    }

    /// Manda una orden al hilo. Si el hilo ya terminó, la orden se pierde sin tronar.
    pub fn ordenar(&self, orden: Orden) {
        let _ = self.ordenes.send(orden);
    }

    /// Todos los avisos que llegaron desde la última vez, sin esperar.
    // try_iter no se detiene: Si no hay avisos, regresa una lista vacía y la ventana sigue dibujando
    pub fn avisos(&self) -> Vec<Aviso> {
        self.avisos.try_iter().collect()
    }
}

/// Las dos carpetas de la app: Datos (archivos de la demo) y recibidos.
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
    dir_datos: PathBuf, // Donde viven las llaves del emisor de la demo y sus archivos
    avisos: Sender<Aviso>, // Para contarle cosas a la ventana
    ventana: egui::Context, // Para pedirle que se redibuje
    demo: Option<Identidad>, // Las llaves del emisor de la demo, se cargan la primera vez
    registro: Option<(String, RsaPublicKey)>, // Huella y llave del emisor que espera aprobación
    escenario_en_espera: Option<Escenario>, // La demo que espera a que se resuelva el registro
    envio: Option<PathBuf>, // El paquete de la demo que espera el «¿Aceptar envío?»
    yo: Sender<Orden>, // Copia del canal de órdenes, para el servidor y su hilo puente
    servidor: Option<(Servidor, Arc<AtomicBool>)>, // El servidor encendido y la bandera que detiene el anuncio
    respuesta: Option<Sender<bool>>, // Por aquí se contesta el «¿Aceptar envío?» de un envío por la red
    rechazado: bool, // La persona rechazó un envío por la red: El error que avisa el servidor ya se sabe
    emparejamiento: Option<(String, String, RsaPublicKey, Sender<bool>)>, // IP, huella, llave y por dónde contestar al servidor
    confianza: Vec<Confiable>, // Los emisores aprobados, en el orden en que se aprobaron
}

// El cuerpo del hilo: Atiende órdenes hasta que se cierre la ventana.
// Como el hilo guarda una copia de su propio canal (yo), el for no termina solo: Se acaba con la app
#[allow(clippy::too_many_arguments)] // Son 7: Los datos del hilo, sus dos canales y la ventana
fn trabajar(
    identidad: Identidad,
    dir_datos: PathBuf,
    dir_recibidos: PathBuf,
    yo: Sender<Orden>,
    ordenes: Receiver<Orden>,
    avisos: Sender<Aviso>,
    ventana: egui::Context,
) {
    // La lista de confianza guardada: Cada llave vuelve a quedar aprobada en el contexto
    let (lista, error) = match confianza::cargar(&dir_datos.join(confianza::ARCHIVO)) {
        Ok(lista) => (lista, None),
        Err(e) => (Vec::new(), Some(e)), // Dañada: Se empieza vacía y se avisa (no se sobrescribe hasta aprobar a alguien)
    };
    // filter_map: Por cada entrada da Some((huella, llave)) o None, y se queda solo con los Some
    let emisores: HashMap<String, RsaPublicKey> = lista.iter().filter_map(|c| Some((c.huella.clone(), c.publica()?))).collect();
    let ctx = ContextoReceptor {
        identidad,
        emisores,
        vistos: HashSet::new(),
        modo_defensa: true, // Encendido por defecto: Es lo seguro fuera de la demostración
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
    hilo.avisar(Aviso::Confianza(hilo.confianza.clone())); // Para que Llaves la muestre desde el inicio

    // for sobre un Receiver espera cada orden, termina cuando la ventana se cierra y suelta su Sender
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
            Orden::Emparejamiento { aprobar } => self.resolver_emparejamiento(aprobar),
            Orden::Encender { direccion, anuncio } => self.encender(&direccion, anuncio),
            Orden::Apagar => self.apagar(),
            Orden::Red(aviso) => self.de_la_red(aviso),
            Orden::Procesar { ruta, acuse } => {
                let _ = acuse.send(self.procesar(&ruta)); // El servidor espera esta respuesta para contestarle al emisor
            }
            Orden::Quitar { huella } => self.quitar_confianza(&huella),
        }
    }

    // Enciende el servidor en `direccion` y, si trae nombre, anuncia este equipo en la red
    fn encender(&mut self, direccion: &str, anuncio: Option<String>) {
        if self.servidor.is_some() {
            return; // Ya está encendido
        }
        let huella = rsa_llaves::huella(&self.ctx.identidad.publica);
        let pem = match rsa_llaves::publica_a_pem(&self.ctx.identidad.publica) {
            Ok(pem) => pem,
            Err(e) => return self.avisar(Aviso::Error(format!("no se pudo preparar la llave pública: {e}"))),
        };
        // Hilo puente: Lo que avisa el servidor entra a este hilo como una orden más, en orden
        let (tx_red, rx_red) = mpsc::channel();
        let yo = self.yo.clone();
        thread::spawn(move || {
            for aviso in rx_red {
                if yo.send(Orden::Red(aviso)).is_err() {
                    break; // El hilo del receptor ya no existe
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
        let escucha = servidor.direccion(); // Ej. "0.0.0.0:7878", con el puerto 0 dice cuál eligió el sistema
        let parar = Arc::new(AtomicBool::new(false));
        if let Some(nombre) = anuncio {
            // rsplit(':') corta desde la derecha: Lo primero que sale es el puerto
            let puerto = escucha.as_deref().and_then(|d| d.rsplit(':').next()).and_then(|p| p.parse().ok()).unwrap_or(0);
            let anuncio = Anuncio { app: descubrimiento::APP.to_string(), nombre, puerto, huella };
            let destino = SocketAddr::from(([255, 255, 255, 255], PUERTO_DESCUBRIMIENTO)); // Broadcast: Toda la red local
            if let Err(e) = descubrimiento::anunciar(anuncio, destino, Arc::clone(&parar)) {
                self.avisar(Aviso::Error(format!("el servidor está encendido, pero no se pudo anunciar en la red: {e}")));
            }
        }
        self.servidor = Some((servidor, parar));
        self.avisar(Aviso::Servidor(escucha));
    }

    // Apaga el servidor y detiene el anuncio
    fn apagar(&mut self) {
        if let Some((servidor, parar)) = self.servidor.take() {
            parar.store(true, Ordering::Relaxed); // El hilo del anuncio lo ve en su siguiente vuelta y termina
            let puerto = servidor.direccion().and_then(|d| d.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()));
            servidor.detener();
            // Al apagar, tiny_http se conecta a sí mismo para despertar a su hilo que espera conexiones,
            // pero en Windows no se puede conectar a 0.0.0.0 y el puerto se queda ocupado. Lo despertamos
            // nosotros por 127.0.0.1: ve que debe cerrar y suelta el puerto
            if let Some(puerto) = puerto {
                let _ = TcpStream::connect(("127.0.0.1", puerto));
            }
        }
        self.avisar(Aviso::Servidor(None));
    }

    // Lo que avisa el servidor se traduce a los mismos avisos que usa la demo
    fn de_la_red(&mut self, aviso: AvisoServidor) {
        match aviso {
            AvisoServidor::Solicitud { ip, huella_emisor, tamano, responder } => {
                self.respuesta = Some(responder); // Se contesta cuando la persona elija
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
            // La huella se calcula aquí, a partir de la llave que mandó el emisor, no se cree la que él diga
            AvisoServidor::Emparejando { ip, pem_emisor, codigo } => match leer_llave(&pem_emisor) {
                Ok((huella, _)) => self.avisar(Aviso::Codigo { ip, huella, codigo }),
                Err(e) => self.avisar(Aviso::Error(e)),
            },
            // Si la llave no se puede leer, `responder` se suelta sin contestar y el servidor rechaza
            AvisoServidor::ConfirmarEmparejamiento { ip, pem_emisor, codigo, responder } => match leer_llave(&pem_emisor) {
                Ok((huella, publica)) => {
                    self.emparejamiento = Some((ip.clone(), huella.clone(), publica, responder));
                    self.avisar(Aviso::ConfirmarCodigo { ip, huella, codigo });
                }
                Err(e) => self.avisar(Aviso::Error(e)),
            },
            AvisoServidor::Error(motivo) => {
                self.emparejamiento = None; // Si se esperaba una confirmación, el servidor ya la dio por perdida
                self.respuesta = None; // Si había una solicitud esperando, el servidor ya la rechazó
                // Si la persona acaba de rechazar, el aviso "envío rechazado por la persona" no es un error
                if !std::mem::take(&mut self.rechazado) {
                    self.avisar(Aviso::Error(motivo));
                }
            }
        }
    }

    // La persona dijo si el código coincide. La llave se aprueba solo si el servidor todavía estaba esperando:
    // send falla cuando ya se le acabó el tiempo, y entonces el emisor cree que no se emparejó
    fn resolver_emparejamiento(&mut self, aprobar: bool) {
        let Some((ip, huella, publica, responder)) = self.emparejamiento.take() else {
            return self.avisar(Aviso::Error("el emparejamiento venció, hay que empezar de nuevo".to_string()));
        };
        if !aprobar {
            self.rechazado = true; // El error que mandará el servidor es por este «no»: Ya se sabe
            let _ = responder.send(false);
            return;
        }
        if responder.send(true).is_err() {
            return self.avisar(Aviso::Error("el emparejamiento venció, hay que empezar de nuevo".to_string()));
        }
        self.aprobar(huella.clone(), publica, format!("Emparejado desde {ip}")); // Igual que al aprobar un registro
        self.avisar(Aviso::Emparejado { huella });
    }

    // Aprueba a un emisor: Entra al contexto (lo usa el paso B) y a la lista guardada en disco
    fn aprobar(&mut self, huella: String, publica: RsaPublicKey, origen: String) {
        // Sin PEM no se puede guardar, pero sí queda aprobado mientras la app siga abierta
        if let Ok(pem) = rsa_llaves::publica_a_pem(&publica) {
            let nuevo = Confiable { huella: huella.clone(), pem, origen, aprobado: confianza::ahora_legible() };
            confianza::agregar(&mut self.confianza, nuevo);
        }
        self.ctx.emisores.insert(huella, publica);
        self.guardar_confianza();
    }

    // Quita a un emisor: Deja de estar aprobado desde este momento
    fn quitar_confianza(&mut self, huella: &str) {
        self.ctx.emisores.remove(huella);
        if confianza::quitar(&mut self.confianza, huella) {
            self.guardar_confianza();
        }
    }

    // Escribe la lista en disco y le avisa a la ventana cómo quedó
    fn guardar_confianza(&mut self) {
        if let Err(e) = confianza::guardar(&self.dir_datos.join(confianza::ARCHIVO), &self.confianza) {
            self.avisar(Aviso::Error(format!("no se pudo guardar la lista de confianza: {e}")));
        }
        self.avisar(Aviso::Confianza(self.confianza.clone()));
    }

    // La demo: Si el emisor no está aprobado, primero pide registrarse, si no, arma el envío
    fn simular(&mut self, escenario: Escenario) {
        let publica = match self.llaves_demo() {
            Ok(identidad) => identidad.publica.clone(),
            Err(e) => return self.avisar(Aviso::Error(e)),
        };
        let huella = rsa_llaves::huella(&publica);
        if !self.ctx.emisores.contains_key(&huella) {
            // Como el POST /registro del contrato: La persona decide si confía en esa llave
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
                // Si hay una demo esperando, el registro era del emisor de la demostración
                let origen = if self.escenario_en_espera.is_some() { "Emisor de la demostración" } else { "Registro aprobado" };
                self.aprobar(huella, publica, origen.to_string());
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

    // Respuesta al «¿Aceptar envío?». Si el envío llegó por la red, la respuesta va al servidor
    // (que recibe los bloques y entrega el paquete con Orden::Procesar). Si es de la demo,
    // aceptado se procesa y rechazado se borra sin abrirlo
    fn responder(&mut self, aceptar: bool) {
        if let Some(respuesta) = self.respuesta.take() {
            self.rechazado = !aceptar;
            let _ = respuesta.send(aceptar);
            return;
        }
        let Some(ruta) = self.envio.take() else { return }; // let else: Si no hay envío esperando, no hay nada que hacer
        if !aceptar {
            let _ = fs::remove_file(&ruta);
            return;
        }
        self.procesar(&ruta);
    }

    // Corre las validaciones, le cuenta a la ventana cada paso y regresa el acuse
    fn procesar(&mut self, ruta: &Path) -> Acuse {
        // Copias para la closure de avisos, así no choca con el préstamo de self.ctx
        let avisos = self.avisos.clone();
        let ventana = self.ventana.clone();
        let mut reenviar = |avance: Avance| {
            let _ = avisos.send(Aviso::Avance(avance));
            ventana.request_repaint();
        };
        match receptor_flujo::procesar(ruta, &mut self.ctx, Utc::now(), &mut reenviar) {
            Ok(resultado) => {
                let acuse = resultado.acuse.clone(); // Una copia para la ventana y otra para el emisor
                self.avisar(Aviso::Terminado { acuse: resultado.acuse, ruta: resultado.ruta_guardada });
                acuse
            }
            Err(e) => {
                self.avisar(Aviso::Error(format!("no se pudo firmar el acuse: {e}")));
                acuse_sin_firma(&format!("no se pudo firmar el acuse: {e}"))
            }
        }
    }

    // Las llaves del emisor de la demo, generadas la primera vez y guardadas para las siguientes
    fn llaves_demo(&mut self) -> Result<&Identidad, String> {
        if self.demo.is_none() {
            let identidad = Identidad::cargar_o_generar(&self.dir_datos.join("emisor-demo"))
                .map_err(|e| format!("no se pudieron crear las llaves del emisor de la demo: {e}"))?;
            self.demo = Some(identidad);
        }
        // as_ref convierte &Option<Identidad> en Option<&Identidad>, ok_or lo vuelve Result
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

/// El Manejador que le pide el servidor de Santos: No valida nada él mismo, le pasa cada
/// paquete al hilo del receptor, que es el único dueño de las llaves y de lo ya visto.
struct Puente {
    ordenes: Sender<Orden>, // Canal hacia el hilo del receptor
    pem: String, // La llave pública de este equipo, para GET /llave-publica
    huella: String, // Su huella
}

// Manejador es un trait (como una interfaz de Java o C#): Aquí se cumplen sus dos métodos
impl Manejador for Puente {
    fn llave_publica(&self) -> (String, String) {
        (self.pem.clone(), self.huella.clone())
    }

    // Lo llama el servidor desde su hilo, con el paquete ya guardado en disco. Espera aquí el acuse
    fn procesar(&self, cuerpo: &Path) -> Acuse {
        let (tx, rx) = mpsc::channel(); // Canal de un solo uso para la respuesta
        let _ = self.ordenes.send(Orden::Procesar { ruta: cuerpo.to_path_buf(), acuse: tx });
        rx.recv().unwrap_or_else(|_| acuse_sin_firma("el receptor se cerró antes de terminar")) // recv espera hasta que llegue
    }
}

/// Acuse de rechazo sin firma, para cuando no se pudo firmar. El emisor no lo podrá verificar,
/// así que lo tratará como una respuesta no confiable.
fn acuse_sin_firma(motivo: &str) -> Acuse {
    Acuse {
        id: String::new(),
        sha512_paquete: String::new(),
        ok: false,
        paso_fallido: Some("Acuse".to_string()),
        eventos: vec![Evento::fallo("Acuse", motivo)],
        firma: String::new(), // Vacía: `verificar` va a fallar del lado del emisor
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
            password[0] ^= 1; // ^ es XOR: Invierte un solo bit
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
            // El atacante tapa su cambio: Recalcula el SHA-512 del prefijo y los bloques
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

// Convierte el PEM que llegó por la red en (huella, llave pública)
fn leer_llave(pem: &str) -> Result<(String, RsaPublicKey), String> {
    let publica = rsa_llaves::publica_desde_pem(pem).map_err(|e| format!("llegó una llave que no se puede leer: {e}"))?;
    Ok((rsa_llaves::huella(&publica), publica))
}

#[cfg(test)] // Las pruebas solo se compilan al correr cargo test
#[path = "../pruebas/interfaz_receptor.rs"] // Viven en src/pruebas, como las del receptor
mod pruebas;
