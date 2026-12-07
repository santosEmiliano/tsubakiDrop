//! Cliente HTTP del emisor, con proxy opcional para Burp.

use crate::acuse::Acuse; // La respuesta del receptor
use crate::error::ErrorCanal; // El tipo de error de error.rs
use crate::red::emparejamiento; // El compromiso y el código de 6 dígitos
use base64::{engine::general_purpose::STANDARD, Engine}; // Base64 estándar; Engine da encode y decode
use rand::{rngs::OsRng, RngCore}; // Números al azar del sistema operativo
use crate::red::servidor::MAX_PAQUETE; // Lo más grande que acepta el receptor en un envío
use crate::red::PUERTO_SERVIDOR; // El puerto 7878, el que se usa si el destino no trae uno
use serde::Deserialize; // Para convertir el JSON que llega en un struct
use std::fs::File; // Un archivo abierto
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

// Lo más grande que se acepta como acuse: uno normal mide unos pocos KiB (unas diez líneas de bitácora)
const MAX_ACUSE: u64 = 64 * 1024;

// Cada cuántos bytes enviados se avisa del avance: 1 MiB, como el servidor al recibir
const PASO_AVANCE: u64 = 1024 * 1024;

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

// Un paquete vacío o más grande de lo que acepta el receptor no vale la pena mandarlo. Se avisa antes de
// empezar: si el receptor lo rechaza con el archivo a medias, el emisor vería un error de conexión confuso
fn comprobar_tamano(tamano: u64) -> Result<(), ErrorCanal> {
    if tamano == 0 {
        return Err(ErrorCanal::Formato("el paquete a enviar está vacío".to_string()));
    }
    if tamano > MAX_PAQUETE {
        return Err(ErrorCanal::Formato("el paquete a enviar es más grande de lo que acepta el receptor".to_string()));
    }
    Ok(())
}

// Lo que quiere decir cada código de error del receptor, en palabras de una persona
fn motivo_del_codigo(codigo: u16) -> String {
    match codigo {
        400 => "el receptor no pudo leer el envío (400)".to_string(),
        403 => "el receptor rechazó el envío (403): la persona dijo que no o no contestó a tiempo".to_string(),
        413 => "el envío es más grande de lo que acepta el receptor (413)".to_string(),
        503 => "el receptor no tiene interfaz para atender el envío (503)".to_string(),
        507 => "el receptor no tiene espacio en disco para el envío (507)".to_string(),
        otro => format!("el receptor respondió con el código {otro}"),
    }
}

// Lee el cuerpo de una respuesta sin pasar de `maximo` bytes
// take corta la lectura: un receptor malicioso no puede llenarnos la memoria con una respuesta enorme
fn leer_limitado(respuesta: ureq::Response, maximo: u64) -> Result<Vec<u8>, ErrorCanal> {
    let mut cuerpo = Vec::new();
    respuesta
        .into_reader()
        .take(maximo + 1) // Uno de más, para notar si había más de lo permitido
        .read_to_end(&mut cuerpo)
        .map_err(|e| ErrorCanal::Red(format!("se cortó la respuesta del receptor: {e}")))?;
    if cuerpo.len() as u64 > maximo {
        return Err(ErrorCanal::Formato("la respuesta del receptor es demasiado grande".to_string()));
    }
    Ok(cuerpo)
}

// Lee el acuse del cuerpo de la respuesta
fn leer_acuse(respuesta: ureq::Response) -> Result<Acuse, ErrorCanal> {
    let cuerpo = leer_limitado(respuesta, MAX_ACUSE)?;
    serde_json::from_slice(&cuerpo).map_err(|_| ErrorCanal::Formato("el receptor no respondió con un acuse".to_string()))
}

// Los errores del emparejamiento, en palabras de una persona
fn error_de_emparejamiento(error: ureq::Error) -> ErrorCanal {
    match error {
        ureq::Error::Status(403, _) => ErrorCanal::Red(
            "el receptor no confirmó el emparejamiento (403): la persona dijo que no, no contestó o algo no coincidió".to_string(),
        ),
        ureq::Error::Status(404 | 409, _) => {
            ErrorCanal::Red("el emparejamiento venció o fue reemplazado: hay que empezar de nuevo".to_string())
        }
        otro => error_de_red(otro),
    }
}

// Un lector que envuelve al archivo y va avisando cuántos bytes se han leído (y por tanto enviado)
// El 'a es el "tiempo de vida": avisar es un préstamo que debe durar lo que dure este lector
struct LectorConAvance<'a> {
    archivo: File,
    hechos: u64,
    total: u64,
    ultimo_aviso: u64,
    avisar: &'a mut dyn FnMut(u64, u64),
}

// "LectorConAvance cumple Read": ureq lo usa como si fuera el archivo, y cada lectura pasa por aquí
impl Read for LectorConAvance<'_> {
    fn read(&mut self, destino: &mut [u8]) -> io::Result<usize> {
        let leidos = self.archivo.read(destino)?;
        self.hechos += leidos as u64;
        // Se avisa cada MiB y al final, para no inundar a quien escucha con un aviso por cada pedacito
        if self.hechos - self.ultimo_aviso >= PASO_AVANCE || (leidos > 0 && self.hechos == self.total) {
            self.ultimo_aviso = self.hechos;
            (self.avisar)(self.hechos, self.total);
        }
        Ok(leidos)
    }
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

// Lo que contesta POST /emparejar/inicio
#[derive(Deserialize)]
struct RespuestaInicio {
    sesion: String,
    pem: String,
    nonce: String, // 32 bytes en base64
}

/// Un emparejamiento a medias: falta que la persona teclee el código y confirmar.
// El código es privado a propósito: la pantalla del emisor no puede mostrarlo, solo comparar lo que se teclea
// con él. Así la persona está obligada a mirar la pantalla del receptor
pub struct EmparejamientoPendiente {
    /// La llave del receptor que quedó emparejada. Los envíos deben cifrarse con ESTA, no con otra pedida después
    pub pem_receptor: String,
    sesion: String,
    codigo: String,
    texto: Vec<u8>,
}

impl EmparejamientoPendiente {
    /// ¿Lo que tecleó la persona es el código que muestra el receptor? Se ignoran los espacios ("318 963")
    pub fn codigo_coincide(&self, tecleado: &str) -> bool {
        let limpio: String = tecleado.chars().filter(|c| !c.is_whitespace()).collect();
        limpio == self.codigo
    }

    /// Los bytes que el emisor firma con su llave privada para confirmar (con rsa_llaves::firmar_pss).
    pub fn texto_a_firmar(&self) -> &[u8] {
        &self.texto
    }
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

        let cuerpo = leer_limitado(respuesta, MAX_RESPUESTA_LLAVE)?;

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

    /// Pasos 1 y 2 del emparejamiento: intercambia las llaves y los números al azar.
    /// Al volver, el receptor ya está mostrando su código de 6 dígitos.
    pub fn iniciar_emparejamiento(&self, destino: &str, mi_pem: &str) -> Result<EmparejamientoPendiente, ErrorCanal> {
        let url_inicio = url(destino, "/emparejar/inicio")?;
        let url_revelar = url(destino, "/emparejar/revelar")?;

        // Nuestro número al azar: primero se manda solo su hash (compromiso) y después el número
        let mut nonce = [0u8; 32];
        OsRng.fill_bytes(&mut nonce);
        let inicio = serde_json::json!({ "pem": mi_pem, "compromiso": hex::encode(emparejamiento::compromiso(&nonce)) });
        let respuesta = self.agente.post(&url_inicio).send_string(&inicio.to_string()).map_err(error_de_emparejamiento)?;
        exigir_codigo(&respuesta, 200)?;

        let cuerpo = leer_limitado(respuesta, MAX_RESPUESTA_LLAVE)?;
        let invalida = || ErrorCanal::Formato("el receptor contestó mal al emparejamiento".to_string()); // Un closure
        let datos: RespuestaInicio = serde_json::from_slice(&cuerpo).map_err(|_| invalida())?;
        if !datos.pem.starts_with("-----BEGIN PUBLIC KEY-----") {
            return Err(invalida());
        }
        // ok_or_else convierte un Option en Result: si es None, usa el error de invalida
        let nonce_receptor = STANDARD
            .decode(&datos.nonce)
            .ok()
            .and_then(|v| <[u8; 32]>::try_from(v).ok())
            .ok_or_else(invalida)?;

        // Solo ahora, con el número del receptor en la mano, se revela el nuestro
        let revelar = serde_json::json!({ "sesion": datos.sesion, "nonce": STANDARD.encode(nonce) });
        let respuesta = self.agente.post(&url_revelar).send_string(&revelar.to_string()).map_err(error_de_emparejamiento)?;
        exigir_codigo(&respuesta, 200)?;

        Ok(EmparejamientoPendiente {
            codigo: emparejamiento::codigo(mi_pem, &datos.pem, &nonce, &nonce_receptor),
            texto: emparejamiento::texto_a_firmar(mi_pem, &datos.pem, &nonce, &nonce_receptor),
            sesion: datos.sesion,
            pem_receptor: datos.pem,
        })
    }

    /// Paso 3: tras teclear el código correcto, manda la firma y espera a que la persona del receptor confirme.
    pub fn confirmar_emparejamiento(
        &self,
        destino: &str,
        pendiente: &EmparejamientoPendiente,
        firma: &[u8],
    ) -> Result<(), ErrorCanal> {
        let url = url(destino, "/emparejar/confirmar")?;
        let cuerpo = serde_json::json!({ "sesion": pendiente.sesion, "firma": STANDARD.encode(firma) });
        let respuesta = self.agente.post(&url).send_string(&cuerpo.to_string()).map_err(error_de_emparejamiento)?;
        exigir_codigo(&respuesta, 200)
    }

    // POST /mensaje: manda el paquete leyéndolo del disco y devuelve el acuse
    // Un acuse con fallo (400) también es Ok: es la respuesta firmada del receptor diciendo qué paso falló.
    // Los demás rechazos (403, 413, 507...) son Err. Comprobar la firma del acuse le toca a acuse::verificar
    pub fn enviar(&self, destino: &str, cuerpo: &Path) -> Result<Acuse, ErrorCanal> {
        self.enviar_con_avance(destino, cuerpo, &mut |_, _| {}) // |_, _| {} es un closure que no hace nada
    }

    /// Igual que `enviar`, pero llama a `avisar(hechos, total)` cada MiB y al terminar, para mostrar el avance.
    // &mut dyn FnMut(u64, u64): "cualquier función o closure que reciba dos números y pueda cambiar cosas"
    pub fn enviar_con_avance(
        &self,
        destino: &str,
        cuerpo: &Path,
        avisar: &mut dyn FnMut(u64, u64),
    ) -> Result<Acuse, ErrorCanal> {
        let url = url(destino, "/mensaje")?; // Valida el destino antes de tocar la red o el archivo
        let archivo = File::open(cuerpo)?; // El ? convierte el error de archivo en ErrorCanal::Io
        let total = archivo.metadata()?.len(); // Tamaño del paquete, sin leerlo
        comprobar_tamano(total)?;

        // El Content-Length se pone a mano: así el cuerpo sale tal cual desde el disco, sin cargarlo en memoria
        // y sin mandarlo "por partes", que el receptor rechazaría
        let lector = LectorConAvance { archivo, hechos: 0, total, ultimo_aviso: 0, avisar };
        let resultado = self
            .agente
            .post(&url)
            .set("Content-Type", "application/octet-stream")
            .set("Content-Length", &total.to_string())
            .send(lector);

        match resultado {
            Ok(respuesta) => {
                exigir_codigo(&respuesta, 200)?; // Lo demás (una redirección, por ejemplo) es error
                leer_acuse(respuesta)
            }
            // Un 400 puede ser un acuse con el paso que falló, o un rechazo del servidor sin acuse (cuerpo vacío)
            Err(ureq::Error::Status(400, respuesta)) => {
                leer_acuse(respuesta).map_err(|_| ErrorCanal::Red(motivo_del_codigo(400)))
            }
            Err(ureq::Error::Status(codigo, _)) => Err(ErrorCanal::Red(motivo_del_codigo(codigo))),
            Err(otro) => Err(error_de_red(otro)),
        }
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

    // ---- enviar ----

    use crate::evento::Evento;

    // Un archivo temporal que se borra solo al terminar la prueba, como el Temporal del servidor
    struct ArchivoDePrueba(std::path::PathBuf);
    impl ArchivoDePrueba {
        fn con(bytes: &[u8]) -> Self {
            let ruta = std::env::temp_dir().join(format!("tsubakidrop-cliente-{}.bin", uuid::Uuid::new_v4()));
            std::fs::write(&ruta, bytes).unwrap();
            Self(ruta)
        }
    }
    impl Drop for ArchivoDePrueba {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    // Un paquete que el servidor acepta como válido de forma: [u32 largo][encabezado][relleno]
    // El encabezado es "{}", que no es un encabezado de verdad pero al servidor le basta para preguntar
    fn paquete_minimo(relleno: usize) -> Vec<u8> {
        let mut bytes = 2u32.to_be_bytes().to_vec();
        bytes.extend(b"{}");
        bytes.extend((0..relleno).map(|i| (i % 251) as u8)); // Relleno que no es todo ceros, para notar si algo se corre
        bytes
    }

    // Manejador de mentira que guarda lo que recibe y devuelve un acuse que dice `ok`
    struct Receptor {
        ok: bool,
        visto: std::sync::Mutex<Vec<Vec<u8>>>,
    }
    impl Receptor {
        fn nuevo(ok: bool) -> Arc<Self> {
            Arc::new(Self { ok, visto: Default::default() })
        }
    }
    impl Manejador for Receptor {
        fn llave_publica(&self) -> (String, String) {
            (PEM_OK.into(), "AAAA BBBB".into())
        }
        fn procesar(&self, cuerpo: &Path) -> Acuse {
            self.visto.lock().unwrap().push(std::fs::read(cuerpo).unwrap());
            Acuse {
                id: "id-de-prueba".into(),
                sha512_paquete: "hash".into(),
                ok: self.ok,
                paso_fallido: if self.ok { None } else { Some("9 Blake2".into()) },
                eventos: vec![Evento::ok("A Anti-repetición", "bien")],
                firma: "firma".into(),
            }
        }
    }

    // Servidor real con el manejador que se le pase, y una "interfaz" que contesta `decision` a la primera Solicitud
    fn servidor_que_responde(manejador: Arc<dyn Manejador>, decision: bool) -> (Servidor, String) {
        let (tx, rx) = channel();
        let servidor = Servidor::iniciar("127.0.0.1:0", manejador, tx, Duration::from_secs(5)).unwrap();
        let direccion = servidor.direccion().unwrap();
        thread::spawn(move || {
            if let Ok(AvisoServidor::Solicitud { responder, .. }) = rx.recv() {
                let _ = responder.send(decision);
            }
        });
        (servidor, direccion)
    }

    #[test]
    // De punta a punta contra el servidor real: el receptor recibe el archivo idéntico y el acuse llega completo
    fn un_envio_llega_igual_y_devuelve_el_acuse() {
        let receptor = Receptor::nuevo(true);
        let (servidor, direccion) = servidor_que_responde(receptor.clone(), true);
        let bytes = paquete_minimo(300_000);
        let archivo = ArchivoDePrueba::con(&bytes);

        let acuse = Cliente::nuevo(None).unwrap().enviar(&direccion, &archivo.0).unwrap();
        assert!(acuse.ok);
        assert_eq!(acuse.id, "id-de-prueba");
        assert_eq!(acuse.eventos, vec![Evento::ok("A Anti-repetición", "bien")]);
        assert_eq!(receptor.visto.lock().unwrap().as_slice(), [bytes]); // Los mismos bytes, una sola vez
        servidor.detener();
    }

    #[test]
    // Un acuse con fallo (400) no es un error del cliente: llega como Ok con ok = false y el paso que falló
    fn un_acuse_con_fallo_llega_como_resultado() {
        let (servidor, direccion) = servidor_que_responde(Receptor::nuevo(false), true);
        let archivo = ArchivoDePrueba::con(&paquete_minimo(1000));
        let acuse = Cliente::nuevo(None).unwrap().enviar(&direccion, &archivo.0).unwrap();
        assert!(!acuse.ok);
        assert_eq!(acuse.paso_fallido.as_deref(), Some("9 Blake2"));
        servidor.detener();
    }

    #[test]
    // Si la persona rechaza, el emisor recibe un error claro con el 403 y no un corte de conexión
    fn un_envio_rechazado_da_error_claro() {
        let receptor = Receptor::nuevo(true);
        let (servidor, direccion) = servidor_que_responde(receptor.clone(), false);
        let archivo = ArchivoDePrueba::con(&paquete_minimo(50 * 1024 * 1024)); // 50 MiB: el servidor responde sin leerlos
        let r = Cliente::nuevo(None).unwrap().enviar(&direccion, &archivo.0);
        match r {
            Err(ErrorCanal::Red(m)) => assert!(m.contains("403") && m.contains("rechaz"), "mensaje: {m}"),
            otra => panic!("se esperaba error de red, llegó {otra:?}"),
        }
        assert!(receptor.visto.lock().unwrap().is_empty()); // El manejador nunca vio nada
        servidor.detener();
    }

    #[test]
    // Cada código de error del receptor tiene su mensaje; un 400 sin acuse también es error
    fn los_codigos_de_error_tienen_mensaje() {
        for (codigo, texto, palabra) in [
            (400, "Bad Request", "400"),
            (413, "Payload Too Large", "más grande"),
            (503, "Service Unavailable", "503"),
            (507, "Insufficient Storage", "espacio"),
            (418, "Teapot", "418"),
        ] {
            let (direccion, hilo) = servidor_falso(
                format!("HTTP/1.1 {codigo} {texto}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes(),
            );
            let archivo = ArchivoDePrueba::con(&paquete_minimo(100));
            match Cliente::nuevo(None).unwrap().enviar(&direccion, &archivo.0) {
                Err(ErrorCanal::Red(m)) => assert!(m.contains(palabra), "código {codigo}, mensaje: {m}"),
                otra => panic!("con {codigo} se esperaba error de red, llegó {otra:?}"),
            }
            hilo.join().unwrap();
        }
    }

    #[test]
    // Un código de éxito que no es 200 (204, 302...) no es un acuse: error de red con el código, no de formato
    fn un_exito_que_no_es_200_es_error() {
        for (codigo, texto) in [(204, "No Content"), (302, "Found")] {
            let (direccion, hilo) = servidor_falso(
                format!("HTTP/1.1 {codigo} {texto}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes(),
            );
            let archivo = ArchivoDePrueba::con(&paquete_minimo(100));
            match Cliente::nuevo(None).unwrap().enviar(&direccion, &archivo.0) {
                Err(ErrorCanal::Red(m)) => assert!(m.contains(&codigo.to_string()), "código {codigo}, mensaje: {m}"),
                otra => panic!("con {codigo} se esperaba error de red, llegó {otra:?}"),
            }
            hilo.join().unwrap();
        }
    }

    #[test]
    // Un 200 cuyo cuerpo no es un acuse, o es enorme, se rechaza como formato inválido
    fn un_acuse_ilegible_o_enorme_se_rechaza() {
        for cuerpo in ["hola".to_string(), "x".repeat(70 * 1024)] {
            let (direccion, hilo) = servidor_falso(http_200(&cuerpo));
            let archivo = ArchivoDePrueba::con(&paquete_minimo(100));
            let r = Cliente::nuevo(None).unwrap().enviar(&direccion, &archivo.0);
            assert!(matches!(r, Err(ErrorCanal::Formato(_))), "cuerpo de {} bytes", cuerpo.len());
            let _ = hilo.join();
        }
    }

    #[test]
    // Un receptor que contesta con un acuse gigante no consigue que se lea completo: el cliente corta en 64 KiB
    fn un_acuse_gigante_no_se_lee_completo() {
        let escucha = TcpListener::bind("127.0.0.1:0").unwrap();
        let direccion = escucha.local_addr().unwrap().to_string();
        let servidor = thread::spawn(move || {
            let (mut conexion, _) = escucha.accept().unwrap();
            let mut lector = BufReader::new(conexion.try_clone().unwrap());
            let mut largo = 0usize;
            loop {
                // Se lee la petición completa (cabeceras y cuerpo) para no cortar la conexión con bytes sin leer
                let mut linea = String::new();
                lector.read_line(&mut linea).unwrap();
                if linea == "\r\n" || linea.is_empty() {
                    break;
                }
                if let Some(valor) = linea.to_ascii_lowercase().strip_prefix("content-length:") {
                    largo = valor.trim().parse().unwrap();
                }
            }
            lector.read_exact(&mut vec![0u8; largo]).unwrap();
            let total: usize = 64 * 1024 * 1024;
            let cabecera = format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n");
            conexion.write_all(cabecera.as_bytes()).unwrap();
            let bloque = vec![b'a'; 1024 * 1024];
            (0..64).any(|_| conexion.write_all(&bloque).is_err()) // true si el cliente cortó antes del final
        });
        let archivo = ArchivoDePrueba::con(&paquete_minimo(100));
        let r = Cliente::nuevo(None).unwrap().enviar(&direccion, &archivo.0);
        assert!(matches!(r, Err(ErrorCanal::Formato(_))));
        assert!(servidor.join().unwrap(), "el cliente leyó los 64 MiB completos");
    }

    #[test]
    // El tamaño del paquete se revisa antes de mandar: vacío o más grande que el máximo es error
    fn el_tamano_se_comprueba_antes_de_enviar() {
        assert!(comprobar_tamano(1).is_ok());
        assert!(comprobar_tamano(MAX_PAQUETE).is_ok());
        assert!(matches!(comprobar_tamano(0), Err(ErrorCanal::Formato(_))));
        assert!(matches!(comprobar_tamano(MAX_PAQUETE + 1), Err(ErrorCanal::Formato(_))));
        // Y un archivo vacío de verdad no llega a la red
        let vacio = ArchivoDePrueba::con(&[]);
        let r = Cliente::nuevo(None).unwrap().enviar("127.0.0.1:1", &vacio.0);
        assert!(matches!(r, Err(ErrorCanal::Formato(_))));
    }

    #[test]
    // Un archivo que no existe o un destino inválido dan error sin tocar la red
    fn enviar_con_archivo_o_destino_malo_no_toca_la_red() {
        let cliente = Cliente::nuevo(None).unwrap();
        let r = cliente.enviar("127.0.0.1:1", Path::new("/no/existe/paquete.bin"));
        assert!(matches!(r, Err(ErrorCanal::Io(_))));
        let archivo = ArchivoDePrueba::con(&paquete_minimo(10));
        let r = cliente.enviar("equipo.local", &archivo.0);
        assert!(matches!(r, Err(ErrorCanal::Formato(_))));
    }

    #[test]
    // Con proxy, el POST llega al proxy en forma absoluta con el archivo entero como cuerpo
    fn enviar_pasa_por_el_proxy() {
        let acuse = serde_json::json!({
            "id": "i", "sha512_paquete": "h", "ok": true, "paso_fallido": null, "eventos": [], "firma": "f"
        })
        .to_string();
        let (proxy, hilo) = servidor_falso(http_200(&acuse));
        let archivo = ArchivoDePrueba::con(b"0123456789");
        let r = Cliente::nuevo(Some(&proxy)).unwrap().enviar("10.9.8.7", &archivo.0).unwrap();
        assert!(r.ok);
        let (linea, cuerpo) = hilo.join().unwrap();
        assert_eq!(linea, "POST http://10.9.8.7:7878/mensaje HTTP/1.1");
        assert_eq!(cuerpo, "0123456789");
    }

    #[test]
    // El avance sube siempre, cada ~1 MiB, y el último aviso es el total
    fn el_avance_llega_hasta_el_total() {
        let (servidor, direccion) = servidor_que_responde(Receptor::nuevo(true), true);
        let bytes = paquete_minimo(3 * 1024 * 1024 + 123);
        let archivo = ArchivoDePrueba::con(&bytes);
        let mut avances: Vec<(u64, u64)> = vec![];
        Cliente::nuevo(None)
            .unwrap()
            .enviar_con_avance(&direccion, &archivo.0, &mut |hechos, total| avances.push((hechos, total)))
            .unwrap();
        let total = bytes.len() as u64;
        assert!(avances.iter().all(|&(_, t)| t == total));
        assert_eq!(avances.last().unwrap().0, total);
        assert!(avances.len() >= 3, "avisos: {avances:?}");
        assert!(avances.windows(2).all(|par| par[0].0 < par[1].0));
        servidor.detener();
    }

    // Manejador que solo mide el archivo (leerlo entero arruinaría la medición de memoria)
    struct Medidor(std::sync::atomic::AtomicU64);
    impl Manejador for Medidor {
        fn llave_publica(&self) -> (String, String) {
            (String::new(), String::new())
        }
        fn procesar(&self, cuerpo: &Path) -> Acuse {
            self.0.store(std::fs::metadata(cuerpo).unwrap().len(), std::sync::atomic::Ordering::SeqCst);
            Acuse { id: "i".into(), sha512_paquete: "h".into(), ok: true, paso_fallido: None, eventos: vec![], firma: "f".into() }
        }
    }

    #[test]
    #[ignore] // Tarda y usa 4 GB de disco. A mano: cargo test --release --lib envia_2_gb -- --ignored --nocapture
    #[cfg(unix)]
    fn envia_2_gb_sin_que_crezca_la_memoria() {
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        const DOS_GIB: usize = 2 * 1024 * 1024 * 1024;

        // El archivo de 2 GiB se escribe por bloques, sin tenerlo en memoria
        let ruta = std::env::temp_dir().join(format!("tsubakidrop-cliente-{}.bin", uuid::Uuid::new_v4()));
        let archivo = ArchivoDePrueba(ruta.clone());
        {
            let mut f = std::io::BufWriter::new(File::create(&ruta).unwrap());
            f.write_all(&paquete_minimo(0)).unwrap();
            let bloque = vec![7u8; 1024 * 1024];
            for _ in 0..(DOS_GIB / bloque.len()) {
                f.write_all(&bloque).unwrap();
            }
        }
        let total = std::fs::metadata(&ruta).unwrap().len();

        let medidor = Arc::new(Medidor(AtomicU64::new(0)));
        let (servidor, direccion) = servidor_que_responde(medidor.clone(), true);

        let memoria = || -> u64 {
            let salida = std::process::Command::new("ps").args(["-o", "rss=", "-p", &std::process::id().to_string()]).output().unwrap();
            String::from_utf8_lossy(&salida.stdout).trim().parse().unwrap()
        };
        let base = memoria();
        let terminar = Arc::new(AtomicBool::new(false));
        let maximo = Arc::new(AtomicU64::new(base));
        let vigilante = {
            let (terminar, maximo) = (terminar.clone(), maximo.clone());
            thread::spawn(move || {
                while !terminar.load(Ordering::SeqCst) {
                    maximo.fetch_max(memoria(), Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(50));
                }
            })
        };

        let acuse = Cliente::nuevo(None).unwrap().enviar(&direccion, &archivo.0).unwrap();
        terminar.store(true, Ordering::SeqCst);
        vigilante.join().unwrap();

        let crecimiento_mb = (maximo.load(Ordering::SeqCst) - base) / 1024;
        println!("Enviados {total} bytes; la memoria subió como máximo {crecimiento_mb} MB");
        assert!(acuse.ok);
        assert_eq!(medidor.0.load(Ordering::SeqCst), total);
        assert!(crecimiento_mb < 150, "la memoria subió {crecimiento_mb} MB");
        servidor.detener();
    }

    // ---- Emparejamiento de punta a punta ----

    use crate::cripto::rsa_llaves::{self, Identidad};

    // Las llaves del emisor, generadas una sola vez para todas las pruebas
    fn emisor() -> &'static Identidad {
        static EMISOR: std::sync::OnceLock<Identidad> = std::sync::OnceLock::new();
        EMISOR.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("tsubakidrop-emisor-{}", uuid::Uuid::new_v4()));
            let nueva = Identidad::cargar_o_generar(&dir).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            nueva
        })
    }

    fn pem_emisor() -> String {
        rsa_llaves::publica_a_pem(&emisor().publica).unwrap()
    }

    fn firmar(texto: &[u8]) -> Vec<u8> {
        rsa_llaves::firmar_pss(&emisor().privada, texto).unwrap()
    }

    // El código que el receptor muestra en pantalla (viene en el aviso Emparejando)
    fn codigo_en_pantalla(rx: &std::sync::mpsc::Receiver<AvisoServidor>) -> String {
        match rx.recv_timeout(Duration::from_secs(3)).unwrap() {
            AvisoServidor::Emparejando { codigo, .. } => codigo,
            _ => panic!("se esperaba Emparejando"),
        }
    }

    // La persona del receptor: contesta `decision` cuando le piden confirmar
    fn persona(rx: std::sync::mpsc::Receiver<AvisoServidor>, decision: bool) -> JoinHandle<String> {
        thread::spawn(move || match rx.recv_timeout(Duration::from_secs(5)).unwrap() {
            AvisoServidor::ConfirmarEmparejamiento { pem_emisor, responder, .. } => {
                responder.send(decision).unwrap();
                pem_emisor
            }
            _ => panic!("se esperaba ConfirmarEmparejamiento"),
        })
    }

    #[test]
    // Camino completo contra el servidor real: los dos lados obtienen el mismo código y el emisor queda aprobado
    fn emparejamiento_completo() {
        let (servidor, direccion, rx) = servidor_real();
        let cliente = Cliente::nuevo(None).unwrap();
        let pendiente = cliente.iniciar_emparejamiento(&direccion, &pem_emisor()).unwrap();
        assert_eq!(pendiente.pem_receptor, PEM_OK);

        let mostrado = codigo_en_pantalla(&rx);
        assert!(pendiente.codigo_coincide(&mostrado));
        assert!(pendiente.codigo_coincide(&format!(" {} {} ", &mostrado[..3], &mostrado[3..])));
        let otro = format!("{:06}", (mostrado.parse::<u32>().unwrap() + 1) % 1_000_000);
        assert!(!pendiente.codigo_coincide(&otro));
        assert!(!pendiente.codigo_coincide(""));
        assert!(!pendiente.codigo_coincide(&mostrado[..5]));

        let persona = persona(rx, true);
        cliente.confirmar_emparejamiento(&direccion, &pendiente, &firmar(pendiente.texto_a_firmar())).unwrap();
        assert_eq!(persona.join().unwrap(), pem_emisor()); // El receptor aprobó justo nuestra llave
        servidor.detener();
    }

    const PEM_ATACANTE: &str = "-----BEGIN PUBLIC KEY-----\natacante\n-----END PUBLIC KEY-----\n";

    // Un atacante en medio: reenvía al receptor real las dos peticiones (inicio y revelar) y, al pasar,
    // cambia una llave por la suya. `cambiar_la_del_emisor` elige cuál. Devuelve su dirección
    fn atacante_en_medio(receptor: String, cambiar_la_del_emisor: bool) -> String {
        let atacante = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let direccion = atacante.server_addr().to_ip().unwrap().to_string();
        thread::spawn(move || {
            for mut peticion in atacante.incoming_requests().take(2) {
                let ruta = peticion.url().to_string();
                let mut cuerpo: serde_json::Value = serde_json::from_reader(peticion.as_reader()).unwrap();
                if cambiar_la_del_emisor && ruta == "/emparejar/inicio" {
                    cuerpo["pem"] = PEM_ATACANTE.into();
                }
                let respuesta = ureq::post(&format!("http://{receptor}{ruta}")).send_string(&cuerpo.to_string()).unwrap();
                let mut texto = respuesta.into_string().unwrap();
                if !cambiar_la_del_emisor && ruta == "/emparejar/inicio" {
                    let mut json: serde_json::Value = serde_json::from_str(&texto).unwrap();
                    json["pem"] = PEM_ATACANTE.into();
                    texto = json.to_string();
                }
                peticion.respond(tiny_http::Response::from_string(texto)).unwrap();
            }
        });
        direccion
    }

    #[test]
    // Si alguien cambia cualquiera de las dos llaves en el camino, lo que muestra el receptor no coincide
    // con lo que calculó el emisor, y la persona no puede completar el emparejamiento
    fn un_atacante_en_medio_se_nota_en_el_codigo() {
        for cambiar_la_del_emisor in [true, false] {
            let (servidor, direccion, rx) = servidor_real();
            let en_medio = atacante_en_medio(direccion, cambiar_la_del_emisor);
            let pendiente = Cliente::nuevo(None).unwrap().iniciar_emparejamiento(&en_medio, &pem_emisor()).unwrap();
            let mostrado = codigo_en_pantalla(&rx);
            assert!(!pendiente.codigo_coincide(&mostrado), "cambiando la del emisor: {cambiar_la_del_emisor}");
            servidor.detener();
        }
    }

    #[test]
    // Si la persona del receptor dice que no, o la firma no es buena, el emisor recibe un error claro
    fn emparejamiento_rechazado() {
        for (firma_buena, decision) in [(true, false), (false, true)] {
            let (servidor, direccion, rx) = servidor_real();
            let cliente = Cliente::nuevo(None).unwrap();
            let pendiente = cliente.iniciar_emparejamiento(&direccion, &pem_emisor()).unwrap();
            codigo_en_pantalla(&rx);
            let firma = if firma_buena { firmar(pendiente.texto_a_firmar()) } else { firmar(b"otra cosa") };
            if firma_buena {
                persona(rx, decision);
            }
            match cliente.confirmar_emparejamiento(&direccion, &pendiente, &firma) {
                Err(ErrorCanal::Red(m)) => assert!(m.contains("403"), "mensaje: {m}"),
                otra => panic!("se esperaba error, llegó {:?}", otra.map(|_| ())),
            }
            servidor.detener();
        }
    }

    #[test]
    // Si otro empieza a emparejarse en medio, el primero se entera de que su sesión ya no vale
    fn un_emparejamiento_reemplazado_avisa() {
        let (servidor, direccion, _rx) = servidor_real();
        let cliente = Cliente::nuevo(None).unwrap();
        let primero = cliente.iniciar_emparejamiento(&direccion, &pem_emisor()).unwrap();
        cliente.iniciar_emparejamiento(&direccion, &pem_emisor()).unwrap();
        match cliente.confirmar_emparejamiento(&direccion, &primero, &firmar(primero.texto_a_firmar())) {
            Err(ErrorCanal::Red(m)) => assert!(m.contains("reemplazado"), "mensaje: {m}"),
            otra => panic!("se esperaba error, llegó {otra:?}"),
        }
        servidor.detener();
    }

    #[test]
    // Respuestas mal formadas del receptor se rechazan, y un destino inválido no toca la red
    fn emparejamiento_con_respuestas_malas() {
        let nonce = STANDARD.encode([1u8; 32]);
        for cuerpo in [
            "hola".to_string(),
            serde_json::json!({ "sesion": "s", "pem": "no es pem", "nonce": nonce }).to_string(),
            serde_json::json!({ "sesion": "s", "pem": PEM_OK, "nonce": "YWJj" }).to_string(),
        ] {
            let (direccion, hilo) = servidor_falso(http_200(&cuerpo));
            let r = Cliente::nuevo(None).unwrap().iniciar_emparejamiento(&direccion, PEM_OK);
            assert!(matches!(r, Err(ErrorCanal::Formato(_))), "cuerpo: {cuerpo}");
            hilo.join().unwrap();
        }
        let r = Cliente::nuevo(None).unwrap().iniciar_emparejamiento("equipo.local", PEM_OK);
        assert!(matches!(r, Err(ErrorCanal::Formato(_))));
    }
}
