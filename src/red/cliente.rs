// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Cliente HTTP del emisor, con proxy opcional para Burp.

use crate::acuse::Acuse; // La respuesta del receptor
use crate::error::ErrorCanal; // El tipo de error de error.rs
use crate::red::PUERTO_SERVIDOR; // El puerto 7878, el que se usa si el destino no trae uno
use std::net::{Ipv4Addr, SocketAddrV4}; // Una IP versión 4, y una IP junto con su puerto
use std::path::Path; // Rutas de archivos
use std::time::Duration; // Duration: un lapso de tiempo

// Cuánto esperar a que un equipo conteste al conectar. Un equipo apagado o fuera de la red da error a los 5 s
const TIEMPO_CONEXION: Duration = Duration::from_secs(5);
// Cuánto esperar sin que llegue ni salga ni un byte. Es por inactividad, no por duración total: un archivo
// grande puede tardar minutos, pero el receptor puede tardar hasta 60 s en contestar si acepta el envío
const TIEMPO_INACTIVIDAD: Duration = Duration::from_secs(90);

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
    // GET /llave-publica
    pub fn obtener_llave(&self, destino: &str) -> Result<(String, String), ErrorCanal> {
        todo!("issue #10")
    }

    // POST /registro: manda nuestra llave pública
    pub fn registrar(&self, destino: &str, pem: &str) -> Result<(), ErrorCanal> {
        todo!("issue #10")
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
}
