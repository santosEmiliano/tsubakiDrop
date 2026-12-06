// Quitar la siguiente línea al implementar el módulo deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! Anuncios por UDP broadcast para encontrar receptores.

use crate::error::ErrorCanal; // El tipo de error de error.rs
use serde::{Deserialize, Serialize}; // Para convertir el anuncio a JSON
use std::net::{Ipv4Addr, SocketAddr}; // IP y dirección con puerto
use std::sync::atomic::AtomicBool; // Un booleano que varios hilos pueden leer y cambiar
use std::sync::mpsc::Sender; // Canal para mandar avisos a otro hilo
use std::sync::Arc; // Dato compartido entre hilos
use std::thread::JoinHandle; // El hilo en marcha
use std::time::Instant; // Instant es un momento, para medir cuánto pasó

pub const APP: &str = "tsubakidrop/1"; // Para ignorar anuncios de otros programas
const MAX_ANUNCIO: usize = 512; // Bytes máximos de un anuncio
const MAX_NOMBRE: usize = 32; // Caracteres máximos del nombre

// Permite clonar, imprimir en consola, comparar con == y != y serializar y deserializar el struct
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
// Lo que un receptor avisa por broadcast cada segundo
pub struct Anuncio {
    pub app: String,
    pub nombre: String, // Cómo se llama el equipo
    pub puerto: u16, // Dónde está su servidor
    pub huella: String, // La de su llave pública
}

/// Un receptor visto en la red.
pub struct Vecino {
    pub ip: Ipv4Addr, // De dónde llegó el anuncio
    pub anuncio: Anuncio,
    pub visto: Instant, // Cuándo se vio por última vez
}

// De Anuncio a bytes (JSON)
pub fn codificar(anuncio: &Anuncio) -> Vec<u8> {
    serde_json::to_vec(anuncio).expect("un Anuncio siempre debería poder convertirse a JSON") // Texto JSON como bytes
}

// De bytes a Anuncio. None si no es válido
pub fn decodificar(bytes: &[u8]) -> Option<Anuncio> {
    if bytes.len() > MAX_ANUNCIO { // El anuncio es más grande que el máximo, así que se ignora sin leerlo
        return None;
    }

    let mut anuncio: Anuncio = serde_json::from_slice(bytes).ok()?; // Si no es un JSON con nuestros campos, da None

    // El anuncio es de otro programa, se recibe un puerto imposible o huella mal formada se retorna
    if anuncio.app != APP || anuncio.puerto == 0 || !huella_valida(&anuncio.huella) {
        return None;
    }

    anuncio.nombre = limpiar_nombre(&anuncio.nombre); // El nombre lo escribe cualquiera: se limpia
    Some(anuncio) // Some es la forma de decir "Si hay anuncio". Es lo que retorna la función
}

// Una huella válida son 8 grupos de 4 dígitos hexadecimales separados por espacio
fn huella_valida(huella: &str) -> bool {
    let grupos: Vec<&str> = huella.split(' ').collect(); // Parte el texto en los espacios

    // grupos.iter().all verifica que todos los elementos del vector cumplan la condición de dentro del paréntesis
    // |g| es una función sin nombre, g es el nombre por el cual se identifica al grupo que se esta iterando
    // de esta manera, se recorre cada grupo y se verifica que cumpla la condición
    grupos.len() == 8 && grupos.iter().all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_hexdigit()))
}

// Quita caracteres de control, corta a 32 caracteres y evita un nombre vacío
fn limpiar_nombre(nombre: &str) -> String {
    // Recorre letra por letra, descarta las de control y se queda con las primeras 32
    let limpio: String = nombre.chars().filter(|c| !c.is_control()).take(MAX_NOMBRE).collect();
    let limpio = limpio.trim().to_string(); // Quita espacios al inicio y al final
    if limpio.is_empty() { "Equipo sin nombre".to_string() } else { limpio }
}

// Lo usa el receptor: arranca un hilo que se anuncia cada segundo hasta que `parar` sea true
pub fn anunciar(anuncio: Anuncio, destino: SocketAddr, parar: Arc<AtomicBool>) -> Result<JoinHandle<()>, ErrorCanal> {
    todo!("issue #11")
}

// Lo usa el emisor: arranca un hilo que manda cada Vecino por `avisos`
pub fn escuchar(puerto: u16, avisos: Sender<Vecino>, parar: Arc<AtomicBool>) -> Result<JoinHandle<()>, ErrorCanal> {
    todo!("issue #11")
}

// Quita de la lista a quien dejó de anunciarse
pub fn vigentes(lista: &mut Vec<Vecino>, ahora: Instant) {
    todo!("issue #11")
}

#[cfg(test)] // Solo se compila al correr los tests
mod pruebas {
    use super::*; // Trae todo lo de este archivo

    // Un anuncio válido de mentira para las pruebas
    fn ejemplo() -> Anuncio {
        Anuncio {
            app: APP.to_string(),
            nombre: "Mac de prueba".to_string(),
            puerto: 7878,
            huella: "A1B2 C3D4 E5F6 0718 293A 4B5C 6D7E 8F90".to_string(),
        }
    }

    #[test]
    // Lo que se codifica se recupera igual
    fn ida_y_vuelta() {
        assert_eq!(decodificar(&codificar(&ejemplo())), Some(ejemplo()));
    }

    #[test]
    // Basura, otros programas y datos imposibles se descartan
    fn rechaza_basura() {
        assert_eq!(decodificar(&[0xff, 0x00, 0x13, 0x37]), None); // Bytes sin sentido
        assert_eq!(decodificar(b"{}"), None); // JSON sin los campos
        assert_eq!(decodificar(b"esto no es json"), None);

        let mut otro = ejemplo();
        otro.app = "otro-programa/1".to_string();
        assert_eq!(decodificar(&codificar(&otro)), None); // Otra aplicación

        let mut otro = ejemplo();
        otro.puerto = 0;
        assert_eq!(decodificar(&codificar(&otro)), None); // Puerto 0

        let mut otro = ejemplo();
        otro.huella = "ZZZZ".to_string();
        assert_eq!(decodificar(&codificar(&otro)), None); // Huella mal formada

        let mut otro = ejemplo();
        otro.nombre = "a".repeat(600);
        assert_eq!(decodificar(&codificar(&otro)), None); // Más de 512 bytes
    }

    #[test]
    // El nombre pierde los saltos de línea y se corta a 32 caracteres
    fn sanea_nombre() {
        let mut otro = ejemplo();
        otro.nombre = format!("a\nb{}", "z".repeat(60));
        let nombre = decodificar(&codificar(&otro)).unwrap().nombre; // unwrap: si fuera None, la prueba falla
        assert_eq!(nombre.chars().count(), 32);
        assert!(!nombre.contains('\n'));
    }

    #[test]
    // Un nombre vacío se reemplaza por uno genérico
    fn nombre_vacio_tiene_reemplazo() {
        let mut otro = ejemplo();
        otro.nombre = "  \n ".to_string();
        assert_eq!(decodificar(&codificar(&otro)).unwrap().nombre, "Equipo sin nombre");
    }
}
