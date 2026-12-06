//! Prueba del descubrimiento de equipos. Se corre en dos terminales o en dos computadoras:
//!
//!   cargo run --example descubrir -- recibir [nombre] [ip_de_broadcast]   (hace de receptor y se anuncia)
//!   cargo run --example descubrir -- enviar                               (hace de emisor y muestra la lista)
//!
//! Si el broadcast general no pasa en la red, usa el de la red como tercer argumento, por ejemplo 192.168.1.255.
//! Para terminar cualquiera de los dos, Ctrl+C.

use std::net::SocketAddr; // IP con puerto
use std::sync::atomic::AtomicBool; // El interruptor para parar los hilos
use std::sync::mpsc::channel; // Canal para que el hilo de escucha nos mande los equipos
use std::sync::Arc; // Dato compartido entre hilos
use std::time::{Duration, Instant};
use tsubakidrop::red::descubrimiento::{anunciar, escuchar, vigentes, Anuncio, Vecino, APP}; // Lo que programamos, desde nuestra propia librería
use tsubakidrop::red::{PUERTO_DESCUBRIMIENTO, PUERTO_SERVIDOR};

fn main() {
    let args: Vec<String> = std::env::args().collect(); // Los argumentos de la terminal; el [0] es el nombre del programa
    match args.get(1).map(String::as_str) { // get(1) es un Option: puede no haber primer argumento
        Some("recibir") => recibir(&args),
        Some("enviar") => enviar(),
        _ => println!("Uso: descubrir recibir [nombre] [ip_de_broadcast]  |  descubrir enviar"),
    }
}

// Hace de receptor: se anuncia cada segundo hasta que se cierre con Ctrl+C
fn recibir(args: &[String]) {
    let nombre = args.get(2).cloned().unwrap_or_else(nombre_del_equipo); // El nombre que se dio, o el del equipo si no se dio ninguno
    let destino: SocketAddr = match args.get(3) {
        Some(ip) => format!("{ip}:{PUERTO_DESCUBRIMIENTO}").parse().expect("la IP de broadcast no es válida"),
        None => ([255, 255, 255, 255], PUERTO_DESCUBRIMIENTO).into(), // Broadcast general
    };
    let anuncio = Anuncio { app: APP.to_string(), nombre: nombre.clone(), puerto: PUERTO_SERVIDOR, huella: huella_falsa() };
    println!("Anunciándome como \"{nombre}\" hacia {destino} (Ctrl+C para salir)");

    let manija = anunciar(anuncio, destino, Arc::new(AtomicBool::new(false))).expect("no se pudo anunciar");
    manija.join().unwrap(); // Se queda esperando a que el hilo termine, o sea, hasta el Ctrl+C
}

// Hace de emisor: escucha y muestra la lista cada vez que cambia
fn enviar() {
    let (tx, rx) = channel();
    escuchar(PUERTO_DESCUBRIMIENTO, tx, Arc::new(AtomicBool::new(false))).expect("no se pudo escuchar");
    println!("Escuchando en el puerto {PUERTO_DESCUBRIMIENTO} (Ctrl+C para salir)");

    let mut lista: Vec<Vecino> = Vec::new();
    let mut anterior = String::from("?"); // Lo último que se mostró, para no repetirlo
    loop {
        let limite = Instant::now() + Duration::from_secs(1); // Cada vuelta dura un segundo
        while let Ok(vecino) = rx.recv_timeout(limite.saturating_duration_since(Instant::now())) { // Recoge lo que llegue hasta el límite
            lista.push(vecino);
        }
        vigentes(&mut lista, Instant::now()); // Quita a los que se fueron y los repetidos

        let texto = if lista.is_empty() {
            "  (nadie a la vista)".to_string()
        } else {
            lista.iter().map(|v| format!("  {}:{}  {}  [{}]", v.ip, v.anuncio.puerto, v.anuncio.nombre, v.anuncio.huella)).collect::<Vec<_>>().join("\n")
        };
        if texto != anterior { // Solo se imprime si la lista cambió
            println!("Equipos cercanos ({}):\n{texto}", lista.len());
            anterior = texto;
        }
    }
}

// El nombre del equipo, preguntándoselo al sistema con el comando `hostname`
fn nombre_del_equipo() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|salida| String::from_utf8(salida.stdout).ok())
        .map(|texto| texto.trim().to_string())
        .filter(|texto| !texto.is_empty())
        .unwrap_or_else(|| "Equipo".to_string())
}

// Una huella inventada con el formato correcto; la verdadera saldrá de la llave RSA
fn huella_falsa() -> String {
    let bytes: [u8; 16] = rand::random(); // 16 bytes al azar
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect(); // Cada byte como 2 dígitos hexadecimales en mayúsculas
    hex.as_bytes().chunks(4).map(|trozo| std::str::from_utf8(trozo).unwrap()).collect::<Vec<_>>().join(" ") // Grupos de 4 separados por espacio
}
