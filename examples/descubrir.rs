// [Tsubaki-LSBAWS]

use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tsubakidrop::red::descubrimiento::{anunciar, escuchar, vigentes, Anuncio, Vecino, APP};
use tsubakidrop::red::{PUERTO_DESCUBRIMIENTO, PUERTO_SERVIDOR};

// [Tsubaki-8KQSDA]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("recibir") => recibir(&args),
        Some("enviar") => enviar(),
        _ => println!("Uso: descubrir recibir [nombre] [ip_de_broadcast]  |  descubrir enviar"),
    }
}

// [Tsubaki-Q763DA]
fn recibir(args: &[String]) {
    let nombre = args.get(2).cloned().unwrap_or_else(nombre_del_equipo);
    let destino: SocketAddr = match args.get(3) {
        Some(ip) => format!("{ip}:{PUERTO_DESCUBRIMIENTO}").parse().expect("la IP de broadcast no es válida"),
        None => ([255, 255, 255, 255], PUERTO_DESCUBRIMIENTO).into(),
    };
    let anuncio = Anuncio { app: APP.to_string(), nombre: nombre.clone(), puerto: PUERTO_SERVIDOR, huella: huella_falsa() };
    println!("Anunciándome como \"{nombre}\" hacia {destino} (Ctrl+C para salir)");

    let manija = anunciar(anuncio, destino, Arc::new(AtomicBool::new(false))).expect("no se pudo anunciar");
    manija.join().unwrap();
}

// [Tsubaki-BM7DU4]
fn enviar() {
    let (tx, rx) = channel();
    escuchar(PUERTO_DESCUBRIMIENTO, tx, Arc::new(AtomicBool::new(false))).expect("no se pudo escuchar");
    println!("Escuchando en el puerto {PUERTO_DESCUBRIMIENTO} (Ctrl+C para salir)");

    let mut lista: Vec<Vecino> = Vec::new();
    let mut anterior = String::from("?");
    loop {
        let limite = Instant::now() + Duration::from_secs(1);
        while let Ok(vecino) = rx.recv_timeout(limite.saturating_duration_since(Instant::now())) {
            lista.push(vecino);
        }
        vigentes(&mut lista, Instant::now());

        let texto = if lista.is_empty() {
            "  (nadie a la vista)".to_string()
        } else {
            lista.iter().map(|v| format!("  {}:{}  {}  [{}]", v.ip, v.anuncio.puerto, v.anuncio.nombre, v.anuncio.huella)).collect::<Vec<_>>().join("\n")
        };
        if texto != anterior {
            println!("Equipos cercanos ({}):\n{texto}", lista.len());
            anterior = texto;
        }
    }
}

// [Tsubaki-7TTPK6]
fn nombre_del_equipo() -> String {
    std::process::Command::new("hostname")
        .output()
        .ok()
        .and_then(|salida| String::from_utf8(salida.stdout).ok())
        .map(|texto| texto.trim().to_string())
        .filter(|texto| !texto.is_empty())
        .unwrap_or_else(|| "Equipo".to_string())
}

// [Tsubaki-E8V5R5]
fn huella_falsa() -> String {
    let bytes: [u8; 16] = rand::random();
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    hex.as_bytes().chunks(4).map(|trozo| std::str::from_utf8(trozo).unwrap()).collect::<Vec<_>>().join(" ")
}
