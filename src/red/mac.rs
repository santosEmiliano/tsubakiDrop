//! MAC del otro equipo, leída de la tabla ARP.

use std::net::Ipv4Addr; // Ipv4Addr: una dirección IP versión 4
use std::process::Command; // Para ejecutar el programa `arp` del sistema

/// La MAC del equipo con esa IP, como "AA:BB:CC:DD:EE:FF", o None si no se encuentra.
// La tabla ARP solo tiene a un equipo después de haber hablado con él: hay que llamar a esta función
// DESPUÉS de conectarse (por ejemplo, tras obtener_llave). Si el equipo está en otra red, la MAC que sale
// es la del router, no la del equipo. Es un dato para que la persona lo compare a ojo, no una prueba de identidad
pub fn obtener_mac(ip: Ipv4Addr) -> Option<String> {
    let salida = leer_tabla_arp(ip)?; // ? en un Option: si es None, la función devuelve None
    extraer_mac(&salida, ip)
}

// Ejecuta `arp` para esa IP y devuelve lo que imprimió. Command no usa una shell y `ip` ya es una Ipv4Addr
// (solo dígitos y puntos), así que no hay forma de colar un comando
// No se mira el código de salida: en macOS `arp` sale con 1 cuando no hay entrada, y eso es una respuesta válida
#[cfg(windows)]
fn leer_tabla_arp(ip: Ipv4Addr) -> Option<String> {
    use std::os::windows::process::CommandExt; // Da acceso a creation_flags, solo existe en Windows
    // 0x08000000 = CREATE_NO_WINDOW: que no parpadee una ventana de consola al ejecutarlo desde la app
    let salida = Command::new("arp").args(["-a", &ip.to_string()]).creation_flags(0x0800_0000).output().ok()?;
    // from_utf8_lossy cambia los bytes que no son texto válido por "?", la MAC es ASCII y no se afecta
    Some(String::from_utf8_lossy(&salida.stdout).to_string())
}

// En macOS (y Linux) la opción -n evita que arp intente resolver nombres y se quede esperando al DNS
#[cfg(not(windows))]
fn leer_tabla_arp(ip: Ipv4Addr) -> Option<String> {
    let salida = Command::new("arp").args(["-n", &ip.to_string()]).output().ok()?;
    Some(String::from_utf8_lossy(&salida.stdout).to_string())
}

// Busca en el texto de `arp` la línea de esa IP y saca su MAC. No ejecuta nada, por eso se puede probar
// con salidas de ejemplo de cada sistema. Entiende el formato de macOS, Linux y Windows (en cualquier idioma)
fn extraer_mac(salida: &str, ip: Ipv4Addr) -> Option<String> {
    let ip = ip.to_string();
    for linea in salida.lines() {
        // Se parte la línea en palabras, separando también por paréntesis, como en "? (192.168.1.5) at ..."
        let palabras: Vec<&str> = linea.split(|c: char| c.is_whitespace() || c == '(' || c == ')').collect();
        // Palabra exacta: así 192.168.1.5 no coincide con 192.168.1.50
        // (continue salta a la siguiente línea)
        if !palabras.contains(&ip.as_str()) {
            continue;
        }
        // En esa línea, la primera palabra que tenga forma de MAC y sirva como MAC de un equipo
        if let Some(mac) = palabras.iter().find_map(|p| normalizar_mac(p)) {
            return Some(mac);
        }
    }
    None
}

// Si la palabra es una MAC (6 grupos de 1 o 2 dígitos hexadecimales separados por ":" o "-"), la devuelve
// como "AA:BB:CC:DD:EE:FF". Si no lo es, o es una MAC que no pertenece a un equipo, None
// macOS escribe "c0:23:8d:b:81:b5" (sin el 0 de relleno) y Windows "c0-23-8d-0b-81-b5"
fn normalizar_mac(palabra: &str) -> Option<String> {
    let grupos: Vec<&str> = palabra.split(|c| c == ':' || c == '-').collect();
    if grupos.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (i, grupo) in grupos.iter().enumerate() {
        // Cada grupo: 1 o 2 caracteres, todos dígitos hexadecimales
        if grupo.is_empty() || grupo.len() > 2 || !grupo.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        bytes[i] = u8::from_str_radix(grupo, 16).ok()?; // Convierte "b" o "0b" al número 11
    }
    // 00:00:00:00:00:00 es una entrada vacía y ff:ff:...:ff es el broadcast: no son un equipo
    if bytes == [0; 6] || bytes == [0xff; 6] {
        return None;
    }
    // {:02X} escribe cada byte en hexadecimal, mayúsculas y con dos dígitos
    Some(bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

#[cfg(test)]
mod pruebas { // Solo se compila al correr los tests
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 100, 21);

    #[test]
    // macOS: así sale de verdad, con los grupos de un solo dígito sin cero de relleno
    fn macos_con_grupos_de_un_digito() {
        let salida = "? (192.168.100.21) at 54:4e:f0:b:14:90 on en0 ifscope [ethernet]\n";
        assert_eq!(extraer_mac(salida, IP).as_deref(), Some("54:4E:F0:0B:14:90"));
    }

    #[test]
    // macOS: entrada incompleta (el equipo no contestó) y "no entry": no hay MAC
    fn macos_sin_mac() {
        assert_eq!(extraer_mac("? (192.168.100.21) at (incomplete) on en0 ifscope [ethernet]\n", IP), None);
        assert_eq!(extraer_mac("192.168.100.21 (192.168.100.21) -- no entry\n", IP), None);
    }

    #[test]
    // Windows en inglés y en español: separa con guiones, y los encabezados cambian de idioma
    fn windows_en_cualquier_idioma() {
        let ingles = "\nInterface: 192.168.100.10 --- 0x5\n  Internet Address      Physical Address      Type\n  192.168.100.21        54-4e-f0-0b-14-90     dynamic\n";
        let espanol = "\nInterfaz: 192.168.100.10 --- 0x5\n  Dirección de Internet          Dirección física      Tipo\n  192.168.100.21        54-4e-f0-0b-14-90     dinámico\n";
        assert_eq!(extraer_mac(ingles, IP).as_deref(), Some("54:4E:F0:0B:14:90"));
        assert_eq!(extraer_mac(espanol, IP).as_deref(), Some("54:4E:F0:0B:14:90"));
        // Sin entrada, Windows imprime un aviso y no una tabla
        assert_eq!(extraer_mac("No se encontraron entradas ARP.\n", IP), None);
    }

    #[test]
    // Linux (net-tools): la MAC va en la tercera columna
    fn linux() {
        let salida = "Address                  HWtype  HWaddress           Flags Mask            Iface\n192.168.100.21           ether   54:4e:f0:0b:14:90   C                     eth0\n";
        assert_eq!(extraer_mac(salida, IP).as_deref(), Some("54:4E:F0:0B:14:90"));
    }

    #[test]
    // 192.168.100.2 no debe confundirse con 192.168.100.21 ni con 192.168.100.200
    fn la_ip_debe_coincidir_completa() {
        let tabla = "? (192.168.100.21) at 54:4e:f0:b:14:90 on en0 ifscope [ethernet]\n? (192.168.100.2) at c0:23:8d:b:81:b5 on en0 ifscope [ethernet]\n? (192.168.100.200) at 68:1a:47:99:3e:8c on en0 ifscope [ethernet]\n";
        assert_eq!(extraer_mac(tabla, Ipv4Addr::new(192, 168, 100, 2)).as_deref(), Some("C0:23:8D:0B:81:B5"));
        assert_eq!(extraer_mac(tabla, Ipv4Addr::new(192, 168, 100, 20)), None);
        assert_eq!(extraer_mac(tabla, Ipv4Addr::new(192, 168, 100, 200)).as_deref(), Some("68:1A:47:99:3E:8C"));
    }

    #[test]
    // El encabezado "Interface: IP" de Windows no es una entrada: preguntar por la IP propia no da la MAC de otra línea
    fn el_encabezado_de_windows_no_cuenta() {
        let salida = "Interface: 192.168.100.10 --- 0x5\n  192.168.100.21        54-4e-f0-0b-14-90     dynamic\n";
        assert_eq!(extraer_mac(salida, Ipv4Addr::new(192, 168, 100, 10)), None);
    }

    #[test]
    // Una MAC vacía o de broadcast no es un equipo, y los textos raros no dan nada ni hacen panic
    fn macs_que_no_son_un_equipo_y_basura() {
        assert_eq!(normalizar_mac("00:00:00:00:00:00"), None);
        assert_eq!(normalizar_mac("ff:ff:ff:ff:ff:ff"), None);
        assert_eq!(normalizar_mac("FF-FF-FF-FF-FF-FF"), None);
        for basura in ["", "aa:bb", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff:00", "aa:bb:cc:dd:ee:gg", "aaa:bb:cc:dd:ee:ff", "0aa:bb:cc:dd:ee:ff", "+a:bb:cc:dd:ee:ff", "::::::", "aa:bb:cc:dd:ee:", "192.168.1.5"] {
            assert_eq!(normalizar_mac(basura), None, "basura: {basura:?}");
        }
        assert_eq!(extraer_mac("", IP), None);
        assert_eq!(extraer_mac("\0\0\0 \u{1b}[31m ((( )))", IP), None);
    }

    #[test]
    // Prueba real: se ejecuta arp de verdad. Una IP de documentación (192.0.2.x) nunca está en la tabla,
    // así que debe contestar sin fallar y sin MAC. Solo donde se usa de verdad: macOS y Windows
    #[cfg(any(windows, target_os = "macos"))]
    fn arp_se_ejecuta_de_verdad() {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        assert!(leer_tabla_arp(ip).is_some(), "no se pudo ejecutar arp");
        assert_eq!(obtener_mac(ip), None);
    }
}
