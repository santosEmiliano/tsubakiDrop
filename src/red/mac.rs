// [Tsubaki-NRBPTX]

use std::net::Ipv4Addr;
use std::process::Command;

// [Tsubaki-JVJ5DL]
pub fn obtener_mac(ip: Ipv4Addr) -> Option<String> {
    let salida = leer_tabla_arp(ip)?;
    extraer_mac(&salida, ip)
}

// [Tsubaki-FLHBTF]
#[cfg(windows)]
fn leer_tabla_arp(ip: Ipv4Addr) -> Option<String> {
    use std::os::windows::process::CommandExt;
    let salida = Command::new("arp").args(["-a", &ip.to_string()]).creation_flags(0x0800_0000).output().ok()?;
    Some(String::from_utf8_lossy(&salida.stdout).to_string())
}

// [Tsubaki-5SWRJD]
#[cfg(not(windows))]
fn leer_tabla_arp(ip: Ipv4Addr) -> Option<String> {
    let salida = Command::new("arp").args(["-n", &ip.to_string()]).output().ok()?;
    Some(String::from_utf8_lossy(&salida.stdout).to_string())
}

// [Tsubaki-X3W827]
fn extraer_mac(salida: &str, ip: Ipv4Addr) -> Option<String> {
    let ip = ip.to_string();
    for linea in salida.lines() {
        let palabras: Vec<&str> = linea.split(|c: char| c.is_whitespace() || c == '(' || c == ')').collect();
        if !palabras.contains(&ip.as_str()) {
            continue;
        }
        if let Some(mac) = palabras.iter().find_map(|p| normalizar_mac(p)) {
            return Some(mac);
        }
    }
    None
}

// [Tsubaki-CHKTM7]
fn normalizar_mac(palabra: &str) -> Option<String> {
    let grupos: Vec<&str> = palabra.split(|c| c == ':' || c == '-').collect();
    if grupos.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (i, grupo) in grupos.iter().enumerate() {
        if grupo.is_empty() || grupo.len() > 2 || !grupo.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        bytes[i] = u8::from_str_radix(grupo, 16).ok()?;
    }
    if bytes == [0; 6] || bytes == [0xff; 6] {
        return None;
    }
    Some(bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
}

#[cfg(test)]
mod pruebas {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(192, 168, 100, 21);

    #[test]
    fn macos_con_grupos_de_un_digito() {
        let salida = "? (192.168.100.21) at 54:4e:f0:b:14:90 on en0 ifscope [ethernet]\n";
        assert_eq!(extraer_mac(salida, IP).as_deref(), Some("54:4E:F0:0B:14:90"));
    }

    #[test]
    fn macos_sin_mac() {
        assert_eq!(extraer_mac("? (192.168.100.21) at (incomplete) on en0 ifscope [ethernet]\n", IP), None);
        assert_eq!(extraer_mac("192.168.100.21 (192.168.100.21) -- no entry\n", IP), None);
    }

    #[test]
    fn windows_en_cualquier_idioma() {
        let ingles = "\nInterface: 192.168.100.10 --- 0x5\n  Internet Address      Physical Address      Type\n  192.168.100.21        54-4e-f0-0b-14-90     dynamic\n";
        let espanol = "\nInterfaz: 192.168.100.10 --- 0x5\n  Dirección de Internet          Dirección física      Tipo\n  192.168.100.21        54-4e-f0-0b-14-90     dinámico\n";
        assert_eq!(extraer_mac(ingles, IP).as_deref(), Some("54:4E:F0:0B:14:90"));
        assert_eq!(extraer_mac(espanol, IP).as_deref(), Some("54:4E:F0:0B:14:90"));
        assert_eq!(extraer_mac("No se encontraron entradas ARP.\n", IP), None);
    }

    #[test]
    fn linux() {
        let salida = "Address                  HWtype  HWaddress           Flags Mask            Iface\n192.168.100.21           ether   54:4e:f0:0b:14:90   C                     eth0\n";
        assert_eq!(extraer_mac(salida, IP).as_deref(), Some("54:4E:F0:0B:14:90"));
    }

    #[test]
    fn la_ip_debe_coincidir_completa() {
        let tabla = "? (192.168.100.21) at 54:4e:f0:b:14:90 on en0 ifscope [ethernet]\n? (192.168.100.2) at c0:23:8d:b:81:b5 on en0 ifscope [ethernet]\n? (192.168.100.200) at 68:1a:47:99:3e:8c on en0 ifscope [ethernet]\n";
        assert_eq!(extraer_mac(tabla, Ipv4Addr::new(192, 168, 100, 2)).as_deref(), Some("C0:23:8D:0B:81:B5"));
        assert_eq!(extraer_mac(tabla, Ipv4Addr::new(192, 168, 100, 20)), None);
        assert_eq!(extraer_mac(tabla, Ipv4Addr::new(192, 168, 100, 200)).as_deref(), Some("68:1A:47:99:3E:8C"));
    }

    #[test]
    fn el_encabezado_de_windows_no_cuenta() {
        let salida = "Interface: 192.168.100.10 --- 0x5\n  192.168.100.21        54-4e-f0-0b-14-90     dynamic\n";
        assert_eq!(extraer_mac(salida, Ipv4Addr::new(192, 168, 100, 10)), None);
    }

    #[test]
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
    #[cfg(any(windows, target_os = "macos"))]
    fn arp_se_ejecuta_de_verdad() {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        assert!(leer_tabla_arp(ip).is_some(), "no se pudo ejecutar arp");
        assert_eq!(obtener_mac(ip), None);
    }
}
