// Quitar la siguiente línea al implementar el módulo, deshabilita los avisos por parámetros sin usar.
#![allow(unused_variables)]

//! MAC del otro equipo, leída de la tabla ARP.

use std::net::Ipv4Addr; // Ipv4Addr: una dirección IP versión 4

// Some("AA:BB:...") si la encuentra, None si no
pub fn obtener_mac(ip: Ipv4Addr) -> Option<String> {
    todo!("issue #10")
}
