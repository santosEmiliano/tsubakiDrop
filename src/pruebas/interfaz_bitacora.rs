//! Pruebas de `interfaz/bitacora.rs`: Cómo se arma cada fila y el filtro de fallos.

use super::*; // Trae todo lo de interfaz/bitacora.rs, también lo privado

#[test]
// El paso se parte en su clave y su nombre, uno sin clave (el formato) lleva "—"
fn la_fila_separa_clave_y_paso() {
    let fila = Linea::del_receptor(&Evento::fallo("9 Blake2", "el Blake2 no coincide"));
    assert_eq!((fila.clave.as_str(), fila.paso.as_str(), fila.ok), ("9", "Blake2", false));
    assert_eq!(fila.origen, "Receptor");
    assert_eq!(fila.hora.len(), 8, "la hora debe verse como 18:44:30");

    let formato = Linea::del_receptor(&Evento::fallo("Formato", "el encabezado no es JSON"));
    assert_eq!((formato.clave.as_str(), formato.paso.as_str()), ("—", "Formato"));
}

#[test]
// "Solo fallos" deja solo las filas que fallaron, en el mismo orden
fn el_filtro_deja_solo_los_fallos() {
    let lineas = vec![
        Linea::del_receptor(&Evento::ok("A Anti-repetición", "")),
        Linea::del_receptor(&Evento::fallo("B Firma", "firma inválida")),
        Linea::del_receptor(&Evento::ok("9 Blake2", "")),
        Linea::del_receptor(&Evento::fallo("11 SHA-512", "no coincide")),
    ];
    assert_eq!(filtrar(&lineas, false).len(), 4);
    let fallos: Vec<&str> = filtrar(&lineas, true).iter().map(|l| l.clave.as_str()).collect();
    assert_eq!(fallos, ["B", "11"]);
}
