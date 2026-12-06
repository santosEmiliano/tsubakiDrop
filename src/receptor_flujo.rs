// Quitar las siguientes líneas al implementar procesar (commit 4): callan los avisos por parámetros
// y funciones que todavía no se usan porque procesar sigue en todo!()
#![allow(unused_variables)]
#![allow(dead_code)]

//! Validaciones A, B y 9 a 13.

use crate::acuse::Acuse; // La respuesta que se devuelve
use crate::cripto::rsa_llaves::{self, Identidad}; // Las llaves de este equipo y las funciones de RSA
use crate::cripto::hashes; // SHA-384, SHA-512, Blake2b y la comparación en tiempo constante
use crate::error::ErrorCanal; // El tipo de error de la librería
use crate::evento::{Avance, PASOS_RECEPTOR}; // Avisos para la interfaz y los nombres de los pasos
use crate::paquete::{Encabezado, MAX_CONTENIDO, MAX_ENCABEZADO, TAM_BLOQUE, TAM_ETIQUETA, VERSION}; // Formato del paquete
use base64::{engine::general_purpose::STANDARD, Engine}; // Base64 estándar, como lo escribe el emisor
use chrono::{DateTime, Utc}; // Fecha y hora en UTC
use rsa::{RsaPrivateKey, RsaPublicKey}; // La privada de este equipo y las públicas de los emisores
use std::collections::{HashMap, HashSet}; // HashMap es un diccionario; HashSet, un conjunto sin repetidos
use std::fs::File; // Para abrir el paquete guardado en disco
use std::io::{self, BufReader, Read, Seek, SeekFrom}; // Leer con búfer y saltar a una posición del archivo
use std::path::{Path, PathBuf}; // Rutas de archivos
use zeroize::Zeroizing; // Envoltorio que llena de ceros lo que guarda cuando deja de usarse

/// Diferencia máxima entre la fecha del paquete y el inicio de la recepción.
// Un paquete con fecha más alejada que esto se rechaza
pub const VENTANA_MINUTOS: i64 = 30;

// Lo que el receptor recuerda entre un envío y otro
pub struct ContextoReceptor {
    pub identidad: Identidad, // Sus llaves
    /// Huella → llave pública de cada emisor aprobado.
    pub emisores: HashMap<String, RsaPublicKey>, // En quién confía
    /// Identificadores y nonces ya recibidos.
    pub vistos: HashSet<String>, // Para detectar repeticiones
    pub modo_defensa: bool, // Encendido: se revisan A y B
    pub dir_recibidos: PathBuf, // Carpeta donde se guarda lo recibido
}

// Lo que sale de procesar un paquete
pub struct Resultado {
    pub acuse: Acuse, // Respuesta para el emisor
    pub ruta_guardada: Option<PathBuf>, // Dónde quedó el archivo, con None si se rechazó
}

/// `ahora` es el momento en que empezó a llegar el paquete. Nunca hace panic.
// &mut ctx porque anota lo visto. No devuelve Result, un fallo también produce un acuse
pub fn procesar(cuerpo: &Path, ctx: &mut ContextoReceptor, ahora: DateTime<Utc>, avisar: &mut dyn FnMut(Avance)) -> Resultado {
    todo!("issues #6 y #7")
}

/// Lo que se sacó del paquete al revisar su formato.
// Los campos binarios (nonce y password) se decodifican después, en el paso que los usa,
// para que una alteración se reporte en ese paso y no como un simple error de formato
struct PaqueteLeido {
    encabezado: Encabezado, // Los campos del JSON
    inicio_bloques: u64, // En qué byte del archivo empiezan los bloques cifrados
    tam_bloques: u64, // Cuántos bytes miden los bloques cifrados juntos
}

/// El mayor tamaño posible de los bloques cifrados: el contenido más grande permitido,
/// más la etiqueta de cada bloque y un bloque de sobra para el nombre del archivo.
// u64 porque 4 GiB no cabe en un u32. "as u64" convierte el número al tipo u64
const MAX_BLOQUES: u64 = MAX_CONTENIDO + (MAX_CONTENIDO / TAM_BLOQUE as u64 + 2) * TAM_ETIQUETA as u64 + TAM_BLOQUE as u64;

/// Paso "Formato": lee el encabezado sin confiar en nada de lo que trae.
// Devuelve Result: Ok con lo leído, o Err(ErrorCanal::Formato) si el paquete viene mal
fn leer_encabezado(cuerpo: &Path) -> Result<PaqueteLeido, ErrorCanal> {
    let mut archivo = File::open(cuerpo)?; // El ? regresa el error de archivo si no se pudo abrir
    let tam_total = archivo.metadata()?.len(); // Cuántos bytes mide todo el paquete

    // Los primeros 4 bytes dicen cuánto mide el JSON. Si ni eso cabe, el paquete está incompleto
    let mut largo_bytes = [0u8; 4]; // Un arreglo de 4 bytes en cero, donde se van a leer
    archivo
        .read_exact(&mut largo_bytes) // read_exact falla si el archivo trae menos de 4 bytes
        .map_err(|_| formato("el paquete está vacío o no trae el largo del encabezado"))?; // map_err cambia el error por uno nuestro
    let largo = u32::from_be_bytes(largo_bytes) as u64; // Convierte los 4 bytes big-endian a número

    // Se revisa el largo ANTES de reservar memoria: un largo de 4 GB tumbaría la app si se le creyera
    if largo == 0 || largo > MAX_ENCABEZADO as u64 {
        return Err(formato(&format!("el encabezado dice medir {largo} bytes; debe medir de 1 a {MAX_ENCABEZADO}")));
    }
    if 4 + largo > tam_total {
        return Err(formato("el encabezado está cortado")); // Dice medir más de lo que llegó
    }

    // Ya se sabe que el largo es razonable: se lee el JSON completo
    let mut json = vec![0u8; largo as usize]; // vec! crea una lista de `largo` bytes en cero
    archivo.read_exact(&mut json)?;
    // serde_json convierte el JSON al struct Encabezado. Si falta un campo o el texto no es JSON, da error
    let encabezado: Encabezado =
        serde_json::from_slice(&json).map_err(|e| formato(&format!("el encabezado no es un JSON válido: {e}")))?;

    if encabezado.version != VERSION {
        return Err(formato(&format!("versión {} desconocida; este programa entiende la {VERSION}", encabezado.version)));
    }

    // Lo que sigue después del JSON son los bloques cifrados
    let inicio_bloques = 4 + largo;
    let tam_bloques = tam_total - inicio_bloques; // No puede ser negativo: ya se revisó que 4 + largo <= tam_total
    if tam_bloques < TAM_ETIQUETA as u64 {
        return Err(formato("no trae contenido cifrado")); // Hasta un mensaje vacío trae al menos una etiqueta de 16 bytes
    }
    if tam_bloques > MAX_BLOQUES {
        return Err(formato("el contenido cifrado pasa del máximo de 4 GiB"));
    }

    Ok(PaqueteLeido { encabezado, inicio_bloques, tam_bloques })
}

// Atajo para crear un error de formato a partir de un texto
fn formato(motivo: &str) -> ErrorCanal {
    ErrorCanal::Formato(motivo.to_string())
}

// Atajo para el error de una validación: en qué paso falló y por qué
fn falla(paso: &str, motivo: &str) -> ErrorCanal {
    ErrorCanal::Validacion { paso: paso.to_string(), motivo: motivo.to_string() }
}

/// Paso 9: comprueba el Blake2 de la contraseña cifrada.
// Si coincide, regresa los bytes de la contraseña cifrada para que el paso 10 la abra
fn paso_9_blake2(encabezado: &Encabezado) -> Result<Vec<u8>, ErrorCanal> {
    let paso = PASOS_RECEPTOR[2]; // "9 Blake2"

    // El emisor la mandó en base64. Si ya ni eso es, alguien la alteró en el camino
    let password = STANDARD
        .decode(&encabezado.password_cifrado)
        .map_err(|_| falla(paso, "la contraseña cifrada no es base64 válido: la comunicación fue alterada"))?;

    // Blake2b de los bytes, igual que lo calculó el emisor, y se compara en tiempo constante
    let calculado = hashes::blake2b_hex(&password);
    if !hashes::coincide(&encabezado.blake2_password, &calculado) {
        return Err(falla(paso, "el Blake2 de la contraseña cifrada no coincide: la comunicación fue alterada"));
    }
    Ok(password)
}

/// Paso 10: abre la contraseña cifrada con la llave privada de este equipo.
// Regresa la llave de Camellia dentro de Zeroizing: al dejar de usarse, la memoria se llena de ceros
fn paso_10_extraccion(password: &[u8], privada: &RsaPrivateKey) -> Result<Zeroizing<[u8; 32]>, ErrorCanal> {
    let paso = PASOS_RECEPTOR[3]; // "10 Extracción"

    // Solo la privada de este equipo abre lo que se cerró con su pública. Si el paquete era para otro
    // equipo, o la contraseña cambió de una forma que Blake2 no vio, aquí falla
    let abierta = Zeroizing::new(
        rsa_llaves::descifrar_oaep(privada, password)
            .map_err(|_| falla(paso, "no se pudo abrir la contraseña con la llave privada de este equipo"))?,
    );

    // Camellia-256 usa llaves de exactamente 32 bytes
    if abierta.len() != 32 {
        return Err(falla(paso, "la contraseña abierta no mide 32 bytes"));
    }
    let mut llave = Zeroizing::new([0u8; 32]); // Se crea ya protegida, en ceros
    llave.copy_from_slice(&abierta); // y se copia adentro. "abierta" también se borra al terminar la función
    Ok(llave)
}

/// Paso 11: SHA-512 del prefijo del nonce seguido de todos los bloques cifrados.
// Regresa el prefijo de 7 bytes, porque el paso 12 lo necesita para descifrar
fn paso_11_sha512(cuerpo: &Path, leido: &PaqueteLeido, avisar: &mut dyn FnMut(Avance)) -> Result<[u8; 7], ErrorCanal> {
    let paso = PASOS_RECEPTOR[4]; // "11 SHA-512"

    // El prefijo es parte de lo que cubre este hash, así que si viene mal, falla este paso
    let nonce = STANDARD
        .decode(&leido.encabezado.nonce)
        .map_err(|_| falla(paso, "el nonce no es base64 válido: la comunicación fue alterada"))?;
    // try_into convierte la lista a un arreglo de 7 bytes; falla si no mide exactamente 7
    let prefijo: [u8; 7] = nonce
        .try_into()
        .map_err(|_| falla(paso, "el nonce no mide 7 bytes: la comunicación fue alterada"))?;

    let calculado = hashes::sha512_hex(lector_de_bloques(cuerpo, leido, &prefijo, avisar)?)?;
    if !hashes::coincide(&leido.encabezado.sha512_cifrado, &calculado) {
        return Err(falla(paso, "el SHA-512 del mensaje cifrado no coincide: la comunicación fue alterada"));
    }
    Ok(prefijo)
}

/// Lector que entrega el prefijo y después los bloques cifrados, leídos del disco por pedazos.
// impl Read + '_ significa "algo que se puede leer y que vive mientras vivan los préstamos que recibió"
fn lector_de_bloques<'a>(
    cuerpo: &Path,
    leido: &PaqueteLeido,
    prefijo: &[u8; 7],
    avisar: &'a mut dyn FnMut(Avance),
) -> Result<impl Read + 'a, ErrorCanal> {
    let mut archivo = File::open(cuerpo)?;
    archivo.seek(SeekFrom::Start(leido.inicio_bloques))?; // Salta el largo y el JSON: se para donde empiezan los bloques
    let bloques = BufReader::new(archivo).take(leido.tam_bloques); // take deja leer solo esa cantidad de bytes
    let con_avance = ConAvance { interno: bloques, hechos: 0, total: leido.tam_bloques, avisado: 0, avisar };
    // chain pega dos lectores: primero los 7 bytes del prefijo y luego los bloques
    Ok(io::Cursor::new(*prefijo).chain(con_avance))
}

/// Envoltorio que cuenta los bytes que pasan por un lector y le avisa a la interfaz.
// <'a, R>: 'a es cuánto vive el préstamo de avisar, R es el tipo del lector de adentro
struct ConAvance<'a, R> {
    interno: R, // El lector de verdad
    hechos: u64, // Bytes leídos hasta ahora
    total: u64, // Bytes que se esperan en total
    avisado: u64, // Hasta dónde se avisó la última vez
    avisar: &'a mut dyn FnMut(Avance), // A quién avisar
}

// ConAvance cumple el trait Read: cuando le piden bytes, se los pide al interno y cuenta cuántos fueron
impl<R: Read> Read for ConAvance<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.interno.read(buf)?;
        self.hechos += n as u64;
        // Se avisa cada 1 MiB y al final, no en cada lectura chica, para no saturar la interfaz
        let al_final = n == 0 && self.avisado < self.hechos;
        if self.hechos - self.avisado >= TAM_BLOQUE as u64 || al_final {
            self.avisado = self.hechos;
            (self.avisar)(Avance::Bytes { hechos: self.hechos, total: self.total });
        }
        Ok(n)
    }
}

/// Largo máximo, en caracteres, del nombre con el que se guarda un archivo recibido.
// Windows no acepta rutas muy largas; 120 deja espacio para la carpeta y para " (n)"
const MAX_NOMBRE: usize = 120;

/// Nombre que se usa cuando del original no queda nada útil.
const NOMBRE_RESPALDO: &str = "archivo";

/// Caracteres que Windows no acepta en un nombre de archivo.
// Las diagonales también, pero esas ya se quitaron al separar la ruta
const PROHIBIDOS: &[char] = &['<', '>', ':', '"', '|', '?', '*'];

/// Nombres que Windows reserva para dispositivos, con o sin extensión.
// "con.txt" no se puede crear en Windows: abriría la consola en vez de un archivo
const RESERVADOS: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2",
    "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Deja solo un nombre de archivo, sin rutas ni caracteres peligrosos.
// Evita que un nombre como "../../x" escriba fuera de la carpeta
pub fn nombre_seguro(nombre: &str) -> String {
    // rsplit corta por la última / o \ y devuelve primero lo de la derecha: "../../x.txt" queda en "x.txt".
    // Siempre devuelve al menos un pedazo, pero unwrap_or evita un panic por si acaso
    let base = nombre.rsplit(['/', '\\']).next().unwrap_or("");

    // filter deja pasar solo los caracteres que no son de control (\n, \0…) ni prohibidos por Windows
    let sin_prohibidos: String = base.chars().filter(|c| !c.is_control() && !PROHIBIDOS.contains(c)).collect();

    // Windows borra los puntos y espacios del final, y un punto al inicio esconde el archivo. ".." queda vacío
    let recortado = recortar(quitar_orillas(&sin_prohibidos), MAX_NOMBRE);
    // Recortar pudo dejar un punto o espacio al final, así que se limpia otra vez
    let limpio = quitar_orillas(&recortado);

    if limpio.is_empty() {
        return NOMBRE_RESPALDO.to_string(); // No quedó nada útil: se usa el nombre de respaldo
    }

    // Para revisar si es reservado solo cuenta lo de antes del primer punto: "con.tar.gz" se revisa como "CON"
    let raiz = limpio.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    if RESERVADOS.contains(&raiz.as_str()) {
        return format!("_{limpio}"); // Un guion bajo al inicio basta para que Windows lo acepte como archivo normal
    }
    limpio.to_string()
}

// Quita espacios y puntos de las dos orillas del nombre
fn quitar_orillas(texto: &str) -> &str {
    texto.trim_matches(|c: char| c == ' ' || c == '.')
}

// Deja el nombre en máximo `maximo` caracteres sin perder la extensión, si es corta
fn recortar(nombre: &str, maximo: usize) -> String {
    let caracteres: Vec<char> = nombre.chars().collect(); // Se cuenta por caracteres, no por bytes: "ñ" ocupa 2 bytes
    if caracteres.len() <= maximo {
        return nombre.to_string(); // Ya cabe, no hay nada que recortar
    }

    // rposition busca el último punto. Si la extensión mide 10 o menos, se conserva, si no, se trata como parte del nombre
    let extension: Vec<char> = match caracteres.iter().rposition(|c| *c == '.') {
        Some(punto) if caracteres.len() - punto <= 11 => caracteres[punto..].to_vec(), // 11 = el punto más 10 letras
        _ => Vec::new(), // Sin extensión útil: se recorta todo parejo
    };

    let espacio = maximo - extension.len(); // Lo que le queda a la parte de antes de la extensión
    let raiz = &caracteres[..caracteres.len() - extension.len()]; // Todo menos la extensión
    raiz[..espacio.min(raiz.len())].iter().chain(extension.iter()).collect() // Raíz recortada seguida de la extensión
}

#[cfg(test)]
mod pruebas { // Solo se compila al correr los tests
    use super::*; // Trae todo lo de este archivo

    // ---------- Nombres de archivo ----------

    #[test]
    // Las rutas, de Linux o de Windows, se quitan y solo queda el nombre
    fn quita_las_rutas() {
        assert_eq!(nombre_seguro("../../etc/passwd"), "passwd");
        assert_eq!(nombre_seguro("C:\\Windows\\System32\\x.dll"), "x.dll");
        assert_eq!(nombre_seguro("carpeta/sub\\foto.png"), "foto.png");
    }

    #[test]
    // Lo que no deja un nombre útil se cambia por el de respaldo
    fn sin_nombre_usa_el_respaldo() {
        for malo in ["", ".", "..", "../", "...", "   ", "<>|", "\0\n"] {
            assert_eq!(nombre_seguro(malo), NOMBRE_RESPALDO, "entrada: {malo:?}");
        }
    }

    #[test]
    // Se quitan los caracteres de control y los que Windows no permite
    fn quita_caracteres_prohibidos() {
        assert_eq!(nombre_seguro("a<b>c:d\"e|f?g*h.txt"), "abcdefgh.txt");
        assert_eq!(nombre_seguro("a\0b\nc\td.txt"), "abcd.txt");
    }

    #[test]
    // Los nombres de dispositivos de Windows llevan un guion bajo, sin importar mayúsculas o extensión
    fn protege_los_nombres_reservados() {
        assert_eq!(nombre_seguro("con.txt"), "_con.txt");
        assert_eq!(nombre_seguro("NUL"), "_NUL");
        assert_eq!(nombre_seguro("com1.tar.gz"), "_com1.tar.gz");
        assert_eq!(nombre_seguro("Lpt9 .log"), "_Lpt9 .log");
        assert_eq!(nombre_seguro("consola.txt"), "consola.txt"); // Solo empieza parecido: no es reservado
    }

    #[test]
    // Los puntos y espacios de las orillas se quitan
    fn quita_puntos_y_espacios_de_las_orillas() {
        assert_eq!(nombre_seguro("  reporte.pdf. . "), "reporte.pdf");
        assert_eq!(nombre_seguro(".oculto"), "oculto");
    }

    #[test]
    // Un nombre larguísimo se recorta sin perder la extensión
    fn recorta_conservando_la_extension() {
        let largo = format!("{}.pdf", "a".repeat(300));
        let limpio = nombre_seguro(&largo);
        assert_eq!(limpio.chars().count(), MAX_NOMBRE);
        assert!(limpio.ends_with(".pdf"));
    }

    #[test]
    // Una "extensión" muy larga no es extensión: se recorta todo parejo
    fn una_extension_larga_se_recorta_parejo() {
        let largo = format!("nombre.{}", "x".repeat(300));
        assert_eq!(nombre_seguro(&largo).chars().count(), MAX_NOMBRE);
    }

    #[test]
    // Los acentos y la ñ se respetan, y recortarlos no rompe el texto
    fn respeta_acentos() {
        assert_eq!(nombre_seguro("canción ñandú.mp3"), "canción ñandú.mp3");
        let largo = format!("{}.txt", "ñ".repeat(200));
        assert_eq!(nombre_seguro(&largo).chars().count(), MAX_NOMBRE);
    }

    #[test]
    // Pase lo que pase, el resultado nunca sale de la carpeta ni queda vacío
    fn nunca_sale_de_la_carpeta() {
        let ataques = ["../../../Windows/win.ini", "..\\..\\x", "/etc/shadow", "C:", "\\\\servidor\\c$\\x", "a/../../b", "./."];
        for ataque in ataques {
            let limpio = nombre_seguro(ataque);
            assert!(!limpio.is_empty(), "entrada: {ataque:?}");
            assert!(!limpio.contains(['/', '\\', ':']), "entrada: {ataque:?}");
            assert!(limpio != "." && limpio != "..", "entrada: {ataque:?}");
        }
    }

    // ---------- Formato del paquete ----------

    // Escribe bytes en un archivo temporal con nombre único y regresa su ruta
    fn temporal(bytes: &[u8]) -> PathBuf {
        let ruta = std::env::temp_dir().join(format!("tsubakidrop-receptor-{}.paquete", uuid::Uuid::new_v4()));
        std::fs::write(&ruta, bytes).expect("no se pudo escribir el temporal de la prueba"); // En pruebas sí se vale tronar
        ruta
    }

    // Lee un paquete hecho de bytes y borra el temporal, pase lo que pase
    fn leer(bytes: &[u8]) -> Result<PaqueteLeido, ErrorCanal> {
        let ruta = temporal(bytes);
        let resultado = leer_encabezado(&ruta);
        let _ = std::fs::remove_file(&ruta);
        resultado
    }

    // Un encabezado con todos sus campos, como lo arma el emisor
    fn encabezado_ejemplo() -> Encabezado {
        Encabezado {
            version: VERSION,
            id: "0b6c3f6e-1d2a-4f7e-9c11-2a5d8e4b7f90".into(),
            fecha: "2026-12-06T18:00:00Z".into(),
            nonce: "AAAAAAAAAA==".into(),
            password_cifrado: "cGFzc3dvcmQ=".into(),
            sha384_original: "a".repeat(96),
            sha512_cifrado: "b".repeat(128),
            blake2_password: "c".repeat(128),
            huella_emisor: "3F2A 6C10 77E2 8489 0B41 D6E7 52A9 C3F8".into(),
            firma: "ZmlybWE=".into(),
        }
    }

    // Arma un paquete: largo del JSON, el JSON y `bloques` bytes de relleno
    fn paquete(json: &[u8], bloques: usize) -> Vec<u8> {
        let mut bytes = (json.len() as u32).to_be_bytes().to_vec();
        bytes.extend_from_slice(json);
        bytes.extend(std::iter::repeat_n(7u8, bloques)); // repeat_n da `bloques` bytes con valor 7
        bytes
    }

    // Revisa que el resultado sea un error de formato, no otro tipo de error
    fn es_formato(r: Result<PaqueteLeido, ErrorCanal>) -> bool {
        matches!(r, Err(ErrorCanal::Formato(_))) // matches! dice si un valor tiene cierta forma
    }

    #[test]
    // Un paquete bien formado se lee y se sabe dónde empiezan los bloques
    fn lee_un_paquete_correcto() {
        let json = serde_json::to_vec(&encabezado_ejemplo()).unwrap();
        let leido = leer(&paquete(&json, 64)).expect("debió leerse");
        assert_eq!(leido.encabezado, encabezado_ejemplo());
        assert_eq!(leido.inicio_bloques, 4 + json.len() as u64);
        assert_eq!(leido.tam_bloques, 64);
    }

    #[test]
    // Un archivo vacío, o con menos de 4 bytes, no trae ni el largo
    fn rechaza_un_paquete_vacio_o_muy_corto() {
        assert!(es_formato(leer(b"")));
        assert!(es_formato(leer(&[0, 0, 1])));
    }

    #[test]
    // Un largo de 0 o de más de 64 KiB se rechaza sin reservar memoria
    fn rechaza_largos_imposibles() {
        assert!(es_formato(leer(&paquete(b"", 32))));
        let mut gigante = u32::MAX.to_be_bytes().to_vec(); // Dice que el JSON mide 4 GB
        gigante.extend_from_slice(b"{}");
        assert!(es_formato(leer(&gigante)));
        let mut justo_arriba = ((MAX_ENCABEZADO + 1) as u32).to_be_bytes().to_vec();
        justo_arriba.extend(std::iter::repeat_n(b' ', MAX_ENCABEZADO + 100));
        assert!(es_formato(leer(&justo_arriba)));
    }

    #[test]
    // El encabezado dice medir más de lo que llegó
    fn rechaza_un_encabezado_cortado() {
        let json = serde_json::to_vec(&encabezado_ejemplo()).unwrap();
        let mut bytes = paquete(&json, 0);
        bytes.truncate(bytes.len() - 10); // Se le quitan los últimos 10 bytes al JSON
        assert!(es_formato(leer(&bytes)));
    }

    #[test]
    // Texto que no es JSON, o JSON al que le faltan campos
    fn rechaza_json_invalido_o_incompleto() {
        assert!(es_formato(leer(&paquete(b"hola", 32))));
        assert!(es_formato(leer(&paquete(br#"{"version":1,"id":"x"}"#, 32))));
    }

    #[test]
    // Una versión que este programa no conoce
    fn rechaza_otra_version() {
        let mut encabezado = encabezado_ejemplo();
        encabezado.version = 2;
        assert!(es_formato(leer(&paquete(&serde_json::to_vec(&encabezado).unwrap(), 32))));
    }

    #[test]
    // Sin bloques, o con menos de una etiqueta GCM, no hay nada que descifrar
    fn rechaza_un_paquete_sin_contenido() {
        let json = serde_json::to_vec(&encabezado_ejemplo()).unwrap();
        assert!(es_formato(leer(&paquete(&json, 0))));
        assert!(es_formato(leer(&paquete(&json, TAM_ETIQUETA - 1))));
        assert!(leer(&paquete(&json, TAM_ETIQUETA)).is_ok()); // Una etiqueta sola sí puede ser un mensaje vacío
    }

    #[test]
    // Basura al azar nunca hace que el programa truene: siempre es un error de formato
    fn la_basura_da_error_y_no_truena() {
        for tam in [1usize, 4, 5, 100, 4096, 70_000] {
            let basura: Vec<u8> = (0..tam).map(|_| rand::random::<u8>()).collect();
            assert!(es_formato(leer(&basura)), "tamaño {tam}");
        }
    }

    // ---------- Pasos 9 a 11, con paquetes reales del emisor ----------

    use crate::emisor_flujo::{armar_paquete, Contenido}; // El emisor de Julián arma los paquetes de prueba
    use std::sync::OnceLock; // Valor que se calcula una sola vez y se comparte entre pruebas

    // Llaves del emisor, del receptor y de un tercer equipo. Se generan una sola vez porque tarda
    fn llaves() -> &'static (Identidad, Identidad, Identidad) {
        static LLAVES: OnceLock<(Identidad, Identidad, Identidad)> = OnceLock::new();
        LLAVES.get_or_init(|| {
            let nueva = || {
                let dir = std::env::temp_dir().join(format!("tsubakidrop-llaves-{}", uuid::Uuid::new_v4()));
                Identidad::cargar_o_generar(&dir).expect("no se pudieron generar las llaves de prueba")
            };
            (nueva(), nueva(), nueva())
        })
    }

    // Arma un paquete real para la llave pública `para` y regresa su ruta
    fn paquete_real(contenido: &Contenido, para: &RsaPublicKey) -> PathBuf {
        let (emisor, _, _) = llaves(); // El _ ignora las otras dos llaves
        let destino = std::env::temp_dir().join(format!("tsubakidrop-real-{}.paquete", uuid::Uuid::new_v4()));
        armar_paquete(contenido, para, emisor, &destino, &mut |_| {}).expect("el emisor no pudo armar el paquete");
        destino
    }

    // Un mensaje de texto dirigido al receptor de las pruebas
    fn paquete_para_receptor() -> PathBuf {
        paquete_real(&Contenido::Texto("hola desde el emisor".into()), &llaves().1.publica)
    }

    // Cambia el encabezado de un paquete ya armado, como lo haría alguien en medio con Burp
    fn alterar_encabezado(ruta: &Path, cambio: impl FnOnce(&mut Encabezado)) {
        let bytes = std::fs::read(ruta).unwrap();
        let largo = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        let mut encabezado: Encabezado = serde_json::from_slice(&bytes[4..4 + largo]).unwrap();
        cambio(&mut encabezado); // Aquí se hace la alteración que pidió la prueba
        let json = serde_json::to_vec(&encabezado).unwrap();
        let mut nuevo = (json.len() as u32).to_be_bytes().to_vec();
        nuevo.extend_from_slice(&json);
        nuevo.extend_from_slice(&bytes[4 + largo..]); // Los bloques se quedan igual
        std::fs::write(ruta, nuevo).unwrap();
    }

    // Invierte los bits de un byte de los bloques cifrados
    fn alterar_bloque(ruta: &Path, posicion: u64) {
        let leido = leer_encabezado(ruta).unwrap();
        let mut bytes = std::fs::read(ruta).unwrap();
        bytes[(leido.inicio_bloques + posicion) as usize] ^= 0xFF; // ^ es XOR: 0xFF invierte los 8 bits
        std::fs::write(ruta, bytes).unwrap();
    }

    // Corre los pasos 9, 10 y 11 en orden, como lo hará procesar
    fn validar_9_a_11(ruta: &Path, privada: &RsaPrivateKey) -> Result<(Zeroizing<[u8; 32]>, [u8; 7]), ErrorCanal> {
        let leido = leer_encabezado(ruta)?;
        let password = paso_9_blake2(&leido.encabezado)?;
        let llave = paso_10_extraccion(&password, privada)?;
        let prefijo = paso_11_sha512(ruta, &leido, &mut |_| {})?;
        Ok((llave, prefijo))
    }

    // Dice en qué paso falló una validación, o None si fue otro tipo de error o no falló
    fn paso_fallido(r: &Result<(Zeroizing<[u8; 32]>, [u8; 7]), ErrorCanal>) -> Option<String> {
        match r {
            Err(ErrorCanal::Validacion { paso, .. }) => Some(paso.clone()), // .. ignora el motivo
            _ => None,
        }
    }

    #[test]
    // Un paquete sin alterar pasa los tres pasos
    fn un_paquete_correcto_pasa_9_a_11() {
        let ruta = paquete_para_receptor();
        let r = validar_9_a_11(&ruta, &llaves().1.privada);
        let _ = std::fs::remove_file(&ruta);
        assert!(r.is_ok(), "debió pasar: {:?}", r.err());
    }

    #[test]
    // Si se cambia la contraseña cifrada, Blake2 lo detecta en el paso 9
    fn alterar_la_contrasena_cifrada_falla_en_el_9() {
        let ruta = paquete_para_receptor();
        alterar_encabezado(&ruta, |e| {
            let mut password = STANDARD.decode(&e.password_cifrado).unwrap();
            password[0] ^= 1; // Se cambia un solo bit
            e.password_cifrado = STANDARD.encode(password);
        });
        let r = validar_9_a_11(&ruta, &llaves().1.privada);
        let _ = std::fs::remove_file(&ruta);
        assert_eq!(paso_fallido(&r).as_deref(), Some("9 Blake2"));
    }

    #[test]
    // Una contraseña que ya ni siquiera es base64 también falla en el 9, no como error de formato
    fn una_contrasena_que_no_es_base64_falla_en_el_9() {
        let ruta = paquete_para_receptor();
        alterar_encabezado(&ruta, |e| e.password_cifrado = "@@ no es base64 @@".into());
        let r = validar_9_a_11(&ruta, &llaves().1.privada);
        let _ = std::fs::remove_file(&ruta);
        assert_eq!(paso_fallido(&r).as_deref(), Some("9 Blake2"));
    }

    #[test]
    // Un paquete cerrado para otro equipo pasa Blake2, pero no se puede abrir: falla en el 10
    fn un_paquete_para_otro_equipo_falla_en_el_10() {
        let ruta = paquete_real(&Contenido::Texto("no es para ti".into()), &llaves().2.publica);
        let r = validar_9_a_11(&ruta, &llaves().1.privada);
        let _ = std::fs::remove_file(&ruta);
        assert_eq!(paso_fallido(&r).as_deref(), Some("10 Extracción"));
    }

    #[test]
    // Un byte cambiado en los bloques cifrados lo detecta el SHA-512 del paso 11
    fn alterar_el_cifrado_falla_en_el_11() {
        let ruta = paquete_para_receptor();
        alterar_bloque(&ruta, 3);
        let r = validar_9_a_11(&ruta, &llaves().1.privada);
        let _ = std::fs::remove_file(&ruta);
        assert_eq!(paso_fallido(&r).as_deref(), Some("11 SHA-512"));
    }

    #[test]
    // El prefijo del nonce también está cubierto por el SHA-512
    fn alterar_el_nonce_falla_en_el_11() {
        let ruta = paquete_para_receptor();
        alterar_encabezado(&ruta, |e| {
            let mut nonce = STANDARD.decode(&e.nonce).unwrap();
            nonce[0] ^= 1;
            e.nonce = STANDARD.encode(nonce);
        });
        let r = validar_9_a_11(&ruta, &llaves().1.privada);
        let _ = std::fs::remove_file(&ruta);
        assert_eq!(paso_fallido(&r).as_deref(), Some("11 SHA-512"));

        let ruta = paquete_para_receptor();
        alterar_encabezado(&ruta, |e| e.nonce = STANDARD.encode([1u8, 2, 3])); // Un nonce de 3 bytes en vez de 7
        let r = validar_9_a_11(&ruta, &llaves().1.privada);
        let _ = std::fs::remove_file(&ruta);
        assert_eq!(paso_fallido(&r).as_deref(), Some("11 SHA-512"));
    }

    #[test]
    // Mientras calcula el SHA-512, el paso 11 le avisa a la interfaz cuántos bytes lleva
    fn el_paso_11_avisa_el_avance() {
        let archivo = std::env::temp_dir().join(format!("tsubakidrop-grande-{}.bin", uuid::Uuid::new_v4()));
        std::fs::write(&archivo, vec![42u8; 3 * TAM_BLOQUE + 10]).unwrap(); // Poco más de 3 MiB
        let ruta = paquete_real(&Contenido::Archivo(archivo.clone()), &llaves().1.publica);
        let leido = leer_encabezado(&ruta).unwrap();
        let mut avisos = Vec::new();
        let r = paso_11_sha512(&ruta, &leido, &mut |a| avisos.push(a)); // La closure guarda cada aviso
        let _ = std::fs::remove_file(&ruta);
        let _ = std::fs::remove_file(&archivo);
        assert!(r.is_ok());
        assert!(avisos.len() >= 3, "avisó {} veces", avisos.len()); // Al menos uno por MiB
        assert_eq!(avisos.last(), Some(&Avance::Bytes { hechos: leido.tam_bloques, total: leido.tam_bloques }));
    }
}
