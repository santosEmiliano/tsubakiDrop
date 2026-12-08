//! Pasos 2 a 6 de la rúbrica más la firma.

use crate::codificacion::lp; // Para anteponer el largo al nombre del archivo
use crate::cripto::rsa_llaves::{self, Identidad}; // Las llaves de este equipo y las funciones de RSA
use crate::cripto::{camellia_gcm, hashes}; // El cifrado por bloques y los hashes
use crate::error::ErrorCanal; // El tipo de error de error.rs
use crate::evento::{Avance, Evento, PASOS_EMISOR}; // Avisos para la interfaz y los nombres de los pasos
use crate::paquete::{Encabezado, MAX_CONTENIDO, MAX_ENCABEZADO, TAM_BLOQUE, TAM_ETIQUETA, VERSION}; // Formato del paquete
use base64::{engine::general_purpose::STANDARD, Engine}; // Base64 estándar para los campos binarios del JSON
use chrono::{SecondsFormat, Utc}; // Fecha y hora en UTC
use rsa::RsaPublicKey; // Llave pública del receptor
use rand::{rngs::OsRng, RngCore}; // Bytes al azar del sistema operativo; RngCore da fill_bytes
use std::fs::{self, File, OpenOptions}; // Archivos; OpenOptions permite create_new
use std::io::{self, BufReader, BufWriter, Read, Write}; // Leer y escribir con búfer
use std::path::{Path, PathBuf}; // Path es una ruta prestada, PathBuf es una ruta propia
use std::time::SystemTime; // Una fecha y hora del sistema, como la de última modificación de un archivo
use zeroize::Zeroizing; // Envoltorio que llena de ceros lo que guarda cuando deja de usarse

// Lo que se va a enviar, solo una de las dos opciones
pub enum Contenido {
    Texto(String), // Un mensaje escrito
    Archivo(PathBuf), // Un archivo, se guarda su ruta, no su contenido
}

/// Deja el paquete completo en destino, listo para enviarse
// Hace todo el trabajo del emisor y escribe el paquete en un archivo. No lo envía
pub fn armar_paquete(
    contenido: &Contenido, // Qué enviar
    publica_receptor: &RsaPublicKey, // Con ella se cifra la llave de Camellia
    emisor: &Identidad, // Con su privada se firma
    destino: &Path, // Dónde dejar el paquete armado
    avisar: &mut dyn FnMut(Avance), // Función a la que se le reporta cada paso y el avance
) -> Result<(), ErrorCanal> {
    let temporal = ruta_temporal(destino); // Aquí se guardan los bloques cifrados mientras se calculan los hashes
    let mut paso_actual = PASOS_EMISOR[0]; // Se va actualizando, así si algo falla sabemos en qué paso fue

    // El destino debe ser un archivo nuevo: Si ya hay algo ahí (o es el mismo archivo que se envía),
    // se da error antes de empezar y sin tocarlo
    let resultado = if destino.exists() {
        Err(ErrorCanal::Io(format!("ya existe un archivo en {}, no se sobrescribe", destino.display())))
    } else {
        // Todo el trabajo está en `armar`. Aquí solo se limpia y se avisa, pase lo que pase
        armar(contenido, publica_receptor, emisor, destino, &temporal, &mut paso_actual, avisar)
    };

    // El temporal se borra siempre. Solo se borra si existe, y su nombre es único: Nunca es un archivo ajeno
    let _ = fs::remove_file(&temporal);
    if let Err(e) = &resultado { // if let entra solo si resultado es un Err
        // El paquete a medias ya lo borró escribir_paquete, que es el único que lo crea
        avisar(Avance::Paso(Evento::fallo(paso_actual, e.to_string()))); // La interfaz marca en rojo el paso que falló
    }
    resultado
}

// Los pasos en orden. "paso" es &mut para ir anotando en cuál vamos
// paso 1 Preparamos el paquete
fn armar(
    contenido: &Contenido,
    publica_receptor: &RsaPublicKey,
    emisor: &Identidad,
    destino: &Path,
    temporal: &Path,
    paso: &mut &'static str, // Una referencia modificable a un texto fijo del programa
    avisar: &mut dyn FnMut(Avance),
) -> Result<(), ErrorCanal> {
    // 1.- revisar qué se va a enviar 
    *paso = PASOS_EMISOR[0]; // El * entra a la referencia para cambiar el valor de afuera
    let (nombre, tamano, estado) = capturar(contenido)?; // estado: cómo estaba el archivo, para revisar después que no cambió
    // Antes de escribir nada se revisa que quepa en el disco, para no fallar a la mitad de un archivo de 2 GB
    comprobar_espacio(destino, espacio_necesario(tamano, nombre.len() as u64))?;
    let descripcion = if nombre.is_empty() { "mensaje de texto".to_string() } else { format!("archivo \"{nombre}\"") };
    avisar(Avance::Paso(Evento::ok(*paso, format!("{descripcion}, {tamano} bytes"))));

    // 2.- SHA-384: huella del contenido original, sin el nombre
    *paso = PASOS_EMISOR[1];
    let sha384_original = hashes::sha384_hex(ConAvance::nuevo(abrir(contenido)?, tamano, avisar))?;
    avisar(Avance::Paso(Evento::ok(*paso, sha384_original.clone()))); // clone porque el texto también va al encabezado

    // 3.- Cifrado: Camellia-GCM para el contenido y RSA para la llave 
    *paso = PASOS_EMISOR[2];
    // Llave nueva al azar para este mensaje, nunca se reutiliza. Zeroizing la sobrescribe con ceros al terminar la
    // función, así no se queda en la memoria RAM donde otro programa o un volcado de memoria podría encontrarla
    // Los bytes al azar se escriben directo dentro del Zeroizing: Así no queda ninguna copia suelta en la pila
    let mut llave = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut llave[..]); // OsRng: el generador del sistema operativo, apto para criptografía
    let prefijo: [u8; 7] = rand::random(); // Prefijo del nonce, también nuevo
    let id = uuid::Uuid::new_v4().to_string(); // Identificador único del envío
    let fecha = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

    // El aad se calcula igual que en Encabezado::aad: version, id y fecha. Se arma aquí porque el encabezado aún no existe
    let aad = lp(&[VERSION.to_string().as_bytes(), id.as_bytes(), fecha.as_bytes()]);

    // El texto claro es lp(nombre) seguido del contenido. chain pega dos lectores
    let claro = io::Cursor::new(lp(&[nombre.as_bytes()])).chain(ConAvance::nuevo(abrir(contenido)?, tamano, avisar));
    // create_new falla si ya existe: Así nunca se escribe encima de otro archivo
    let salida = BufWriter::new(OpenOptions::new().write(true).create_new(true).open(temporal)?); // BufWriter junta escrituras chicas
    camellia_gcm::cifrar(&llave, &prefijo, &aad, claro, salida)?;

    // El archivo se leyó dos veces (SHA-384 y cifrado). Si alguien lo cambió en medio, el hash no correspondería a lo cifrado
    comprobar_sin_cambios(contenido, &estado)?;

    // La llave de Camellia se cierra con la pública del receptor: solo su privada la abre
    let password_cifrado = rsa_llaves::cifrar_oaep(publica_receptor, &llave[..])?; // [..] presta los 32 bytes como lista de bytes &[u8]
    avisar(Avance::Paso(Evento::ok(*paso, "contenido con Camellia-256-GCM, llave con RSA-OAEP")));

    // 4.- huella del prefijo seguido de los bloques cifrados
    *paso = PASOS_EMISOR[3];
    let tamano_cifrado = fs::metadata(temporal)?.len(); // Cuánto mide el temporal, para el avance
    let bloques = BufReader::new(File::open(temporal)?);
    let prefijo_y_bloques = io::Cursor::new(prefijo).chain(ConAvance::nuevo(bloques, tamano_cifrado, avisar));
    let sha512_cifrado = hashes::sha512_hex(prefijo_y_bloques)?;
    avisar(Avance::Paso(Evento::ok(*paso, sha512_cifrado.clone())));

    // 5.- Blake2: huella de la contraseña cifrada
    *paso = PASOS_EMISOR[4];
    let blake2_password = hashes::blake2b_hex(&password_cifrado);
    avisar(Avance::Paso(Evento::ok(*paso, blake2_password.clone())));

    // 6.- Frma: el emisor firma todos los campos con su privada
    *paso = PASOS_EMISOR[5];
    let mut encabezado = Encabezado {
        version: VERSION,
        id,
        fecha,
        nonce: STANDARD.encode(prefijo), // Los binarios viajan en base64
        password_cifrado: STANDARD.encode(&password_cifrado),
        sha384_original,
        sha512_cifrado,
        blake2_password,
        huella_emisor: rsa_llaves::huella(&emisor.publica),
        firma: String::new(), // Vacía por ahora: bytes_para_firmar no la incluye
    };
    let firma = rsa_llaves::firmar_pss(&emisor.privada, &encabezado.bytes_para_firmar())?;
    encabezado.firma = STANDARD.encode(firma);

    escribir_paquete(&encabezado, temporal, destino)?; // Junta encabezado y bloques en el archivo final
    avisar(Avance::Paso(Evento::ok(*paso, format!("firmado con la llave {}", encabezado.huella_emisor))));
    Ok(())
}

// Lo que se recuerda de un archivo al capturarlo, para comprobar al final que nadie lo cambió
#[derive(Debug, PartialEq)] // Se puede imprimir y comparar con ==
struct EstadoArchivo {
    tamano: u64, // Bytes que medía
    modificado: Option<SystemTime>, // Cuándo se modificó por última vez. None si el sistema no lo informa
}

impl EstadoArchivo {
    // Lee el estado actual del archivo en el disco
    fn leer(ruta: &Path) -> Result<Self, ErrorCanal> {
        let datos = fs::metadata(ruta)?;
        // .ok() convierte el Result en Option: si el sistema no da la fecha, queda None en vez de error
        Ok(Self { tamano: datos.len(), modificado: datos.modified().ok() })
    }
}

// Paso 2 devuelve el nombre del archivo (vacío en un texto), cuántos bytes mide el contenido
// y el estado del archivo (None en un texto, porque un texto en memoria no puede cambiar solo)
fn capturar(contenido: &Contenido) -> Result<(String, u64, Option<EstadoArchivo>), ErrorCanal> {
    match contenido {
        Contenido::Texto(texto) => Ok((String::new(), texto.len() as u64, None)), // len da los bytes del texto
        Contenido::Archivo(ruta) => {
            let datos = fs::metadata(ruta)?; // Información del archivo
            if !datos.is_file() {
                return Err(ErrorCanal::Formato(format!("{} no es un archivo", ruta.display())));
            }
            if datos.len() > MAX_CONTENIDO {
                return Err(ErrorCanal::Formato(format!("el archivo mide {} bytes, el máximo es 4 GiB", datos.len())));
            }
            // file_name da solo el nombre, sin la carpeta. to_string_lossy cambia por "?" lo que no sea texto válido
            let nombre = ruta.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            Ok((nombre, datos.len(), Some(EstadoArchivo::leer(ruta)?)))
        }
    }
}

// Cuántos bytes de disco hacen falta para armar el paquete.
// El temporal con los bloques y el paquete final existen al mismo tiempo, por eso se cuenta el cifrado dos veces
fn espacio_necesario(tamano: u64, largo_nombre: u64) -> u64 {
    let claro = 4 + largo_nombre + tamano; // lp(nombre) son 4 bytes de largo más el nombre, y luego el contenido
    let bloques = claro.div_ceil(TAM_BLOQUE as u64).max(1); // div_ceil divide redondeando hacia arriba; mínimo un bloque
    let cifrado = claro + bloques * TAM_ETIQUETA as u64; // Cada bloque suma su etiqueta de 16 bytes
    // saturating_mul y saturating_add no se desbordan: si el número no cabe en u64, se quedan en el máximo
    cifrado.saturating_mul(2).saturating_add(4 + MAX_ENCABEZADO as u64) // Más el largo del encabezado y el encabezado
}

// Da error si en el disco del destino no hay al menos `necesario` bytes libres
fn comprobar_espacio(destino: &Path, necesario: u64) -> Result<(), ErrorCanal> {
    // parent da la carpeta del destino. Si es una ruta sin carpeta, como "paquete.bin", se usa la carpeta actual "."
    let carpeta = match destino.parent() {
        Some(c) if !c.as_os_str().is_empty() => c,
        _ => Path::new("."),
    };
    let libre = fs4::available_space(carpeta)?; // Bytes que este usuario todavía puede usar en ese disco
    if libre < necesario {
        // Se muestra en MiB (1 MiB = 1 048 576 bytes) para que se entienda en la interfaz
        return Err(ErrorCanal::Io(format!(
            "no hay espacio en el disco: se necesitan {} MiB y hay {} MiB libres",
            necesario.div_ceil(1 << 20), // 1 << 20 es 2 elevado a la 20, o sea 1 MiB
            libre / (1 << 20)
        )));
    }
    Ok(())
}

// Da error si el archivo ya no mide lo mismo o se modificó desde que se capturó
fn comprobar_sin_cambios(contenido: &Contenido, antes: &Option<EstadoArchivo>) -> Result<(), ErrorCanal> {
    // if let con dos patrones a la vez: solo entra si es un archivo Y se guardó su estado
    if let (Contenido::Archivo(ruta), Some(antes)) = (contenido, antes) {
        if EstadoArchivo::leer(ruta)? != *antes { // El * saca el valor de la referencia para compararlo
            return Err(ErrorCanal::Formato("el archivo cambió mientras se preparaba el envío, inténtalo de nuevo".to_string()));
        }
    }
    Ok(())
}

// Abre el contenido para leerlo desde el principio. Se llama dos veces: una para el SHA-384 y otra para cifrar.
fn abrir(contenido: &Contenido) -> Result<Box<dyn Read + '_>, ErrorCanal> {
    Ok(match contenido {
        Contenido::Texto(texto) => Box::new(texto.as_bytes()), // Los bytes de un texto ya se pueden leer
        Contenido::Archivo(ruta) => Box::new(BufReader::with_capacity(TAM_BLOQUE, File::open(ruta)?)), // Lee de a 1 MiB
    })
}

// Escribe [u32 largo][encabezado JSON][bloques] en el destino, copiando los bloques del temporal
fn escribir_paquete(encabezado: &Encabezado, temporal: &Path, destino: &Path) -> Result<(), ErrorCanal> {
    let json = serde_json::to_vec(encabezado).map_err(|e| ErrorCanal::Formato(format!("no se pudo armar el encabezado: {e}")))?;
    if json.len() > MAX_ENCABEZADO {
        return Err(ErrorCanal::Formato("el encabezado mide más de 64 KiB".to_string()));
    }

    // create_new falla si el destino ya existe: Nunca se sobrescribe un archivo de la persona
    let archivo = OpenOptions::new().write(true).create_new(true).open(destino)?;
    // Desde aquí el destino es nuestro: Si algo falla, se borra para no dejar un paquete a medias
    let resultado = (|| -> io::Result<()> {
        let mut salida = BufWriter::new(archivo);
        salida.write_all(&(json.len() as u32).to_be_bytes())?; // El largo del JSON en 4 bytes big-endian
        salida.write_all(&json)?;
        io::copy(&mut File::open(temporal)?, &mut salida)?; // copy pasa todo el temporal al destino por pedazos
        salida.flush() // Se asegura de que todo llegó al disco antes de decir que terminó
    })(); // Un closure que se llama en el momento: Junta los ? en un solo resultado
    if resultado.is_err() {
        let _ = fs::remove_file(destino);
    }
    Ok(resultado?)
}

// El temporal va junto al destino, con un uuid para que nunca choque con otro:
// "paquete.bin" → "paquete.bin.<uuid>.bloques.tmp"
fn ruta_temporal(destino: &Path) -> PathBuf {
    let mut nombre = destino.as_os_str().to_owned(); // Copia la ruta como texto del sistema
    nombre.push(format!(".{}.bloques.tmp", uuid::Uuid::new_v4()));
    PathBuf::from(nombre)
}

// Envuelve un lector y va avisando a la interfaz cuántos bytes lleva, para la barra de avance.
// <'a, R> significa: 'a es cuánto vive la función avisar prestada, R es el tipo del lector envuelto
struct ConAvance<'a, R> {
    interno: R, // El lector de verdad
    hechos: u64, // Bytes leídos hasta ahora
    total: u64, // Bytes que se esperan en total
    avisado: u64, // Hasta dónde se avisó la última vez
    avisar: &'a mut dyn FnMut(Avance),
}

impl<'a, R: Read> ConAvance<'a, R> {
    fn nuevo(interno: R, total: u64, avisar: &'a mut dyn FnMut(Avance)) -> Self {
        Self { interno, hechos: 0, total, avisado: 0, avisar }
    }
}

// ConAvance cumple Read: cuando alguien le pide bytes, se los pide al interno y cuenta cuántos fueron
impl<R: Read> Read for ConAvance<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.interno.read(buf)?;
        self.hechos += n as u64;
        // Se avisa cada 1 MiB y al final, no en cada lectura, para no saturar la interfaz
        let al_final = n == 0 && self.avisado < self.hechos;
        if self.hechos - self.avisado >= TAM_BLOQUE as u64 || al_final {
            self.avisado = self.hechos;
            (self.avisar)(Avance::Bytes { hechos: self.hechos.min(self.total), total: self.total }); // min por si el archivo creció mientras se leía
        }
        Ok(n)
    }
}

#[cfg(test)] // Solo se compila al correr los tests
mod pruebas {
    use super::*; // Trae todo lo de este archivo
    use crate::codificacion::lp; // Para comparar el nombre del archivo con su largo
    use crate::cripto::{camellia_gcm, hashes, rsa_llaves}; // Las piezas que el receptor usaría para abrir el paquete
    use crate::evento::PASOS_EMISOR; // Los nombres de los pasos, en orden
    use crate::paquete::{Encabezado, MAX_ENCABEZADO, TAM_BLOQUE, VERSION};
    use base64::{engine::general_purpose::STANDARD, Engine}; // Para decodificar los campos en base64
    use std::sync::OnceLock; // Valor que se calcula una sola vez y se comparte entre pruebas

    // Las llaves del emisor y del receptor se generan una sola vez porque tarda
    fn llaves() -> &'static (Identidad, Identidad) {
        static LLAVES: OnceLock<(Identidad, Identidad)> = OnceLock::new();
        LLAVES.get_or_init(|| {
            let emisor = Identidad::cargar_o_generar(&carpeta_temporal()).unwrap();
            let receptor = Identidad::cargar_o_generar(&carpeta_temporal()).unwrap();
            (emisor, receptor)
        })
    }

    // Carpeta temporal nueva con nombre al azar, para que las pruebas no choquen
    fn carpeta_temporal() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tsubakidrop-prueba-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    // Arma un paquete y devuelve todos los avisos que mandó, o el error
    fn armar(contenido: &Contenido, destino: &Path) -> (Result<(), ErrorCanal>, Vec<Avance>) {
        let (emisor, receptor) = llaves();
        let mut avisos = Vec::new();
        // La closure guarda cada aviso en el vector para revisarlos después
        let r = armar_paquete(contenido, &receptor.publica, emisor, destino, &mut |a| avisos.push(a));
        (r, avisos)
    }

    // Abre el paquete como lo haría el receptor, comprobando cada campo.
    // Devuelve el encabezado, el nombre del archivo y el contenido descifrado
    fn abrir(ruta: &Path) -> (Encabezado, String, Vec<u8>) {
        let (emisor, receptor) = llaves();
        let bytes = std::fs::read(ruta).unwrap();

        // Formato: [u32 con el largo][JSON][bloques]
        let largo = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        assert!(largo <= MAX_ENCABEZADO);
        let enc: Encabezado = serde_json::from_slice(&bytes[4..4 + largo]).unwrap();
        let bloques = &bytes[4 + largo..];

        // Campos simples
        assert_eq!(enc.version, VERSION);
        assert!(uuid::Uuid::parse_str(&enc.id).is_ok());
        let fecha = chrono::DateTime::parse_from_rfc3339(&enc.fecha).unwrap();
        assert!((chrono::Utc::now() - fecha.with_timezone(&chrono::Utc)).num_minutes().abs() < 5);
        assert_eq!(enc.huella_emisor, rsa_llaves::huella(&emisor.publica));

        // Firma: con la pública del emisor sobre todos los campos menos la firma
        let firma = STANDARD.decode(&enc.firma).unwrap();
        rsa_llaves::verificar_pss(&emisor.publica, &enc.bytes_para_firmar(), &firma).unwrap();

        // Paso 6: Blake2 de la contraseña cifrada
        let password_cifrado = STANDARD.decode(&enc.password_cifrado).unwrap();
        assert_eq!(enc.blake2_password, hashes::blake2b_hex(&password_cifrado));

        // La contraseña se abre con la privada del receptor y mide 32 bytes
        let llave: [u8; 32] = rsa_llaves::descifrar_oaep(&receptor.privada, &password_cifrado).unwrap().try_into().unwrap();

        // Paso 5: SHA-512 del prefijo seguido de los bloques
        let prefijo: [u8; 7] = STANDARD.decode(&enc.nonce).unwrap().try_into().unwrap();
        let mut prefijo_y_bloques = prefijo.to_vec();
        prefijo_y_bloques.extend_from_slice(bloques);
        assert_eq!(enc.sha512_cifrado, hashes::sha512_hex(&prefijo_y_bloques[..]).unwrap());

        // Paso 4: los bloques se descifran con la llave, el prefijo y el aad
        let mut claro = Vec::new();
        camellia_gcm::descifrar(&llave, &prefijo, &enc.aad(), bloques, &mut claro).unwrap();

        // El texto claro es lp(nombre) || contenido
        let largo_nombre = u32::from_be_bytes(claro[..4].try_into().unwrap()) as usize;
        let nombre = String::from_utf8(claro[4..4 + largo_nombre].to_vec()).unwrap();
        let contenido = claro[4 + largo_nombre..].to_vec();
        assert_eq!(&claro[..4 + largo_nombre], &lp(&[nombre.as_bytes()])[..]);

        // Paso 3: SHA-384 solo del contenido, sin el nombre
        assert_eq!(enc.sha384_original, hashes::sha384_hex(&contenido[..]).unwrap());

        (enc, nombre, contenido)
    }

    #[test]
    // Un mensaje de texto se arma bien: el nombre va vacío y el contenido es el texto
    fn texto_ida_y_vuelta() {
        let dir = carpeta_temporal();
        let destino = dir.join("paquete.bin");
        let (r, _) = armar(&Contenido::Texto("hola, Harim".into()), &destino);
        r.unwrap();
        let (_, nombre, contenido) = abrir(&destino);
        assert_eq!(nombre, "");
        assert_eq!(contenido, b"hola, Harim");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Un archivo de más de un bloque se arma bien y conserva su nombre
    fn archivo_ida_y_vuelta() {
        let dir = carpeta_temporal();
        let original = dir.join("reporte final.pdf");
        let datos: Vec<u8> = (0..TAM_BLOQUE + 123).map(|i| (i % 251) as u8).collect();
        std::fs::write(&original, &datos).unwrap();
        let destino = dir.join("paquete.bin");

        let (r, _) = armar(&Contenido::Archivo(original), &destino);
        r.unwrap();
        let (_, nombre, contenido) = abrir(&destino);
        assert_eq!(nombre, "reporte final.pdf");
        assert_eq!(contenido, datos);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Un archivo vacío también se puede enviar
    fn archivo_vacio() {
        let dir = carpeta_temporal();
        let original = dir.join("vacio.txt");
        std::fs::write(&original, b"").unwrap();
        let destino = dir.join("paquete.bin");
        let (r, _) = armar(&Contenido::Archivo(original), &destino);
        r.unwrap();
        assert!(abrir(&destino).2.is_empty()); // .2 es el tercer valor que devuelve abrir: el contenido
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Los pasos se avisan en el orden de la rúbrica, todos bien, y el avance en bytes llega al total
    fn avisa_los_pasos_en_orden() {
        let dir = carpeta_temporal();
        let (r, avisos) = armar(&Contenido::Texto("hola".into()), &dir.join("paquete.bin"));
        r.unwrap();

        // filter_map se queda solo con los avisos de tipo Paso y saca su evento
        let pasos: Vec<Evento> = avisos.iter().filter_map(|a| match a { Avance::Paso(e) => Some(e.clone()), _ => None }).collect();
        let nombres: Vec<&str> = pasos.iter().map(|e| e.paso.as_str()).collect();
        assert_eq!(nombres, PASOS_EMISOR);
        assert!(pasos.iter().all(|e| e.ok));

        // Cada aviso de bytes nunca pasa del total, y alguno llega justo al total
        let bytes: Vec<(u64, u64)> = avisos.iter().filter_map(|a| match a { Avance::Bytes { hechos, total } => Some((*hechos, *total)), _ => None }).collect();
        assert!(bytes.iter().all(|(h, t)| h <= t));
        assert!(bytes.iter().any(|(h, t)| h == t));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Al terminar solo queda el paquete: el temporal de los bloques se borró
    fn no_deja_temporales() {
        let dir = carpeta_temporal();
        let (r, _) = armar(&Contenido::Texto("hola".into()), &dir.join("paquete.bin"));
        r.unwrap();
        let archivos: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(archivos, vec![std::ffi::OsString::from("paquete.bin")]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Un archivo que no existe da error en el paso 2, lo avisa y no deja nada en la carpeta
    fn archivo_inexistente_falla_en_la_captura() {
        let dir = carpeta_temporal();
        let (r, avisos) = armar(&Contenido::Archivo(dir.join("no-existe.txt")), &dir.join("paquete.bin"));
        assert!(r.is_err());
        assert!(matches!(avisos.last(), Some(Avance::Paso(e)) if e.paso == "2 Captura" && !e.ok)); // matches! revisa si el valor tiene esa forma
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Si el archivo cambia después de capturarlo, se detecta; si sigue igual, pasa
    fn detecta_un_archivo_que_cambio() {
        let dir = carpeta_temporal();
        let ruta = dir.join("nota.txt");
        std::fs::write(&ruta, b"version original").unwrap();
        let contenido = Contenido::Archivo(ruta.clone());

        let (_, _, estado) = capturar(&contenido).unwrap(); // Lo que se recuerda del archivo en el paso 2
        assert!(comprobar_sin_cambios(&contenido, &estado).is_ok()); // Nadie lo tocó
        std::fs::write(&ruta, b"alguien lo cambio a la mitad del envio").unwrap();
        assert!(comprobar_sin_cambios(&contenido, &estado).is_err()); // Ahora mide distinto
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // El espacio necesario cuenta el temporal y el paquete final, que existen al mismo tiempo
    fn calcula_el_espacio_necesario() {
        // Vacío: lp del nombre (4 bytes) + una etiqueta (16), dos veces, más el largo y el encabezado máximo
        assert_eq!(espacio_necesario(0, 0), 2 * (4 + 16) + 4 + MAX_ENCABEZADO as u64);
        // Con el nombre, 1 MiB de contenido ya no cabe en un bloque: son dos etiquetas
        let claro = TAM_BLOQUE as u64 + 4 + 5;
        assert_eq!(espacio_necesario(TAM_BLOQUE as u64, 5), 2 * (claro + 2 * 16) + 4 + MAX_ENCABEZADO as u64);
    }

    #[test]
    // Si no alcanza el espacio da error; si sobra, pasa
    fn revisa_el_espacio_libre() {
        let dir = carpeta_temporal();
        assert!(comprobar_espacio(&dir.join("paquete.bin"), 1).is_ok()); // 1 byte siempre cabe
        assert!(comprobar_espacio(&dir.join("paquete.bin"), u64::MAX).is_err()); // Ningún disco tiene tanto
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Una carpeta no se puede enviar como archivo
    fn una_carpeta_no_es_un_archivo() {
        let dir = carpeta_temporal();
        let (r, _) = armar(&Contenido::Archivo(dir.clone()), &dir.join("paquete.bin"));
        assert!(r.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Dos envíos del mismo texto tienen id, nonce y contraseña distintos: nada se reutiliza
    fn cada_envio_es_unico() {
        let dir = carpeta_temporal();
        let (a, b) = (dir.join("a.bin"), dir.join("b.bin"));
        armar(&Contenido::Texto("igual".into()), &a).0.unwrap();
        armar(&Contenido::Texto("igual".into()), &b).0.unwrap();
        let (ea, _, _) = abrir(&a);
        let (eb, _, _) = abrir(&b);
        assert_ne!(ea.id, eb.id);
        assert_ne!(ea.nonce, eb.nonce);
        assert_ne!(ea.password_cifrado, eb.password_cifrado);
        assert_eq!(ea.sha384_original, eb.sha384_original); // El original sí es el mismo
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Si en el destino ya hay un archivo, se da error y ese archivo queda intacto
    fn no_sobrescribe_ni_borra_un_archivo_que_ya_existe() {
        let dir = carpeta_temporal();
        let destino = dir.join("paquete.bin");
        std::fs::write(&destino, b"importante").unwrap();
        let (r, _) = armar(&Contenido::Texto("hola".into()), &destino);
        assert!(r.is_err());
        assert_eq!(std::fs::read(&destino).unwrap(), b"importante");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1); // Tampoco quedó un temporal
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Elegir como destino el mismo archivo que se envía no lo pierde
    fn destino_igual_al_origen_no_pierde_el_original() {
        let dir = carpeta_temporal();
        let ruta = dir.join("nota.txt");
        std::fs::write(&ruta, b"mi tarea").unwrap();
        let (r, _) = armar(&Contenido::Archivo(ruta.clone()), &ruta);
        assert!(r.is_err());
        assert_eq!(std::fs::read(&ruta).unwrap(), b"mi tarea");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // Dos paquetes con el mismo destino no comparten el temporal de los bloques
    fn cada_temporal_tiene_nombre_propio() {
        let destino = Path::new("paquete.bin");
        assert_ne!(ruta_temporal(destino), ruta_temporal(destino));
    }
}
