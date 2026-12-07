// Validaciones A, B y 9 a 13.

use crate::acuse::{self, Acuse}; // La respuesta que se devuelve y su firma
use crate::cripto::rsa_llaves::{self, Identidad}; // Las llaves de este equipo y las funciones de RSA
use crate::cripto::{camellia_gcm, hashes}; // El descifrado por bloques, los hashes y la comparación en tiempo constante
use crate::error::ErrorCanal; // El tipo de error de la librería
use crate::evento::{Avance, Evento, PASOS_RECEPTOR}; // Avisos para la interfaz, líneas de la bitácora y nombres de los pasos
use crate::paquete::{Encabezado, MAX_CONTENIDO, MAX_ENCABEZADO, TAM_BLOQUE, TAM_ETIQUETA, VERSION}; // Formato del paquete
use base64::{engine::general_purpose::STANDARD, Engine}; // Base64 estándar, como lo escribe el emisor
use chrono::{DateTime, Utc}; // Fecha y hora en UTC
use rsa::{RsaPrivateKey, RsaPublicKey}; // La privada de este equipo y las públicas de los emisores
use std::collections::{HashMap, HashSet}; // HashMap es un diccionario, HashSet, un conjunto sin repetidos
use std::fs::{self, File, OpenOptions}; // Archivos, OpenOptions permite pedir "créalo solo si no existe"
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write}; // Leer y escribir con búfer, saltar a una posición
use std::path::{Path, PathBuf}; // Rutas de archivos
use zeroize::Zeroizing; // Envoltorio que llena de ceros lo que guarda cuando deja de usarse

/// Diferencia máxima entre la fecha del paquete y el inicio de la recepción.
// Un paquete con fecha más alejada que esto se rechaza
pub const VENTANA_MINUTOS: i64 = 30;

/// El mayor tamaño posible de los bloques cifrados: El contenido más grande permitido,
/// más la etiqueta de cada bloque y un bloque de sobra para el nombre del archivo.
// u64 porque 4 GiB no cabe en un u32. "as u64" convierte el número al tipo u64
const MAX_BLOQUES: u64 = MAX_CONTENIDO + (MAX_CONTENIDO / TAM_BLOQUE as u64 + 2) * TAM_ETIQUETA as u64 + TAM_BLOQUE as u64;

/// Largo máximo, en bytes, del nombre que viene dentro del mensaje descifrado.
// Un nombre más largo que esto no es un nombre: Es un emisor tramposo intentando llenar la memoria
const MAX_NOMBRE_BYTES: usize = 4096;

/// Largo máximo, en caracteres, del nombre con el que se guarda un archivo recibido.
// Windows no acepta rutas muy largas, 120 deja espacio para la carpeta y para " (n)"
const MAX_NOMBRE: usize = 120;

/// Nombre que se usa cuando del original no queda nada útil.
const NOMBRE_RESPALDO: &str = "archivo";

/// Caracteres que Windows no acepta en un nombre de archivo.
// Las diagonales también, pero esas ya se quitaron al separar la ruta
const PROHIBIDOS: &[char] = &['<', '>', ':', '"', '|', '?', '*'];

/// Nombres que Windows reserva para dispositivos, con o sin extensión.
// "con.txt" no se puede crear en Windows: Abriría la consola en vez de un archivo
const RESERVADOS: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2",
    "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

// Lo que el receptor recuerda entre un envío y otro
pub struct ContextoReceptor {
    pub identidad: Identidad, // Sus llaves
    /// Huella → llave pública de cada emisor aprobado.
    pub emisores: HashMap<String, RsaPublicKey>, // En quién confía
    /// Identificadores y nonces ya recibidos.
    pub vistos: HashSet<String>, // Para detectar repeticiones
    pub modo_defensa: bool, // Encendido: Se revisan A y B
    pub dir_recibidos: PathBuf, // Carpeta donde se guarda lo recibido
}

// Lo que sale de procesar un paquete
pub struct Resultado {
    pub acuse: Acuse, // Respuesta para el emisor
    pub ruta_guardada: Option<PathBuf>, // Dónde quedó el archivo, con None si se rechazó
}

/// Lo que se sacó del paquete al revisar su formato.
// Los campos binarios (nonce y password) se decodifican después, en el paso que los usa,
// para que una alteración se reporte en ese paso y no como un simple error de formato
struct PaqueteLeido {
    encabezado: Encabezado, // Los campos del JSON
    inicio_bloques: u64, // En qué byte del archivo empiezan los bloques cifrados
    tam_bloques: u64, // Cuántos bytes miden los bloques cifrados juntos
}

/// `ahora` es el momento en que empezó a llegar el paquete. Nunca hace panic.
// &mut ctx porque anota lo visto. Un fallo de validación también produce un acuse, Err solo si no se pudo firmar
pub fn procesar(cuerpo: &Path, ctx: &mut ContextoReceptor, ahora: DateTime<Utc>, avisar: &mut dyn FnMut(Avance)) -> Result<Resultado, ErrorCanal> {
    // El acuse lleva el SHA-512 de todo lo que llegó, aunque venga mal formado.
    // and_then encadena dos cosas que pueden fallar, unwrap_or_default deja "" si no se pudo leer
    let sha512_paquete = File::open(cuerpo).ok().and_then(|f| hashes::sha512_hex(BufReader::new(f)).ok()).unwrap_or_default();

    // Aquí se descifra antes de saber si el contenido es bueno. Nombre al azar: Nada del emisor entra a esta ruta
    let temporal = ctx.dir_recibidos.join(format!(".tsubakidrop-{}.parcial", uuid::Uuid::new_v4()));

    let mut eventos = Vec::new(); // Las líneas de la bitácora que van en el acuse
    let mut id = String::new(); // El id del paquete, vacío si ni el encabezado se pudo leer
    let mut paso_actual = "Formato"; // Se va actualizando, para saber dónde falló si sale un error inesperado

    // Todo el trabajo está en validar. Aquí solo se limpia y se arma el acuse, pase lo que pase
    let resultado = validar(cuerpo, ctx, ahora, &temporal, &mut eventos, &mut id, &mut paso_actual, avisar);

    // Limpieza: El cifrado y el descifrado a medias se borran siempre. Si todo salió bien, el cifrado ya
    // se borró en el paso 12 y el temporal ya se movió a recibidos, así que estos borrados no encuentran nada
    let _ = fs::remove_file(cuerpo);
    let _ = fs::remove_file(&temporal);

    // El nonce de un paquete que pasó todo, se anota como visto hasta que el acuse quede firmado
    let mut nonce_aprobado = None;

    let mut salida = match resultado {
        Ok((ruta, nonce)) => {
            nonce_aprobado = Some(nonce);
            Resultado {
                acuse: Acuse { id, sha512_paquete, ok: true, paso_fallido: None, eventos, firma: String::new() }, // La firma se llena abajo
                ruta_guardada: Some(ruta),
            }
        }
        Err(e) => {
            // Una validación ya dice en qué paso falló, cualquier otro error se atribuye al paso en curso
            let (paso, detalle) = match e {
                ErrorCanal::Validacion { paso, motivo } => (paso, motivo),
                otro => (paso_actual.to_string(), otro.to_string()),
            };
            let evento = Evento::fallo(paso.clone(), detalle);
            avisar(Avance::Paso(evento.clone())); // La interfaz marca en rojo el paso que falló
            eventos.push(evento);
            Resultado {
                acuse: Acuse { id, sha512_paquete, ok: false, paso_fallido: Some(paso), eventos, firma: String::new() },
                ruta_guardada: None,
            }
        }
    };

    // El acuse se firma pase o no pase, para que el emisor pueda confiar también en un fallo
    if let Err(e) = acuse::firmar(&mut salida.acuse, &ctx.identidad.privada) {
        // Sin firma el emisor no puede confiar en la respuesta: No se deja nada guardado
        if let Some(ruta) = &salida.ruta_guardada {
            let _ = fs::remove_file(ruta);
        }
        return Err(e); // Quien atienda la conexión decide qué responder
    }

    // Solo lo que pasó todas las validaciones Y quedó con su acuse firmado se anota como visto.
    // Si se anotara antes, un envío que se borró porque no se pudo firmar haría que el reintento
    // legítimo se rechazara como repetido. Se anota aunque el modo esté apagado, para que una
    // repetición se detecte si después lo encienden
    if let Some(nonce) = nonce_aprobado {
        ctx.vistos.insert(clave_id(&salida.acuse.id));
        ctx.vistos.insert(clave_nonce(&nonce));
    }
    Ok(salida)
}

/// Los pasos en orden. Regresa la ruta donde quedó guardado el mensaje y el nonce del paquete,
/// para que procesar lo anote como visto después de firmar el acuse.
// clippy pide no pasar más de 7 parámetros, aquí son 8 porque procesar necesita recuperar id, eventos y paso.
// ctx va sin mut: `validar` solo lee el contexto, quien anota lo visto es `procesar`
#[allow(clippy::too_many_arguments)]
fn validar(
    cuerpo: &Path,
    ctx: &ContextoReceptor,
    ahora: DateTime<Utc>,
    temporal: &Path,
    eventos: &mut Vec<Evento>,
    id: &mut String,
    paso: &mut &'static str, // Una referencia modificable a un texto fijo del programa
    avisar: &mut dyn FnMut(Avance),
) -> Result<(PathBuf, String), ErrorCanal> {
    // Anota un paso que salió bien: Va al acuse y a la interfaz
    let mut listo = |paso: &str, detalle: &str, avisar: &mut dyn FnMut(Avance)| {
        let evento = Evento::ok(paso, detalle);
        avisar(Avance::Paso(evento.clone()));
        eventos.push(evento);
    };

    // Formato
    *paso = "Formato";
    let leido = leer_encabezado(cuerpo)?;
    *id = leido.encabezado.id.clone();

    // Modo defensa: Dos pasos antes de los de la rúbrica. Apagado, se omiten para poder
    // mostrar en la demo cada validación de la rúbrica por separado
    if ctx.modo_defensa {
        // A Anti-repetición
        *paso = PASOS_RECEPTOR[0];
        paso_a_anti_repeticion(&leido.encabezado, &ctx.vistos, ahora)?;
        listo(paso, "id y nonce nuevos; fecha dentro de la ventana de 30 minutos", avisar);

        // B Firma
        *paso = PASOS_RECEPTOR[1];
        paso_b_firma(&leido.encabezado, &ctx.emisores)?;
        listo(paso, &format!("firma válida del emisor {}", leido.encabezado.huella_emisor), avisar);
    }

    // 9 Blake2
    *paso = PASOS_RECEPTOR[2];
    let password = paso_9_blake2(&leido.encabezado)?;
    listo(paso, "coincide", avisar);

    // 10 Extracción
    *paso = PASOS_RECEPTOR[3];
    let llave = paso_10_extraccion(&password, &ctx.identidad.privada)?;
    listo(paso, "contraseña abierta con la llave privada de este equipo", avisar);

    // 11 SHA-512
    *paso = PASOS_RECEPTOR[4];
    let prefijo = paso_11_sha512(cuerpo, &leido, avisar)?;
    listo(paso, "coincide", avisar);

    // 12 Descifrado: El temporal se crea dentro de la carpeta de recibidos, así moverlo al final no copia nada
    *paso = PASOS_RECEPTOR[5];
    fs::create_dir_all(&ctx.dir_recibidos)?;
    let nombre = paso_12_descifrado(cuerpo, &leido, &llave, &prefijo, temporal, avisar)?;
    listo(paso, "mensaje descifrado; archivo cifrado eliminado", avisar);

    // 13 SHA-384
    *paso = PASOS_RECEPTOR[6];
    paso_13_sha384(temporal, &leido.encabezado, avisar)?;
    let ruta = guardar(temporal, &nombre, &leido.encabezado, ahora, &ctx.dir_recibidos)?;
    listo(paso, "Sistema listo", avisar);

    // El nonce sale de aquí porque procesar no lee el encabezado. leido deja de existir al salir de
    // esta función, así que se entrega el texto y no un préstamo
    Ok((ruta, leido.encabezado.nonce))
}

/// Paso "Formato": Lee el encabezado sin confiar en nada de lo que trae.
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

    // Se revisa el largo ANTES de reservar memoria: Un largo de 4 GB tumbaría la app si se le creyera
    if largo == 0 || largo > MAX_ENCABEZADO as u64 {
        return Err(formato(&format!("el encabezado dice medir {largo} bytes; debe medir de 1 a {MAX_ENCABEZADO}")));
    }
    if 4 + largo > tam_total {
        return Err(formato("el encabezado está cortado")); // Dice medir más de lo que llegó
    }

    // Ya se sabe que el largo es razonable: Se lee el JSON completo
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
    let tam_bloques = tam_total - inicio_bloques; // No puede ser negativo: Ya se revisó que 4 + largo <= tam_total
    if tam_bloques < TAM_ETIQUETA as u64 {
        return Err(formato("no trae contenido cifrado")); // Hasta un mensaje vacío trae al menos una etiqueta de 16 bytes
    }
    if tam_bloques > MAX_BLOQUES {
        return Err(formato("el contenido cifrado pasa del máximo de 4 GiB"));
    }

    Ok(PaqueteLeido { encabezado, inicio_bloques, tam_bloques })
}

/// Paso A: Anti-repetición. Rechaza un id o un nonce ya recibidos y una fecha fuera de la ventana.
fn paso_a_anti_repeticion(encabezado: &Encabezado, vistos: &HashSet<String>, ahora: DateTime<Utc>) -> Result<(), ErrorCanal> {
    let paso = PASOS_RECEPTOR[0]; // "A Anti-repetición"

    // Un paquete capturado y reenviado trae el mismo id y el mismo nonce que el original
    if vistos.contains(&clave_id(&encabezado.id)) {
        return Err(falla(paso, "repetición detectada: ese id ya se había recibido"));
    }
    if vistos.contains(&clave_nonce(&encabezado.nonce)) {
        return Err(falla(paso, "repetición detectada: ese nonce ya se había usado"));
    }

    // La fecha viene en RFC 3339 ("2026-12-06T18:00:00Z"). with_timezone la pasa a UTC para poder restarla
    let fecha = DateTime::parse_from_rfc3339(&encabezado.fecha)
        .map_err(|_| falla(paso, "la fecha del paquete no es válida"))?
        .with_timezone(&Utc);

    // Restar dos fechas da cuánto tiempo hay entre ellas. abs() quita el signo: Sirve igual
    // para un paquete viejo que para uno con fecha del futuro
    let diferencia = (ahora - fecha).num_seconds().abs();
    if diferencia > VENTANA_MINUTOS * 60 {
        return Err(falla(
            paso,
            &format!("la fecha del paquete está a {} minutos; el máximo es {VENTANA_MINUTOS}", diferencia / 60),
        ));
    }
    Ok(())
}

/// Paso B: La firma del encabezado debe ser de un emisor que este equipo ya aprobó.
fn paso_b_firma(encabezado: &Encabezado, emisores: &HashMap<String, RsaPublicKey>) -> Result<(), ErrorCanal> {
    let paso = PASOS_RECEPTOR[1]; // "B Firma"

    // La llave pública sale de la lista de aprobados, nunca del paquete: Si el paquete trajera su
    // propia llave, un atacante mandaría la suya y su firma siempre "cuadraría".
    // get regresa Option, ok_or_else lo vuelve error si la huella no está en la lista
    let publica = emisores
        .get(&encabezado.huella_emisor)
        .ok_or_else(|| falla(paso, "el emisor no está aprobado en este equipo"))?;

    let firma = STANDARD
        .decode(&encabezado.firma)
        .map_err(|_| falla(paso, "la firma no es base64 válido: la comunicación fue alterada"))?;

    // La firma cubre todos los campos del encabezado menos ella misma, y a través de sha512_cifrado
    // cubre también los bloques. Cambiar cualquier cosa, aunque se recalcule su hash, la invalida
    rsa_llaves::verificar_pss(publica, &encabezado.bytes_para_firmar(), &firma)
        .map_err(|_| falla(paso, "la firma no corresponde: el paquete fue alterado o no lo mandó ese emisor"))?;
    Ok(())
}

/// Paso 9: Comprueba el Blake2 de la contraseña cifrada.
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

/// Paso 10: Abre la contraseña cifrada con la llave privada de este equipo.
// Regresa la llave de Camellia dentro de Zeroizing: Al dejar de usarse, la memoria se llena de ceros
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
    // try_into convierte la lista a un arreglo de 7 bytes, falla si no mide exactamente 7
    let prefijo: [u8; 7] = nonce
        .try_into()
        .map_err(|_| falla(paso, "el nonce no mide 7 bytes: la comunicación fue alterada"))?;

    // chain pega dos lectores: Primero los 7 bytes del prefijo y luego los bloques
    let prefijo_y_bloques = io::Cursor::new(prefijo).chain(lector_de_bloques(cuerpo, leido, avisar)?);
    let calculado = hashes::sha512_hex(prefijo_y_bloques)?;
    if !hashes::coincide(&leido.encabezado.sha512_cifrado, &calculado) {
        return Err(falla(paso, "el SHA-512 del mensaje cifrado no coincide: la comunicación fue alterada"));
    }
    Ok(prefijo)
}

/// Paso 12: Descifra los bloques con Camellia-GCM y borra el archivo cifrado.
// Escribe el contenido en `temporal` y regresa el nombre del archivo que venía adentro
fn paso_12_descifrado(
    cuerpo: &Path,
    leido: &PaqueteLeido,
    llave: &[u8; 32],
    prefijo: &[u8; 7],
    temporal: &Path,
    avisar: &mut dyn FnMut(Avance),
) -> Result<String, ErrorCanal> {
    let paso = PASOS_RECEPTOR[5]; // "12 Descifrado"

    // El texto claro es lp(nombre) seguido del contenido. SeparadorNombre aparta el nombre
    // y manda solo el contenido al archivo temporal, sin tener que leerlo dos veces
    let salida = BufWriter::new(File::create(temporal)?);
    let mut separador = SeparadorNombre { salida, cabecera: Vec::new(), largo_nombre: None, nombre: None };
    let bloques = lector_de_bloques(cuerpo, leido, avisar)?;

    // Si una etiqueta GCM no cuadra, descifrar se detiene. Lo que alcanzó a escribir queda en el temporal,
    // pero procesar lo borra al ver el error (es el aviso que dejó Julián en camellia_gcm.rs)
    camellia_gcm::descifrar(llave, prefijo, &leido.encabezado.aad(), bloques, &mut separador).map_err(|e| match e {
        ErrorCanal::Io(m) => falla(paso, &format!("no se pudo escribir el mensaje descifrado: {m}")),
        _ => falla(paso, "un bloque no pasó la verificación de GCM: la comunicación fue alterada"),
    })?;

    // Si el contenido terminó antes de completar el nombre, el mensaje no tiene la forma que arma el emisor
    let nombre = separador.nombre.ok_or_else(|| falla(paso, "el mensaje descifrado no trae el nombre completo"))?;

    // Ya descifrado, el archivo cifrado sobra: Se borra aquí, como pide el punto 12
    fs::remove_file(cuerpo).map_err(|e| falla(paso, &format!("no se pudo borrar el archivo cifrado: {e}")))?;

    // from_utf8_lossy cambia los bytes que no son texto válido por �, en vez de fallar
    Ok(String::from_utf8_lossy(&nombre).into_owned())
}

/// Paso 13: SHA-384 del contenido descifrado contra el que calculó el emisor antes de cifrar.
fn paso_13_sha384(temporal: &Path, encabezado: &Encabezado, avisar: &mut dyn FnMut(Avance)) -> Result<(), ErrorCanal> {
    let paso = PASOS_RECEPTOR[6]; // "13 SHA-384"
    let total = fs::metadata(temporal)?.len();
    let lector = ConAvance { interno: BufReader::new(File::open(temporal)?), hechos: 0, total, avisado: 0, avisar };
    let calculado = hashes::sha384_hex(lector)?;
    if !hashes::coincide(&encabezado.sha384_original, &calculado) {
        // «Vulneración» es la palabra que pide el issue para este caso
        return Err(falla(paso, "Vulneración: el SHA-384 del mensaje descifrado no coincide con el del original"));
    }
    Ok(())
}

/// Mueve el contenido ya validado a la carpeta de recibidos, sin sobrescribir nada.
// Regresa la ruta final
fn guardar(temporal: &Path, nombre: &str, encabezado: &Encabezado, ahora: DateTime<Utc>, dir: &Path) -> Result<PathBuf, ErrorCanal> {
    // Un mensaje de texto no trae nombre: Se le pone uno con el id y la hora, para que dos no choquen
    let nombre = if nombre.is_empty() {
        format!("mensaje-{}-{}.txt", id_corto(&encabezado.id), ahora.format("%Y%m%d-%H%M%S"))
    } else {
        nombre_seguro(nombre) // El nombre lo escribió el emisor: Se limpia antes de usarlo
    };

    // Se separa en raíz y extensión para poder insertar " (1)", " (2)"… antes de la extensión
    let (raiz, extension) = match nombre.rsplit_once('.') {
        Some((r, e)) if !r.is_empty() => (r.to_string(), format!(".{e}")),
        _ => (nombre.clone(), String::new()), // Sin extensión
    };

    for n in 0..10_000 {
        let candidato = if n == 0 { nombre.clone() } else { format!("{raiz} ({n}){extension}") };
        let ruta = dir.join(&candidato);
        // create_new falla si el archivo ya existe. Así se "aparta" el nombre: Si dos recepciones
        // eligen el mismo al mismo tiempo, solo una gana y la otra prueba con el siguiente número
        match OpenOptions::new().write(true).create_new(true).open(&ruta) {
            Ok(_) => {
                fs::rename(temporal, &ruta)?; // Reemplaza el archivo vacío que se acaba de apartar
                return Ok(ruta);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue, // Ese nombre ya está: El siguiente
            Err(e) => return Err(e.into()), // into convierte el io::Error en ErrorCanal::Io
        }
    }
    Err(ErrorCanal::Io(format!("ya existen demasiados archivos llamados \"{nombre}\"")))
}

/// Los primeros 8 caracteres del id del paquete, solo letras y números.
// El id viene del emisor: Aunque se espera un UUID, se filtra antes de meterlo en un nombre de archivo
fn id_corto(id: &str) -> String {
    let corto: String = id.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
    if corto.is_empty() { "sinid".to_string() } else { corto }
}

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
        return NOMBRE_RESPALDO.to_string(); // No quedó nada útil: Se usa el nombre de respaldo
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
        _ => Vec::new(), // Sin extensión útil: Se recorta todo parejo
    };

    let espacio = maximo - extension.len(); // Lo que le queda a la parte de antes de la extensión
    let raiz = &caracteres[..caracteres.len() - extension.len()]; // Todo menos la extensión
    raiz[..espacio.min(raiz.len())].iter().chain(extension.iter()).collect() // Raíz recortada seguida de la extensión
}

// Atajo para el error de una validación: En qué paso falló y por qué
fn falla(paso: &str, motivo: &str) -> ErrorCanal {
    ErrorCanal::Validacion { paso: paso.to_string(), motivo: motivo.to_string() }
}

// Atajo para crear un error de formato a partir de un texto
fn formato(motivo: &str) -> ErrorCanal {
    ErrorCanal::Formato(motivo.to_string())
}

// Ids y nonces van en el mismo conjunto `vistos`. El prefijo evita que un id se confunda con un nonce
fn clave_id(id: &str) -> String {
    format!("id:{id}")
}

fn clave_nonce(nonce: &str) -> String {
    format!("nonce:{nonce}")
}

/// Lector que entrega los bloques cifrados, leídos del disco por pedazos, y avisa el avance.
// impl Read + 'a significa "algo que se puede leer y que vive mientras viva el préstamo de avisar"
fn lector_de_bloques<'a>(
    cuerpo: &Path,
    leido: &PaqueteLeido,
    avisar: &'a mut dyn FnMut(Avance),
) -> Result<impl Read + 'a, ErrorCanal> {
    let mut archivo = File::open(cuerpo)?;
    archivo.seek(SeekFrom::Start(leido.inicio_bloques))?; // Salta el largo y el JSON: Se para donde empiezan los bloques
    let bloques = BufReader::new(archivo).take(leido.tam_bloques); // take deja leer solo esa cantidad de bytes
    Ok(ConAvance { interno: bloques, hechos: 0, total: leido.tam_bloques, avisado: 0, avisar })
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

// ConAvance cumple el trait Read: Cuando le piden bytes, se los pide al interno y cuenta cuántos fueron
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

/// Escritor que recibe lp(nombre) seguido del contenido, aparta el nombre y pasa el resto a `salida`.
struct SeparadorNombre<W: Write> {
    salida: W, // A dónde va el contenido
    cabecera: Vec<u8>, // Los 4 bytes del largo y el nombre, mientras van llegando
    largo_nombre: Option<usize>, // None hasta leer los 4 bytes del largo
    nombre: Option<Vec<u8>>, // None hasta tener el nombre completo
}

// SeparadorNombre cumple el trait Write: `descifrar` le va pasando el texto claro por pedazos
impl<W: Write> Write for SeparadorNombre<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut resto = buf; // Lo que falta por acomodar de este pedazo

        // Mientras el nombre no esté completo, los bytes van a la cabecera
        while self.nombre.is_none() && !resto.is_empty() {
            // Cuántos bytes le faltan a la cabecera: 4 del largo, y luego los del nombre
            let falta = match self.largo_nombre {
                None => 4 - self.cabecera.len(),
                Some(n) => 4 + n - self.cabecera.len(),
            };
            let toma = falta.min(resto.len()); // No se toma más de lo que hay en este pedazo
            self.cabecera.extend_from_slice(&resto[..toma]);
            resto = &resto[toma..];

            // Con los 4 bytes completos ya se sabe cuánto mide el nombre
            if self.largo_nombre.is_none() && self.cabecera.len() == 4 {
                let c = &self.cabecera;
                let n = u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as usize;
                if n > MAX_NOMBRE_BYTES {
                    // io::Error porque es lo que devuelve un Write, paso_12 lo convierte en su propio error
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "el nombre del archivo es demasiado largo"));
                }
                self.largo_nombre = Some(n);
            }
            // Cuando la cabecera mide 4 + n, el nombre está completo (con n = 0 en un mensaje de texto)
            if let Some(n) = self.largo_nombre {
                if self.cabecera.len() == 4 + n {
                    self.nombre = Some(self.cabecera[4..].to_vec());
                }
            }
        }

        // Lo que sobra ya es contenido
        if !resto.is_empty() {
            self.salida.write_all(resto)?;
        }
        Ok(buf.len()) // Se avisa que se aceptó todo el pedazo
    }

    fn flush(&mut self) -> io::Result<()> {
        self.salida.flush() // Se asegura de que el contenido llegó al disco
    }
}

#[cfg(test)] // Las pruebas solo se compilan al correr cargo test
#[path = "pruebas/receptor_flujo.rs"] // Viven en src/pruebas para que este archivo quede solo con la lógica
mod pruebas;
