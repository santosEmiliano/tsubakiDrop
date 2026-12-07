//! Validaciones A, B y 9 a 13.

use crate::acuse::{self, Acuse}; // La respuesta que se devuelve y su firma
use crate::cripto::rsa_llaves::{self, Identidad}; // Las llaves de este equipo y las funciones de RSA
use crate::cripto::{camellia_gcm, hashes}; // El descifrado por bloques, los hashes y la comparación en tiempo constante
use crate::error::ErrorCanal; // El tipo de error de la librería
use crate::evento::{Avance, Evento, PASOS_RECEPTOR}; // Avisos para la interfaz, líneas de la bitácora y nombres de los pasos
use crate::paquete::{Encabezado, MAX_CONTENIDO, MAX_ENCABEZADO, TAM_BLOQUE, TAM_ETIQUETA, VERSION}; // Formato del paquete
use base64::{engine::general_purpose::STANDARD, Engine}; // Base64 estándar, como lo escribe el emisor
use chrono::{DateTime, Utc}; // Fecha y hora en UTC
use rsa::{RsaPrivateKey, RsaPublicKey}; // La privada de este equipo y las públicas de los emisores
use std::collections::{HashMap, HashSet}; // HashMap es un diccionario; HashSet, un conjunto sin repetidos
use std::fs::{self, File, OpenOptions}; // Archivos; OpenOptions permite pedir "créalo solo si no existe"
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write}; // Leer y escribir con búfer, saltar a una posición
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
// &mut ctx porque anota lo visto. Un fallo de validación también produce un acuse; Err solo si no se pudo firmar
pub fn procesar(cuerpo: &Path, ctx: &mut ContextoReceptor, ahora: DateTime<Utc>, avisar: &mut dyn FnMut(Avance)) -> Result<Resultado, ErrorCanal> {
    // El acuse lleva el SHA-512 de todo lo que llegó, aunque venga mal formado.
    // and_then encadena dos cosas que pueden fallar; unwrap_or_default deja "" si no se pudo leer
    let sha512_paquete = File::open(cuerpo).ok().and_then(|f| hashes::sha512_hex(BufReader::new(f)).ok()).unwrap_or_default();

    // Aquí se descifra antes de saber si el contenido es bueno. Nombre al azar: nada del emisor entra a esta ruta
    let temporal = ctx.dir_recibidos.join(format!(".tsubakidrop-{}.parcial", uuid::Uuid::new_v4()));

    let mut eventos = Vec::new(); // Las líneas de la bitácora que van en el acuse
    let mut id = String::new(); // El id del paquete, vacío si ni el encabezado se pudo leer
    let mut paso_actual = "Formato"; // Se va actualizando, para saber dónde falló si sale un error inesperado

    // Todo el trabajo está en validar. Aquí solo se limpia y se arma el acuse, pase lo que pase
    let resultado = validar(cuerpo, ctx, ahora, &temporal, &mut eventos, &mut id, &mut paso_actual, avisar);

    // Limpieza: el cifrado y el descifrado a medias se borran siempre. Si todo salió bien, el cifrado ya
    // se borró en el paso 12 y el temporal ya se movió a recibidos, así que estos borrados no encuentran nada
    let _ = fs::remove_file(cuerpo);
    let _ = fs::remove_file(&temporal);

    // El nonce de un paquete que pasó todo; se anota como visto hasta que el acuse quede firmado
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
            // Una validación ya dice en qué paso falló; cualquier otro error se atribuye al paso en curso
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
        // Sin firma el emisor no puede confiar en la respuesta: no se deja nada guardado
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
// clippy pide no pasar más de 7 parámetros; aquí son 8 porque procesar necesita recuperar id, eventos y paso.
// ctx va sin mut: validar solo lee el contexto; quien anota lo visto es procesar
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
    // Anota un paso que salió bien: va al acuse y a la interfaz
    let mut listo = |paso: &str, detalle: &str, avisar: &mut dyn FnMut(Avance)| {
        let evento = Evento::ok(paso, detalle);
        avisar(Avance::Paso(evento.clone()));
        eventos.push(evento);
    };

    // Formato
    *paso = "Formato";
    let leido = leer_encabezado(cuerpo)?;
    *id = leido.encabezado.id.clone();

    // Modo defensa: dos pasos antes de los de la rúbrica. Apagado, se omiten para poder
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

    // 12 Descifrado: el temporal se crea dentro de la carpeta de recibidos, así moverlo al final no copia nada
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

/// Paso A: anti-repetición. Rechaza un id o un nonce ya recibidos y una fecha fuera de la ventana.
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

    // Restar dos fechas da cuánto tiempo hay entre ellas. abs() quita el signo: sirve igual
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

/// Paso B: la firma del encabezado debe ser de un emisor que este equipo ya aprobó.
fn paso_b_firma(encabezado: &Encabezado, emisores: &HashMap<String, RsaPublicKey>) -> Result<(), ErrorCanal> {
    let paso = PASOS_RECEPTOR[1]; // "B Firma"

    // La llave pública sale de la lista de aprobados, nunca del paquete: si el paquete trajera su
    // propia llave, un atacante mandaría la suya y su firma siempre "cuadraría".
    // get regresa Option; ok_or_else lo vuelve error si la huella no está en la lista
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

// Ids y nonces van en el mismo conjunto `vistos`. El prefijo evita que un id se confunda con un nonce
fn clave_id(id: &str) -> String {
    format!("id:{id}")
}

fn clave_nonce(nonce: &str) -> String {
    format!("nonce:{nonce}")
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

    // chain pega dos lectores: primero los 7 bytes del prefijo y luego los bloques
    let prefijo_y_bloques = io::Cursor::new(prefijo).chain(lector_de_bloques(cuerpo, leido, avisar)?);
    let calculado = hashes::sha512_hex(prefijo_y_bloques)?;
    if !hashes::coincide(&leido.encabezado.sha512_cifrado, &calculado) {
        return Err(falla(paso, "el SHA-512 del mensaje cifrado no coincide: la comunicación fue alterada"));
    }
    Ok(prefijo)
}

/// Lector que entrega los bloques cifrados, leídos del disco por pedazos, y avisa el avance.
// impl Read + 'a significa "algo que se puede leer y que vive mientras viva el préstamo de avisar"
fn lector_de_bloques<'a>(
    cuerpo: &Path,
    leido: &PaqueteLeido,
    avisar: &'a mut dyn FnMut(Avance),
) -> Result<impl Read + 'a, ErrorCanal> {
    let mut archivo = File::open(cuerpo)?;
    archivo.seek(SeekFrom::Start(leido.inicio_bloques))?; // Salta el largo y el JSON: se para donde empiezan los bloques
    let bloques = BufReader::new(archivo).take(leido.tam_bloques); // take deja leer solo esa cantidad de bytes
    Ok(ConAvance { interno: bloques, hechos: 0, total: leido.tam_bloques, avisado: 0, avisar })
}

/// Largo máximo, en bytes, del nombre que viene dentro del mensaje descifrado.
// Un nombre más largo que esto no es un nombre: es un emisor tramposo intentando llenar la memoria
const MAX_NOMBRE_BYTES: usize = 4096;

/// Paso 12: descifra los bloques con Camellia-GCM y borra el archivo cifrado.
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

    // Ya descifrado, el archivo cifrado sobra: se borra aquí, como pide el punto 12
    fs::remove_file(cuerpo).map_err(|e| falla(paso, &format!("no se pudo borrar el archivo cifrado: {e}")))?;

    // from_utf8_lossy cambia los bytes que no son texto válido por �, en vez de fallar
    Ok(String::from_utf8_lossy(&nombre).into_owned())
}

/// Escritor que recibe lp(nombre) seguido del contenido, aparta el nombre y pasa el resto a `salida`.
struct SeparadorNombre<W: Write> {
    salida: W, // A dónde va el contenido
    cabecera: Vec<u8>, // Los 4 bytes del largo y el nombre, mientras van llegando
    largo_nombre: Option<usize>, // None hasta leer los 4 bytes del largo
    nombre: Option<Vec<u8>>, // None hasta tener el nombre completo
}

// SeparadorNombre cumple el trait Write: descifrar le va pasando el texto claro por pedazos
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
                    // io::Error porque es lo que devuelve un Write; paso_12 lo convierte en su propio error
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
    // Un mensaje de texto no trae nombre: se le pone uno con el id y la hora, para que dos no choquen
    let nombre = if nombre.is_empty() {
        format!("mensaje-{}-{}.txt", id_corto(&encabezado.id), ahora.format("%Y%m%d-%H%M%S"))
    } else {
        nombre_seguro(nombre) // El nombre lo escribió el emisor: se limpia antes de usarlo
    };

    // Se separa en raíz y extensión para poder insertar " (1)", " (2)"… antes de la extensión
    let (raiz, extension) = match nombre.rsplit_once('.') {
        Some((r, e)) if !r.is_empty() => (r.to_string(), format!(".{e}")),
        _ => (nombre.clone(), String::new()), // Sin extensión
    };

    for n in 0..10_000 {
        let candidato = if n == 0 { nombre.clone() } else { format!("{raiz} ({n}){extension}") };
        let ruta = dir.join(&candidato);
        // create_new falla si el archivo ya existe. Así se "aparta" el nombre: si dos recepciones
        // eligen el mismo al mismo tiempo, solo una gana y la otra prueba con el siguiente número
        match OpenOptions::new().write(true).create_new(true).open(&ruta) {
            Ok(_) => {
                fs::rename(temporal, &ruta)?; // Reemplaza el archivo vacío que se acaba de apartar
                return Ok(ruta);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue, // Ese nombre ya está: el siguiente
            Err(e) => return Err(e.into()), // into convierte el io::Error en ErrorCanal::Io
        }
    }
    Err(ErrorCanal::Io(format!("ya existen demasiados archivos llamados \"{nombre}\"")))
}

/// Los primeros 8 caracteres del id del paquete, solo letras y números.
// El id viene del emisor: aunque se espera un UUID, se filtra antes de meterlo en un nombre de archivo
fn id_corto(id: &str) -> String {
    let corto: String = id.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
    if corto.is_empty() { "sinid".to_string() } else { corto }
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

    // Arma un paquete real para la llave pública `para`, firmado por el emisor de las pruebas
    fn paquete_real(contenido: &Contenido, para: &RsaPublicKey) -> PathBuf {
        paquete_de(&llaves().0, contenido, para)
    }

    // Arma un paquete real firmado por quien se indique; sirve para armar el de un atacante
    fn paquete_de(emisor: &Identidad, contenido: &Contenido, para: &RsaPublicKey) -> PathBuf {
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

    // ---------- Pasos 12 y 13, guardado y procesar completo ----------

    use chrono::TimeZone; // Da with_ymd_and_hms, para armar una fecha fija

    // Una hora fija de recepción, para saber exactamente qué nombre le toca a un mensaje de texto
    fn ahora_fijo() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 7, 18, 30, 5).unwrap()
    }

    // Un receptor con las llaves de prueba, el modo defensa apagado y su propia carpeta de recibidos
    fn contexto() -> ContextoReceptor {
        let receptor = &llaves().1;
        ContextoReceptor {
            // Identidad no se puede copiar con clone, así que se arma una nueva con copias de sus dos llaves
            identidad: Identidad { privada: receptor.privada.clone(), publica: receptor.publica.clone() },
            emisores: HashMap::new(),
            vistos: HashSet::new(),
            modo_defensa: false,
            dir_recibidos: std::env::temp_dir().join(format!("tsubakidrop-recibidos-{}", uuid::Uuid::new_v4())),
        }
    }

    // Los nombres de lo que quedó en una carpeta, ordenados; vacío si la carpeta no existe
    fn archivos_en(dir: &Path) -> Vec<String> {
        let mut nombres: Vec<String> = fs::read_dir(dir)
            .map(|lista| lista.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        nombres.sort();
        nombres
    }

    // Procesa un paquete y regresa el resultado junto con todos los avisos que mandó
    fn procesar_con_avisos(ruta: &Path, ctx: &mut ContextoReceptor) -> (Resultado, Vec<Avance>) {
        let mut avisos = Vec::new();
        let resultado = procesar(ruta, ctx, ahora_fijo(), &mut |a| avisos.push(a)).expect("no se pudo firmar el acuse");
        (resultado, avisos)
    }

    #[test]
    // Un mensaje de texto pasa los cinco pasos y se guarda con el id y la hora en el nombre
    fn un_mensaje_de_texto_se_guarda_con_id_y_fecha() {
        let mut ctx = contexto();
        let ruta = paquete_para_receptor();
        let id = leer_encabezado(&ruta).unwrap().encabezado.id; // Se lee antes, porque procesar borra el paquete

        let (resultado, avisos) = procesar_con_avisos(&ruta, &mut ctx);

        let esperado = format!("mensaje-{}-20261207-183005.txt", id_corto(&id));
        assert_eq!(archivos_en(&ctx.dir_recibidos), vec![esperado.clone()]); // Solo él: ni temporales ni sobras
        let guardado = resultado.ruta_guardada.expect("debió guardarse");
        assert_eq!(fs::read_to_string(&guardado).unwrap(), "hola desde el emisor");
        assert!(!ruta.exists(), "el paquete cifrado debió borrarse");

        let acuse = resultado.acuse;
        assert!(acuse.ok);
        assert_eq!(acuse.id, id);
        assert_eq!(acuse.paso_fallido, None);
        assert_eq!(acuse.sha512_paquete.len(), 128); // SHA-512 en hexadecimal: 64 bytes = 128 caracteres
        let pasos: Vec<&str> = acuse.eventos.iter().map(|e| e.paso.as_str()).collect();
        assert_eq!(pasos, PASOS_RECEPTOR[2..].to_vec()); // Del 9 al 13, en orden
        assert!(acuse.eventos.iter().all(|e| e.ok));
        assert_eq!(acuse.eventos.last().unwrap().detalle, "Sistema listo");

        // La interfaz recibió los mismos cinco pasos, además de los avisos de bytes
        let pasos_avisados = avisos.iter().filter(|a| matches!(a, Avance::Paso(_))).count();
        assert_eq!(pasos_avisados, 5);
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Un archivo de varios bloques llega idéntico y con su nombre original
    fn un_archivo_de_varios_bloques_llega_identico() {
        let mut ctx = contexto();
        let carpeta = std::env::temp_dir().join(format!("tsubakidrop-origen-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&carpeta).unwrap();
        let original = carpeta.join("informe final.pdf");
        // Dos bloques y medio de bytes que no se repiten, para notar si un bloque llega en otro lugar
        let contenido: Vec<u8> = (0..(5 * TAM_BLOQUE / 2)).map(|i| (i * 31 % 251) as u8).collect();
        fs::write(&original, &contenido).unwrap();

        let ruta = paquete_real(&Contenido::Archivo(original), &llaves().1.publica);
        let (resultado, _) = procesar_con_avisos(&ruta, &mut ctx);

        assert!(resultado.acuse.ok, "falló: {:?}", resultado.acuse.paso_fallido);
        assert_eq!(archivos_en(&ctx.dir_recibidos), vec!["informe final.pdf".to_string()]);
        assert_eq!(fs::read(resultado.ruta_guardada.unwrap()).unwrap(), contenido);
        let _ = fs::remove_dir_all(&carpeta);
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Si ya existe un archivo con ese nombre, el nuevo se guarda como "nombre (1).ext"
    fn no_sobrescribe_un_archivo_que_ya_existe() {
        let mut ctx = contexto();
        let carpeta = std::env::temp_dir().join(format!("tsubakidrop-origen-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&carpeta).unwrap();
        let original = carpeta.join("notas.txt");
        fs::write(&original, "primera").unwrap();
        let (primero, _) = procesar_con_avisos(&paquete_real(&Contenido::Archivo(original.clone()), &llaves().1.publica), &mut ctx);
        fs::write(&original, "segunda").unwrap();
        let (segundo, _) = procesar_con_avisos(&paquete_real(&Contenido::Archivo(original), &llaves().1.publica), &mut ctx);

        assert_eq!(archivos_en(&ctx.dir_recibidos), vec!["notas (1).txt".to_string(), "notas.txt".to_string()]);
        assert_eq!(fs::read_to_string(primero.ruta_guardada.unwrap()).unwrap(), "primera"); // El primero sigue intacto
        assert_eq!(fs::read_to_string(segundo.ruta_guardada.unwrap()).unwrap(), "segunda");
        let _ = fs::remove_dir_all(&carpeta);
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Si se altera el SHA-384, todo pasa hasta el 13, que avisa «Vulneración» y no deja nada guardado
    fn alterar_el_sha384_es_una_vulneracion() {
        let mut ctx = contexto();
        let ruta = paquete_para_receptor();
        alterar_encabezado(&ruta, |e| e.sha384_original = "0".repeat(96));

        let (resultado, _) = procesar_con_avisos(&ruta, &mut ctx);

        let acuse = resultado.acuse;
        assert!(!acuse.ok);
        assert_eq!(acuse.paso_fallido.as_deref(), Some("13 SHA-384"));
        assert!(acuse.eventos.last().unwrap().detalle.starts_with("Vulneración"));
        assert_eq!(acuse.eventos.iter().filter(|e| e.ok).count(), 4); // Pasaron del 9 al 12
        assert!(resultado.ruta_guardada.is_none());
        assert!(archivos_en(&ctx.dir_recibidos).is_empty(), "no debió quedar nada: {:?}", archivos_en(&ctx.dir_recibidos));
        assert!(!ruta.exists());
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Si alguien altera el cifrado y recalcula el SHA-512, pasa el 11 pero GCM lo detecta en el 12.
    // Así se ve por qué hace falta el modo defensa: con la firma, este cambio se atraparía antes
    fn alterar_el_cifrado_y_recalcular_el_sha512_falla_en_el_12() {
        let mut ctx = contexto();
        let ruta = paquete_para_receptor();
        alterar_bloque(&ruta, 5);
        recalcular_sha512(&ruta); // El atacante tapa su cambio en el SHA-512

        let (resultado, _) = procesar_con_avisos(&ruta, &mut ctx);

        assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("12 Descifrado"));
        assert!(archivos_en(&ctx.dir_recibidos).is_empty(), "no debió quedar nada: {:?}", archivos_en(&ctx.dir_recibidos));
        assert!(!ruta.exists());
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Basura en lugar de paquete: acuse de fallo en "Formato", sin id, y el archivo se borra
    fn la_basura_da_un_acuse_de_formato() {
        let mut ctx = contexto();
        let basura: Vec<u8> = (0..5000).map(|_| rand::random::<u8>()).collect();
        let ruta = temporal(&basura);

        let (resultado, avisos) = procesar_con_avisos(&ruta, &mut ctx);

        let acuse = resultado.acuse;
        assert!(!acuse.ok);
        assert_eq!(acuse.paso_fallido.as_deref(), Some("Formato"));
        assert_eq!(acuse.id, "");
        assert_eq!(acuse.sha512_paquete, hashes::sha512_hex(&basura[..]).unwrap()); // El hash de lo que llegó, aunque sea basura
        assert_eq!(avisos.len(), 1); // Solo el aviso del fallo
        assert!(!ruta.exists());
    }

    #[test]
    // El nombre que trae el mensaje se limpia antes de guardar: nunca sale de la carpeta
    fn guardar_limpia_el_nombre() {
        let dir = std::env::temp_dir().join(format!("tsubakidrop-recibidos-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let temporal = dir.join(".prueba.parcial");
        fs::write(&temporal, "contenido").unwrap();

        let ruta = guardar(&temporal, "../../fuera.txt", &encabezado_ejemplo(), ahora_fijo(), &dir).unwrap();

        assert_eq!(ruta, dir.join("fuera.txt"));
        assert_eq!(archivos_en(&dir), vec!["fuera.txt".to_string()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    // El separador aparta el nombre aunque llegue partido en pedazos de un byte
    fn el_separador_aparta_el_nombre_aunque_llegue_partido() {
        let mut separador = SeparadorNombre { salida: Vec::new(), cabecera: Vec::new(), largo_nombre: None, nombre: None };
        let mut claro = crate::codificacion::lp(&[b"foto.png"]);
        claro.extend_from_slice(b"contenido de la foto");
        for byte in &claro {
            separador.write_all(&[*byte]).unwrap(); // Un byte a la vez, el peor caso
        }
        assert_eq!(separador.nombre.as_deref(), Some(&b"foto.png"[..]));
        assert_eq!(separador.salida, b"contenido de la foto");
    }

    #[test]
    // Un nombre que dice medir más de 4 KiB se rechaza sin guardarlo en memoria
    fn el_separador_rechaza_un_nombre_gigante() {
        let mut separador = SeparadorNombre { salida: Vec::new(), cabecera: Vec::new(), largo_nombre: None, nombre: None };
        assert!(separador.write_all(&u32::MAX.to_be_bytes()).is_err());
    }

    #[test]
    // Los ids raros se filtran antes de entrar a un nombre de archivo
    fn el_id_corto_solo_trae_letras_y_numeros() {
        assert_eq!(id_corto("0b6c3f6e-1d2a-4f7e"), "0b6c3f6e");
        assert_eq!(id_corto("../../x"), "x");
        assert_eq!(id_corto("---"), "sinid");
    }

    // ---------- Después de cualquier fallo no queda ningún archivo ----------

    // Recalcula el SHA-512 del prefijo y los bloques y lo pone en el encabezado, como haría un atacante
    // que altera el cifrado y quiere pasar el paso 11
    fn recalcular_sha512(ruta: &Path) {
        let leido = leer_encabezado(ruta).unwrap();
        let bytes = fs::read(ruta).unwrap();
        let mut prefijo_y_bloques = STANDARD.decode(&leido.encabezado.nonce).unwrap();
        prefijo_y_bloques.extend_from_slice(&bytes[leido.inicio_bloques as usize..]);
        let nuevo = hashes::sha512_hex(&prefijo_y_bloques[..]).unwrap();
        alterar_encabezado(ruta, |e| e.sha512_cifrado = nuevo);
    }

    // Un archivo de tres bloques y medio, dirigido al receptor de las pruebas
    fn paquete_de_varios_bloques() -> PathBuf {
        let carpeta = std::env::temp_dir().join(format!("tsubakidrop-origen-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&carpeta).unwrap();
        let original = carpeta.join("video.mp4");
        fs::write(&original, vec![9u8; 7 * TAM_BLOQUE / 2]).unwrap();
        let ruta = paquete_real(&Contenido::Archivo(original), &llaves().1.publica);
        let _ = fs::remove_dir_all(&carpeta); // El paquete ya trae el contenido cifrado: el original sobra
        ruta
    }

    #[test]
    // Cada forma de alterar el paquete falla en su paso y no deja nada en el disco:
    // ni el cifrado, ni un descifrado a medias, ni el archivo en recibidos
    fn ningun_fallo_deja_archivos() {
        // Cada caso: qué se alteró, el paquete ya alterado y el paso donde debe fallar
        let casos: Vec<(&str, PathBuf, &str)> = vec![
            ("basura en lugar de paquete", temporal(&[7u8; 300]), "Formato"),
            ("contraseña cifrada alterada", {
                let r = paquete_para_receptor();
                alterar_encabezado(&r, |e| {
                    let mut p = STANDARD.decode(&e.password_cifrado).unwrap();
                    p[10] ^= 1;
                    e.password_cifrado = STANDARD.encode(p);
                });
                r
            }, "9 Blake2"),
            ("paquete para otro equipo", paquete_real(&Contenido::Texto("no es para ti".into()), &llaves().2.publica), "10 Extracción"),
            ("cifrado alterado", {
                let r = paquete_para_receptor();
                alterar_bloque(&r, 0);
                r
            }, "11 SHA-512"),
            // El byte alterado está en el tercer bloque: cuando GCM lo detecta, los dos primeros
            // ya se escribieron en el temporal. Es el caso que advierte el comentario de camellia_gcm.rs
            ("tercer bloque alterado con el SHA-512 recalculado", {
                let r = paquete_de_varios_bloques();
                alterar_bloque(&r, 2 * (TAM_BLOQUE + TAM_ETIQUETA) as u64 + 100);
                recalcular_sha512(&r);
                r
            }, "12 Descifrado"),
            ("SHA-384 alterado", {
                let r = paquete_para_receptor();
                alterar_encabezado(&r, |e| e.sha384_original = "f".repeat(96));
                r
            }, "13 SHA-384"),
        ];

        for (caso, ruta, paso_esperado) in casos {
            let mut ctx = contexto();
            // Un archivo que ya estaba en recibidos antes del envío: un fallo no debe tocarlo
            fs::create_dir_all(&ctx.dir_recibidos).unwrap();
            fs::write(ctx.dir_recibidos.join("de antes.txt"), "no me borres").unwrap();

            let (resultado, avisos) = procesar_con_avisos(&ruta, &mut ctx);
            let acuse = &resultado.acuse;

            assert!(!acuse.ok, "{caso}: debió fallar");
            assert_eq!(acuse.paso_fallido.as_deref(), Some(paso_esperado), "{caso}");
            assert!(resultado.ruta_guardada.is_none(), "{caso}: no debió guardarse");
            assert!(!ruta.exists(), "{caso}: el paquete cifrado debió borrarse");
            assert_eq!(archivos_en(&ctx.dir_recibidos), vec!["de antes.txt".to_string()], "{caso}: quedaron sobras");
            assert_eq!(fs::read_to_string(ctx.dir_recibidos.join("de antes.txt")).unwrap(), "no me borres", "{caso}");

            // En el acuse, todos los eventos pasaron menos el último, que es el del paso que falló
            let (ultimo, anteriores) = acuse.eventos.split_last().expect("debió haber al menos un evento");
            assert!(anteriores.iter().all(|e| e.ok), "{caso}: un paso anterior falló");
            assert!(!ultimo.ok && ultimo.paso == paso_esperado, "{caso}: el último evento no es el fallo");

            // Y la interfaz recibió ese mismo fallo como último paso
            let ultimo_aviso = avisos.iter().rev().find_map(|a| match a {
                Avance::Paso(e) => Some(e), // find_map se queda con el primero que dé Some, desde el final
                _ => None,
            });
            assert_eq!(ultimo_aviso, Some(ultimo), "{caso}");

            let _ = fs::remove_dir_all(&ctx.dir_recibidos);
        }
    }

    #[test]
    // Con el modo defensa apagado, un paquete reenviado pasa otra vez: los pasos 9 a 13 no detectan repeticiones.
    // Esta prueba deja claro qué cubre el #6; el #7 agrega la contraparte con el modo encendido
    fn sin_modo_defensa_una_repeticion_no_se_detecta() {
        let mut ctx = contexto();
        let ruta = paquete_para_receptor();
        let copia = ruta.with_extension("copia");
        fs::copy(&ruta, &copia).unwrap(); // Lo que haría alguien que capturó el paquete y lo reenvía

        let (primero, _) = procesar_con_avisos(&ruta, &mut ctx);
        let (segundo, _) = procesar_con_avisos(&copia, &mut ctx);

        assert!(primero.acuse.ok && segundo.acuse.ok);
        assert_eq!(archivos_en(&ctx.dir_recibidos).len(), 2); // El segundo quedó como "(1)"
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    // ---------- Modo defensa: paso A ----------

    // Un receptor con el modo defensa encendido que ya aprobó al emisor de las pruebas
    fn contexto_defensa() -> ContextoReceptor {
        let mut ctx = contexto();
        ctx.modo_defensa = true;
        let emisor = &llaves().0;
        // insert agrega al diccionario: huella → llave pública, como quedaría después del registro
        ctx.emisores.insert(rsa_llaves::huella(&emisor.publica), emisor.publica.clone());
        ctx
    }

    // La fecha que trae el encabezado de un paquete, ya como fecha de chrono
    fn fecha_de(ruta: &Path) -> DateTime<Utc> {
        let fecha = leer_encabezado(ruta).unwrap().encabezado.fecha;
        DateTime::parse_from_rfc3339(&fecha).unwrap().with_timezone(&Utc)
    }

    // Procesa un paquete como si hubiera empezado a llegar `minutos` después de que se armó
    fn procesar_minutos_despues(ruta: &Path, ctx: &mut ContextoReceptor, minutos: i64) -> Resultado {
        let ahora = fecha_de(ruta) + chrono::Duration::minutes(minutos);
        procesar(ruta, ctx, ahora, &mut |_| {}).expect("no se pudo firmar el acuse")
    }

    #[test]
    // Con el modo encendido, un paquete sin alterar pasa A y los demás pasos, y queda anotado como visto
    fn con_modo_defensa_un_paquete_correcto_pasa_y_se_anota() {
        let mut ctx = contexto_defensa();
        let ruta = paquete_para_receptor();
        let encabezado = leer_encabezado(&ruta).unwrap().encabezado;

        let resultado = procesar_minutos_despues(&ruta, &mut ctx, 1);

        assert!(resultado.acuse.ok, "falló: {:?}", resultado.acuse.paso_fallido);
        assert_eq!(resultado.acuse.eventos[0].paso, "A Anti-repetición"); // A va antes que el 9
        assert!(ctx.vistos.contains(&clave_id(&encabezado.id)));
        assert!(ctx.vistos.contains(&clave_nonce(&encabezado.nonce)));
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Reenviar el mismo paquete falla en A, y el segundo no se guarda
    fn reenviar_el_mismo_paquete_falla_en_a() {
        let mut ctx = contexto_defensa();
        let ruta = paquete_para_receptor();
        let copia = ruta.with_extension("copia");
        fs::copy(&ruta, &copia).unwrap(); // Lo que haría alguien que capturó el paquete en la red

        let primero = procesar_minutos_despues(&ruta, &mut ctx, 1);
        let segundo = procesar_minutos_despues(&copia, &mut ctx, 2);

        assert!(primero.acuse.ok);
        assert_eq!(segundo.acuse.paso_fallido.as_deref(), Some("A Anti-repetición"));
        assert!(segundo.acuse.eventos.last().unwrap().detalle.contains("ese id ya se había recibido"));
        assert_eq!(archivos_en(&ctx.dir_recibidos).len(), 1); // Solo el primero
        assert!(!copia.exists(), "el reenvío también se borra");
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Un nonce que ya se usó también se rechaza, aunque el id sea nuevo
    fn un_nonce_ya_usado_falla_en_a() {
        let mut ctx = contexto_defensa();
        let ruta = paquete_para_receptor();
        let nonce = leer_encabezado(&ruta).unwrap().encabezado.nonce;
        ctx.vistos.insert(clave_nonce(&nonce)); // Como si otro paquete ya lo hubiera usado

        let resultado = procesar_minutos_despues(&ruta, &mut ctx, 1);

        assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("A Anti-repetición"));
        assert!(resultado.acuse.eventos.last().unwrap().detalle.contains("nonce"));
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // La ventana es de 30 minutos hacia atrás y hacia adelante
    fn la_fecha_debe_estar_dentro_de_la_ventana() {
        for (minutos, debe_pasar) in [(29, true), (-29, true), (31, false), (-31, false), (60 * 24, false)] {
            let mut ctx = contexto_defensa();
            let ruta = paquete_para_receptor();
            let resultado = procesar_minutos_despues(&ruta, &mut ctx, minutos);
            if debe_pasar {
                assert!(resultado.acuse.ok, "{minutos} min debió pasar: {:?}", resultado.acuse.paso_fallido);
            } else {
                assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("A Anti-repetición"), "{minutos} min");
            }
            let _ = fs::remove_dir_all(&ctx.dir_recibidos);
        }
    }

    #[test]
    // Una fecha que no es RFC 3339 falla en A
    fn una_fecha_invalida_falla_en_a() {
        let mut ctx = contexto_defensa();
        let ruta = paquete_para_receptor();
        alterar_encabezado(&ruta, |e| e.fecha = "ayer en la tarde".into());

        let resultado = procesar(&ruta, &mut ctx, Utc::now(), &mut |_| {}).expect("no se pudo firmar el acuse");

        assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("A Anti-repetición"));
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Un paquete que falla en cualquier paso no se anota como visto
    fn un_paquete_que_falla_no_se_anota_como_visto() {
        let mut ctx = contexto_defensa();
        // Un paquete legítimo pero cerrado para otro equipo: pasa A, y falla en el 10 sin haber sido alterado
        let ruta = paquete_real(&Contenido::Texto("no es para ti".into()), &llaves().2.publica);

        let resultado = procesar_minutos_despues(&ruta, &mut ctx, 1);

        assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("10 Extracción"));
        assert!(ctx.vistos.is_empty(), "no debió anotarse: {:?}", ctx.vistos);
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    // ---------- Modo defensa: paso B ----------

    #[test]
    // Con el emisor aprobado y la firma intacta, B pasa justo después de A
    fn una_firma_valida_pasa_b() {
        let mut ctx = contexto_defensa();
        let ruta = paquete_para_receptor();

        let resultado = procesar_minutos_despues(&ruta, &mut ctx, 1);

        assert!(resultado.acuse.ok, "falló: {:?}", resultado.acuse.paso_fallido);
        let pasos: Vec<&str> = resultado.acuse.eventos.iter().map(|e| e.paso.as_str()).collect();
        assert_eq!(pasos, PASOS_RECEPTOR.to_vec()); // Los siete, de A al 13, en orden
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Un emisor que este equipo nunca aprobó falla en B, aunque su paquete esté perfecto
    fn un_emisor_no_aprobado_falla_en_b() {
        let mut ctx = contexto_defensa();
        ctx.emisores.clear(); // clear vacía el diccionario: nadie está aprobado
        let ruta = paquete_para_receptor();

        let resultado = procesar_minutos_despues(&ruta, &mut ctx, 1);

        assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("B Firma"));
        assert!(resultado.acuse.eventos.last().unwrap().detalle.contains("no está aprobado"));
        assert!(archivos_en(&ctx.dir_recibidos).is_empty());
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Una firma con un bit cambiado, o que ya no es base64, falla en B
    fn una_firma_alterada_falla_en_b() {
        let alteraciones: [fn(&mut Encabezado); 2] = [
            |e| {
                let mut firma = STANDARD.decode(&e.firma).unwrap();
                firma[0] ^= 1;
                e.firma = STANDARD.encode(firma);
            },
            |e| e.firma = "@@ no es base64 @@".into(),
        ];
        for alterar in alteraciones {
            let mut ctx = contexto_defensa();
            let ruta = paquete_para_receptor();
            alterar_encabezado(&ruta, alterar);
            let resultado = procesar_minutos_despues(&ruta, &mut ctx, 1);
            assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("B Firma"));
            let _ = fs::remove_dir_all(&ctx.dir_recibidos);
        }
    }

    #[test]
    // Cambiar cualquier campo firmado lo detecta B, antes de los pasos de la rúbrica.
    // Sin modo defensa, ese mismo cambio llega hasta el paso que lo revisa (aquí, el 13)
    fn cambiar_un_campo_firmado_falla_en_b() {
        let ruta = paquete_para_receptor();
        alterar_encabezado(&ruta, |e| e.sha384_original = "0".repeat(96));
        let copia = ruta.with_extension("copia");
        fs::copy(&ruta, &copia).unwrap();

        let mut con_defensa = contexto_defensa();
        let resultado = procesar_minutos_despues(&ruta, &mut con_defensa, 1);
        assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("B Firma"));

        let mut sin_defensa = contexto();
        let resultado = procesar_minutos_despues(&copia, &mut sin_defensa, 1);
        assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("13 SHA-384"));

        let _ = fs::remove_dir_all(&con_defensa.dir_recibidos);
        let _ = fs::remove_dir_all(&sin_defensa.dir_recibidos);
    }

    // ---------- Suplantación: por qué existe el modo defensa ----------

    #[test]
    // Un atacante arma un paquete COMPLETO con su propio contenido: su propia llave de Camellia,
    // cerrada con la llave pública del receptor (que es pública), y los tres hashes bien calculados.
    // Sin modo defensa, el receptor lo acepta como bueno. Con el modo encendido, falla en B
    fn una_suplantacion_pasa_sin_defensa_y_falla_con_defensa() {
        let atacante = &llaves().2; // Un equipo que el receptor nunca aprobó
        let mensaje = Contenido::Texto("deposita a la cuenta 0000 del atacante".into());
        let ruta = paquete_de(atacante, &mensaje, &llaves().1.publica);
        let copia = ruta.with_extension("copia");
        fs::copy(&ruta, &copia).unwrap();

        // Sin modo defensa: pasa del 9 al 13 y el mensaje del atacante queda guardado
        let mut sin_defensa = contexto();
        let resultado = procesar_minutos_despues(&ruta, &mut sin_defensa, 1);
        assert!(resultado.acuse.ok, "sin defensa la suplantación pasa");
        let guardado = resultado.ruta_guardada.unwrap();
        assert_eq!(fs::read_to_string(&guardado).unwrap(), "deposita a la cuenta 0000 del atacante");

        // Con modo defensa: falla en B, antes de abrir nada, y no se guarda
        let mut con_defensa = contexto_defensa();
        let resultado = procesar_minutos_despues(&copia, &mut con_defensa, 1);
        assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("B Firma"));
        assert!(archivos_en(&con_defensa.dir_recibidos).is_empty());

        let _ = fs::remove_dir_all(&sin_defensa.dir_recibidos);
        let _ = fs::remove_dir_all(&con_defensa.dir_recibidos);
    }

    #[test]
    // El atacante se hace pasar por el emisor real: pone su huella en el encabezado y vuelve a firmar
    // con su propia llave. B verifica con la llave registrada del emisor real, y no cuadra
    fn una_suplantacion_con_la_huella_del_emisor_real_falla_en_b() {
        let atacante = &llaves().2;
        let huella_real = rsa_llaves::huella(&llaves().0.publica);
        let ruta = paquete_de(atacante, &Contenido::Texto("soy el emisor, créeme".into()), &llaves().1.publica);
        alterar_encabezado(&ruta, |e| {
            e.huella_emisor = huella_real; // Se presenta como el emisor aprobado
            let firma = rsa_llaves::firmar_pss(&atacante.privada, &e.bytes_para_firmar()).unwrap();
            e.firma = STANDARD.encode(firma); // Y firma todo de nuevo, con lo único que tiene: su llave
        });

        let mut ctx = contexto_defensa();
        let resultado = procesar_minutos_despues(&ruta, &mut ctx, 1);

        assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("B Firma"));
        assert!(resultado.acuse.eventos.last().unwrap().detalle.contains("la firma no corresponde"));
        assert!(archivos_en(&ctx.dir_recibidos).is_empty());
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    // ---------- Acuse firmado (#8) ----------

    #[test]
    // El acuse sale firmado tanto si pasa como si falla, y el emisor lo comprueba con la pública del receptor
    fn el_acuse_sale_firmado_si_pasa_y_si_falla() {
        let mut ctx = contexto();
        let (bueno, _) = procesar_con_avisos(&paquete_para_receptor(), &mut ctx);
        let (basura, _) = procesar_con_avisos(&temporal(b"esto no es un paquete"), &mut ctx);

        assert!(bueno.acuse.ok && !basura.acuse.ok);
        acuse::verificar(&bueno.acuse, &llaves().1.publica).expect("el acuse correcto debió verificarse");
        acuse::verificar(&basura.acuse, &llaves().1.publica).expect("el acuse de fallo también va firmado");
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }

    #[test]
    // Si la firma falla, procesar devuelve Err y no deja archivos. Una llave de 512 bits es muy chica para PSS con SHA-256
    fn sin_firma_da_error_y_no_deja_nada() {
        let mut ctx = contexto();
        let chica = RsaPrivateKey::new(&mut rand::thread_rng(), 512).unwrap();
        ctx.identidad = Identidad { publica: chica.to_public_key(), privada: chica }; // to_public_key saca la pública de la privada
        let ruta = temporal(b"esto no es un paquete");

        let resultado = procesar(&ruta, &mut ctx, ahora_fijo(), &mut |_| {});

        assert!(resultado.is_err());
        assert!(!ruta.exists(), "el paquete debió borrarse");
        assert!(archivos_en(&ctx.dir_recibidos).is_empty());
        assert!(ctx.vistos.is_empty(), "un envío sin acuse firmado no se anota como visto");
    }

    #[test]
    // Lo visto se anota en procesar, después de firmar: un paquete correcto queda anotado,
    // y su acuse ya va firmado en el momento en que se anota
    fn lo_visto_se_anota_despues_de_firmar() {
        let mut ctx = contexto();
        let ruta = paquete_para_receptor();
        let encabezado = leer_encabezado(&ruta).unwrap().encabezado;

        let (resultado, _) = procesar_con_avisos(&ruta, &mut ctx);

        acuse::verificar(&resultado.acuse, &llaves().1.publica).expect("el acuse debió ir firmado");
        assert_eq!(ctx.vistos.len(), 2); // El id y el nonce, nada más
        assert!(ctx.vistos.contains(&clave_id(&encabezado.id)));
        assert!(ctx.vistos.contains(&clave_nonce(&encabezado.nonce)));
        let _ = fs::remove_dir_all(&ctx.dir_recibidos);
    }
}
