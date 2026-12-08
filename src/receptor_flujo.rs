// [Tsubaki-KUL85G]

use crate::acuse::{self, Acuse};
use crate::cripto::rsa_llaves::{self, Identidad};
use crate::cripto::{camellia_gcm, hashes};
use crate::error::ErrorCanal;
use crate::evento::{Avance, Evento, PASOS_RECEPTOR};
use crate::paquete::{Encabezado, MAX_CONTENIDO, MAX_ENCABEZADO, TAM_BLOQUE, TAM_ETIQUETA, VERSION};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use rsa::{RsaPrivateKey, RsaPublicKey};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

// [Tsubaki-JCGVZA]
pub const VENTANA_MINUTOS: i64 = 30;

// [Tsubaki-SNPF3S]
const MAX_BLOQUES: u64 = MAX_CONTENIDO + (MAX_CONTENIDO / TAM_BLOQUE as u64 + 2) * TAM_ETIQUETA as u64 + TAM_BLOQUE as u64;

// [Tsubaki-B2HUJ8]
const MAX_NOMBRE_BYTES: usize = 4096;

// [Tsubaki-V9SXD3]
const MAX_NOMBRE: usize = 120;

// [Tsubaki-9ZPTS8]
const NOMBRE_RESPALDO: &str = "archivo";

// [Tsubaki-M5ZTFM]
const PROHIBIDOS: &[char] = &['<', '>', ':', '"', '|', '?', '*'];

// [Tsubaki-VKP7MC]
const RESERVADOS: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2",
    "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

// [Tsubaki-KUHLUG]
pub struct ContextoReceptor {
    pub identidad: Identidad,
    pub emisores: HashMap<String, RsaPublicKey>,
    pub vistos: HashSet<String>,
    pub modo_defensa: bool,
    pub dir_recibidos: PathBuf,
}

// [Tsubaki-VAXPHR]
pub struct Resultado {
    pub acuse: Acuse,
    pub ruta_guardada: Option<PathBuf>,
}

// [Tsubaki-U7CE8V]
struct PaqueteLeido {
    encabezado: Encabezado,
    inicio_bloques: u64,
    tam_bloques: u64,
}

// [Tsubaki-AGJY3N]
pub fn procesar(cuerpo: &Path, ctx: &mut ContextoReceptor, ahora: DateTime<Utc>, avisar: &mut dyn FnMut(Avance)) -> Result<Resultado, ErrorCanal> {
    let sha512_paquete = File::open(cuerpo).ok().and_then(|f| hashes::sha512_hex(BufReader::new(f)).ok()).unwrap_or_default();

    let temporal = ctx.dir_recibidos.join(format!(".tsubakidrop-{}.parcial", uuid::Uuid::new_v4()));

    let mut eventos = Vec::new();
    let mut id = String::new();
    let mut paso_actual = "Formato";

    let resultado = validar(cuerpo, ctx, ahora, &temporal, &mut eventos, &mut id, &mut paso_actual, avisar);

    let _ = fs::remove_file(cuerpo);
    let _ = fs::remove_file(&temporal);

    let mut nonce_aprobado = None;

    let mut salida = match resultado {
        Ok((ruta, nonce)) => {
            nonce_aprobado = Some(nonce);
            Resultado {
                acuse: Acuse { id, sha512_paquete, ok: true, paso_fallido: None, eventos, firma: String::new() },
                ruta_guardada: Some(ruta),
            }
        }
        Err(e) => {
            let (paso, detalle) = match e {
                ErrorCanal::Validacion { paso, motivo } => (paso, motivo),
                otro => (paso_actual.to_string(), otro.to_string()),
            };
            let evento = Evento::fallo(paso.clone(), detalle);
            avisar(Avance::Paso(evento.clone()));
            eventos.push(evento);
            Resultado {
                acuse: Acuse { id, sha512_paquete, ok: false, paso_fallido: Some(paso), eventos, firma: String::new() },
                ruta_guardada: None,
            }
        }
    };

    if let Err(e) = acuse::firmar(&mut salida.acuse, &ctx.identidad.privada) {
        if let Some(ruta) = &salida.ruta_guardada {
            let _ = fs::remove_file(ruta);
        }
        return Err(e);
    }

    if let Some(nonce) = nonce_aprobado {
        ctx.vistos.insert(clave_id(&salida.acuse.id));
        ctx.vistos.insert(clave_nonce(&nonce));
    }
    Ok(salida)
}

// [Tsubaki-ZK2CY8]
#[allow(clippy::too_many_arguments)]
fn validar(
    cuerpo: &Path,
    ctx: &ContextoReceptor,
    ahora: DateTime<Utc>,
    temporal: &Path,
    eventos: &mut Vec<Evento>,
    id: &mut String,
    paso: &mut &'static str,
    avisar: &mut dyn FnMut(Avance),
) -> Result<(PathBuf, String), ErrorCanal> {
    let mut listo = |paso: &str, detalle: &str, avisar: &mut dyn FnMut(Avance)| {
        let evento = Evento::ok(paso, detalle);
        avisar(Avance::Paso(evento.clone()));
        eventos.push(evento);
    };

    *paso = "Formato";
    let leido = leer_encabezado(cuerpo)?;
    *id = leido.encabezado.id.clone();

    if ctx.modo_defensa {
        *paso = PASOS_RECEPTOR[0];
        paso_a_anti_repeticion(&leido.encabezado, &ctx.vistos, ahora)?;
        listo(paso, "id y nonce nuevos; fecha dentro de la ventana de 30 minutos", avisar);

        *paso = PASOS_RECEPTOR[1];
        paso_b_firma(&leido.encabezado, &ctx.emisores)?;
        listo(paso, &format!("firma válida del emisor {}", leido.encabezado.huella_emisor), avisar);
    }

    *paso = PASOS_RECEPTOR[2];
    let password = paso_9_blake2(&leido.encabezado)?;
    listo(paso, "coincide", avisar);

    *paso = PASOS_RECEPTOR[3];
    let llave = paso_10_extraccion(&password, &ctx.identidad.privada)?;
    listo(paso, "contraseña abierta con la llave privada de este equipo", avisar);

    *paso = PASOS_RECEPTOR[4];
    let prefijo = paso_11_sha512(cuerpo, &leido, avisar)?;
    listo(paso, "coincide", avisar);

    *paso = PASOS_RECEPTOR[5];
    fs::create_dir_all(&ctx.dir_recibidos)?;
    let nombre = paso_12_descifrado(cuerpo, &leido, &llave, &prefijo, temporal, avisar)?;
    listo(paso, "mensaje descifrado; archivo cifrado eliminado", avisar);

    *paso = PASOS_RECEPTOR[6];
    paso_13_sha384(temporal, &leido.encabezado, avisar)?;
    let ruta = guardar(temporal, &nombre, &leido.encabezado, ahora, &ctx.dir_recibidos)?;
    listo(paso, "Sistema listo", avisar);

    Ok((ruta, leido.encabezado.nonce))
}

// [Tsubaki-7X4NKP]
fn leer_encabezado(cuerpo: &Path) -> Result<PaqueteLeido, ErrorCanal> {
    let mut archivo = File::open(cuerpo)?;
    let tam_total = archivo.metadata()?.len();

    let mut largo_bytes = [0u8; 4];
    archivo
        .read_exact(&mut largo_bytes)
        .map_err(|_| formato("el paquete está vacío o no trae el largo del encabezado"))?;
    let largo = u32::from_be_bytes(largo_bytes) as u64;

    if largo == 0 || largo > MAX_ENCABEZADO as u64 {
        return Err(formato(&format!("el encabezado dice medir {largo} bytes; debe medir de 1 a {MAX_ENCABEZADO}")));
    }
    if 4 + largo > tam_total {
        return Err(formato("el encabezado está cortado"));
    }

    let mut json = vec![0u8; largo as usize];
    archivo.read_exact(&mut json)?;
    let encabezado: Encabezado =
        serde_json::from_slice(&json).map_err(|e| formato(&format!("el encabezado no es un JSON válido: {e}")))?;

    if encabezado.version != VERSION {
        return Err(formato(&format!("versión {} desconocida; este programa entiende la {VERSION}", encabezado.version)));
    }

    let inicio_bloques = 4 + largo;
    let tam_bloques = tam_total - inicio_bloques;
    if tam_bloques < TAM_ETIQUETA as u64 {
        return Err(formato("no trae contenido cifrado"));
    }
    if tam_bloques > MAX_BLOQUES {
        return Err(formato("el contenido cifrado pasa del máximo de 4 GiB"));
    }

    Ok(PaqueteLeido { encabezado, inicio_bloques, tam_bloques })
}

// [Tsubaki-FXH5B6]
fn paso_a_anti_repeticion(encabezado: &Encabezado, vistos: &HashSet<String>, ahora: DateTime<Utc>) -> Result<(), ErrorCanal> {
    let paso = PASOS_RECEPTOR[0];

    if vistos.contains(&clave_id(&encabezado.id)) {
        return Err(falla(paso, "repetición detectada: ese id ya se había recibido"));
    }
    if vistos.contains(&clave_nonce(&encabezado.nonce)) {
        return Err(falla(paso, "repetición detectada: ese nonce ya se había usado"));
    }

    let fecha = DateTime::parse_from_rfc3339(&encabezado.fecha)
        .map_err(|_| falla(paso, "la fecha del paquete no es válida"))?
        .with_timezone(&Utc);

    let diferencia = (ahora - fecha).num_seconds().abs();
    if diferencia > VENTANA_MINUTOS * 60 {
        return Err(falla(
            paso,
            &format!("la fecha del paquete está a {} minutos; el máximo es {VENTANA_MINUTOS}", diferencia / 60),
        ));
    }
    Ok(())
}

// [Tsubaki-52W7QP]
fn paso_b_firma(encabezado: &Encabezado, emisores: &HashMap<String, RsaPublicKey>) -> Result<(), ErrorCanal> {
    let paso = PASOS_RECEPTOR[1];

    let publica = emisores
        .get(&encabezado.huella_emisor)
        .ok_or_else(|| falla(paso, "el emisor no está aprobado en este equipo"))?;

    let firma = STANDARD
        .decode(&encabezado.firma)
        .map_err(|_| falla(paso, "la firma no es base64 válido: la comunicación fue alterada"))?;

    rsa_llaves::verificar_pss(publica, &encabezado.bytes_para_firmar(), &firma)
        .map_err(|_| falla(paso, "la firma no corresponde: el paquete fue alterado o no lo mandó ese emisor"))?;
    Ok(())
}

// [Tsubaki-3KFFRT]
fn paso_9_blake2(encabezado: &Encabezado) -> Result<Vec<u8>, ErrorCanal> {
    let paso = PASOS_RECEPTOR[2];

    let password = STANDARD
        .decode(&encabezado.password_cifrado)
        .map_err(|_| falla(paso, "la contraseña cifrada no es base64 válido: la comunicación fue alterada"))?;

    let calculado = hashes::blake2b_hex(&password);
    if !hashes::coincide(&encabezado.blake2_password, &calculado) {
        return Err(falla(paso, "el Blake2 de la contraseña cifrada no coincide: la comunicación fue alterada"));
    }
    Ok(password)
}

// [Tsubaki-HGP4NS]
fn paso_10_extraccion(password: &[u8], privada: &RsaPrivateKey) -> Result<Zeroizing<[u8; 32]>, ErrorCanal> {
    let paso = PASOS_RECEPTOR[3];

    let abierta = Zeroizing::new(
        rsa_llaves::descifrar_oaep(privada, password)
            .map_err(|_| falla(paso, "no se pudo abrir la contraseña con la llave privada de este equipo"))?,
    );

    if abierta.len() != 32 {
        return Err(falla(paso, "la contraseña abierta no mide 32 bytes"));
    }
    let mut llave = Zeroizing::new([0u8; 32]);
    llave.copy_from_slice(&abierta);
    Ok(llave)
}

// [Tsubaki-FJYPU3]
fn paso_11_sha512(cuerpo: &Path, leido: &PaqueteLeido, avisar: &mut dyn FnMut(Avance)) -> Result<[u8; 7], ErrorCanal> {
    let paso = PASOS_RECEPTOR[4];

    let nonce = STANDARD
        .decode(&leido.encabezado.nonce)
        .map_err(|_| falla(paso, "el nonce no es base64 válido: la comunicación fue alterada"))?;
    let prefijo: [u8; 7] = nonce
        .try_into()
        .map_err(|_| falla(paso, "el nonce no mide 7 bytes: la comunicación fue alterada"))?;

    let prefijo_y_bloques = io::Cursor::new(prefijo).chain(lector_de_bloques(cuerpo, leido, avisar)?);
    let calculado = hashes::sha512_hex(prefijo_y_bloques)?;
    if !hashes::coincide(&leido.encabezado.sha512_cifrado, &calculado) {
        return Err(falla(paso, "el SHA-512 del mensaje cifrado no coincide: la comunicación fue alterada"));
    }
    Ok(prefijo)
}

// [Tsubaki-GMXCHJ]
fn paso_12_descifrado(
    cuerpo: &Path,
    leido: &PaqueteLeido,
    llave: &[u8; 32],
    prefijo: &[u8; 7],
    temporal: &Path,
    avisar: &mut dyn FnMut(Avance),
) -> Result<String, ErrorCanal> {
    let paso = PASOS_RECEPTOR[5];

    let salida = BufWriter::new(File::create(temporal)?);
    let mut separador = SeparadorNombre { salida, cabecera: Vec::new(), largo_nombre: None, nombre: None };
    let bloques = lector_de_bloques(cuerpo, leido, avisar)?;

    camellia_gcm::descifrar(llave, prefijo, &leido.encabezado.aad(), bloques, &mut separador).map_err(|e| match e {
        ErrorCanal::Io(m) => falla(paso, &format!("no se pudo escribir el mensaje descifrado: {m}")),
        _ => falla(paso, "un bloque no pasó la verificación de GCM: la comunicación fue alterada"),
    })?;

    let nombre = separador.nombre.ok_or_else(|| falla(paso, "el mensaje descifrado no trae el nombre completo"))?;

    fs::remove_file(cuerpo).map_err(|e| falla(paso, &format!("no se pudo borrar el archivo cifrado: {e}")))?;

    Ok(String::from_utf8_lossy(&nombre).into_owned())
}

// [Tsubaki-DLR8FZ]
fn paso_13_sha384(temporal: &Path, encabezado: &Encabezado, avisar: &mut dyn FnMut(Avance)) -> Result<(), ErrorCanal> {
    let paso = PASOS_RECEPTOR[6];
    let total = fs::metadata(temporal)?.len();
    let lector = ConAvance { interno: BufReader::new(File::open(temporal)?), hechos: 0, total, avisado: 0, avisar };
    let calculado = hashes::sha384_hex(lector)?;
    if !hashes::coincide(&encabezado.sha384_original, &calculado) {
        return Err(falla(paso, "Vulneración: el SHA-384 del mensaje descifrado no coincide con el del original"));
    }
    Ok(())
}

// [Tsubaki-HYBT5A]
fn guardar(temporal: &Path, nombre: &str, encabezado: &Encabezado, ahora: DateTime<Utc>, dir: &Path) -> Result<PathBuf, ErrorCanal> {
    let nombre = if nombre.is_empty() {
        format!("mensaje-{}-{}.txt", id_corto(&encabezado.id), ahora.format("%Y%m%d-%H%M%S"))
    } else {
        nombre_seguro(nombre)
    };

    let (raiz, extension) = match nombre.rsplit_once('.') {
        Some((r, e)) if !r.is_empty() => (r.to_string(), format!(".{e}")),
        _ => (nombre.clone(), String::new()),
    };

    for n in 0..10_000 {
        let candidato = if n == 0 { nombre.clone() } else { format!("{raiz} ({n}){extension}") };
        let ruta = dir.join(&candidato);
        match OpenOptions::new().write(true).create_new(true).open(&ruta) {
            Ok(_) => {
                fs::rename(temporal, &ruta)?;
                return Ok(ruta);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(ErrorCanal::Io(format!("ya existen demasiados archivos llamados \"{nombre}\"")))
}

// [Tsubaki-7FH2PK]
fn id_corto(id: &str) -> String {
    let corto: String = id.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
    if corto.is_empty() { "sinid".to_string() } else { corto }
}

// [Tsubaki-U72HB4]
pub fn nombre_seguro(nombre: &str) -> String {
    let base = nombre.rsplit(['/', '\\']).next().unwrap_or("");

    let sin_prohibidos: String = base.chars().filter(|c| !c.is_control() && !PROHIBIDOS.contains(c)).collect();

    let recortado = recortar(quitar_orillas(&sin_prohibidos), MAX_NOMBRE);
    let limpio = quitar_orillas(&recortado);

    if limpio.is_empty() {
        return NOMBRE_RESPALDO.to_string();
    }

    let raiz = limpio.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    if RESERVADOS.contains(&raiz.as_str()) {
        return format!("_{limpio}");
    }
    limpio.to_string()
}

// [Tsubaki-HFN2N5]
fn quitar_orillas(texto: &str) -> &str {
    texto.trim_matches(|c: char| c == ' ' || c == '.')
}

// [Tsubaki-RNU34L]
fn recortar(nombre: &str, maximo: usize) -> String {
    let caracteres: Vec<char> = nombre.chars().collect();
    if caracteres.len() <= maximo {
        return nombre.to_string();
    }

    let extension: Vec<char> = match caracteres.iter().rposition(|c| *c == '.') {
        Some(punto) if caracteres.len() - punto <= 11 => caracteres[punto..].to_vec(),
        _ => Vec::new(),
    };

    let espacio = maximo - extension.len();
    let raiz = &caracteres[..caracteres.len() - extension.len()];
    raiz[..espacio.min(raiz.len())].iter().chain(extension.iter()).collect()
}

// [Tsubaki-LPUZZ4]
fn falla(paso: &str, motivo: &str) -> ErrorCanal {
    ErrorCanal::Validacion { paso: paso.to_string(), motivo: motivo.to_string() }
}

// [Tsubaki-3DE6SH]
fn formato(motivo: &str) -> ErrorCanal {
    ErrorCanal::Formato(motivo.to_string())
}

// [Tsubaki-D7PEPX]
fn clave_id(id: &str) -> String {
    format!("id:{id}")
}

// [Tsubaki-4XFBWY]
fn clave_nonce(nonce: &str) -> String {
    format!("nonce:{nonce}")
}

// [Tsubaki-UYSN8A]
fn lector_de_bloques<'a>(
    cuerpo: &Path,
    leido: &PaqueteLeido,
    avisar: &'a mut dyn FnMut(Avance),
) -> Result<impl Read + 'a, ErrorCanal> {
    let mut archivo = File::open(cuerpo)?;
    archivo.seek(SeekFrom::Start(leido.inicio_bloques))?;
    let bloques = BufReader::new(archivo).take(leido.tam_bloques);
    Ok(ConAvance { interno: bloques, hechos: 0, total: leido.tam_bloques, avisado: 0, avisar })
}

// [Tsubaki-MLG94K]
struct ConAvance<'a, R> {
    interno: R,
    hechos: u64,
    total: u64,
    avisado: u64,
    avisar: &'a mut dyn FnMut(Avance),
}

impl<R: Read> Read for ConAvance<'_, R> {
    // [Tsubaki-8FPKVG]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.interno.read(buf)?;
        self.hechos += n as u64;
        let al_final = n == 0 && self.avisado < self.hechos;
        if self.hechos - self.avisado >= TAM_BLOQUE as u64 || al_final {
            self.avisado = self.hechos;
            (self.avisar)(Avance::Bytes { hechos: self.hechos, total: self.total });
        }
        Ok(n)
    }
}

// [Tsubaki-RDQNWM]
struct SeparadorNombre<W: Write> {
    salida: W,
    cabecera: Vec<u8>,
    largo_nombre: Option<usize>,
    nombre: Option<Vec<u8>>,
}

impl<W: Write> Write for SeparadorNombre<W> {
    // [Tsubaki-UZS5HK]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut resto = buf;

        while self.nombre.is_none() && !resto.is_empty() {
            let falta = match self.largo_nombre {
                None => 4 - self.cabecera.len(),
                Some(n) => 4 + n - self.cabecera.len(),
            };
            let toma = falta.min(resto.len());
            self.cabecera.extend_from_slice(&resto[..toma]);
            resto = &resto[toma..];

            if self.largo_nombre.is_none() && self.cabecera.len() == 4 {
                let c = &self.cabecera;
                let n = u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as usize;
                if n > MAX_NOMBRE_BYTES {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "el nombre del archivo es demasiado largo"));
                }
                self.largo_nombre = Some(n);
            }
            if let Some(n) = self.largo_nombre {
                if self.cabecera.len() == 4 + n {
                    self.nombre = Some(self.cabecera[4..].to_vec());
                }
            }
        }

        if !resto.is_empty() {
            self.salida.write_all(resto)?;
        }
        Ok(buf.len())
    }

    // [Tsubaki-RHK953]
    fn flush(&mut self) -> io::Result<()> {
        self.salida.flush()
    }
}

#[cfg(test)]
#[path = "pruebas/receptor_flujo.rs"]
mod pruebas;
