// [Tsubaki-ACGEQ9]

use crate::codificacion::lp;
use crate::cripto::rsa_llaves::{self, Identidad};
use crate::cripto::{camellia_gcm, hashes};
use crate::error::ErrorCanal;
use crate::evento::{Avance, Evento, PASOS_EMISOR};
use crate::paquete::{Encabezado, MAX_CONTENIDO, MAX_ENCABEZADO, TAM_BLOQUE, TAM_ETIQUETA, VERSION};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{SecondsFormat, Utc};
use rsa::RsaPublicKey;
use rand::{rngs::OsRng, RngCore};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use zeroize::Zeroizing;

// [Tsubaki-8NN72U]
pub enum Contenido {
    Texto(String),
    Archivo(PathBuf),
}

// [Tsubaki-PY8CPK]
pub fn armar_paquete(
    contenido: &Contenido,
    publica_receptor: &RsaPublicKey,
    emisor: &Identidad,
    destino: &Path,
    avisar: &mut dyn FnMut(Avance),
) -> Result<(), ErrorCanal> {
    let temporal = ruta_temporal(destino);
    let mut paso_actual = PASOS_EMISOR[0];

    let resultado = if destino.exists() {
        Err(ErrorCanal::Io(format!("ya existe un archivo en {}, no se sobrescribe", destino.display())))
    } else {
        armar(contenido, publica_receptor, emisor, destino, &temporal, &mut paso_actual, avisar)
    };

    let _ = fs::remove_file(&temporal);
    if let Err(e) = &resultado {
        avisar(Avance::Paso(Evento::fallo(paso_actual, e.to_string())));
    }
    resultado
}

// [Tsubaki-SR9C4Y]
fn armar(
    contenido: &Contenido,
    publica_receptor: &RsaPublicKey,
    emisor: &Identidad,
    destino: &Path,
    temporal: &Path,
    paso: &mut &'static str,
    avisar: &mut dyn FnMut(Avance),
) -> Result<(), ErrorCanal> {
    *paso = PASOS_EMISOR[0];
    let (nombre, tamano, estado) = capturar(contenido)?;
    comprobar_espacio(destino, espacio_necesario(tamano, nombre.len() as u64))?;
    let descripcion = if nombre.is_empty() { "mensaje de texto".to_string() } else { format!("archivo \"{nombre}\"") };
    avisar(Avance::Paso(Evento::ok(*paso, format!("{descripcion}, {tamano} bytes"))));

    *paso = PASOS_EMISOR[1];
    let sha384_original = hashes::sha384_hex(ConAvance::nuevo(abrir(contenido)?, tamano, avisar))?;
    avisar(Avance::Paso(Evento::ok(*paso, sha384_original.clone())));

    *paso = PASOS_EMISOR[2];
    let mut llave = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut llave[..]);
    let prefijo: [u8; 7] = rand::random();
    let id = uuid::Uuid::new_v4().to_string();
    let fecha = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);

    let aad = lp(&[VERSION.to_string().as_bytes(), id.as_bytes(), fecha.as_bytes()]);

    let claro = io::Cursor::new(lp(&[nombre.as_bytes()])).chain(ConAvance::nuevo(abrir(contenido)?, tamano, avisar));
    let salida = BufWriter::new(OpenOptions::new().write(true).create_new(true).open(temporal)?);
    camellia_gcm::cifrar(&llave, &prefijo, &aad, claro, salida)?;

    comprobar_sin_cambios(contenido, &estado)?;

    let password_cifrado = rsa_llaves::cifrar_oaep(publica_receptor, &llave[..])?;
    avisar(Avance::Paso(Evento::ok(*paso, "contenido con Camellia-256-GCM, llave con RSA-OAEP")));

    *paso = PASOS_EMISOR[3];
    let tamano_cifrado = fs::metadata(temporal)?.len();
    let bloques = BufReader::new(File::open(temporal)?);
    let prefijo_y_bloques = io::Cursor::new(prefijo).chain(ConAvance::nuevo(bloques, tamano_cifrado, avisar));
    let sha512_cifrado = hashes::sha512_hex(prefijo_y_bloques)?;
    avisar(Avance::Paso(Evento::ok(*paso, sha512_cifrado.clone())));

    *paso = PASOS_EMISOR[4];
    let blake2_password = hashes::blake2b_hex(&password_cifrado);
    avisar(Avance::Paso(Evento::ok(*paso, blake2_password.clone())));

    *paso = PASOS_EMISOR[5];
    let mut encabezado = Encabezado {
        version: VERSION,
        id,
        fecha,
        nonce: STANDARD.encode(prefijo),
        password_cifrado: STANDARD.encode(&password_cifrado),
        sha384_original,
        sha512_cifrado,
        blake2_password,
        huella_emisor: rsa_llaves::huella(&emisor.publica),
        firma: String::new(),
    };
    let firma = rsa_llaves::firmar_pss(&emisor.privada, &encabezado.bytes_para_firmar())?;
    encabezado.firma = STANDARD.encode(firma);

    escribir_paquete(&encabezado, temporal, destino)?;
    avisar(Avance::Paso(Evento::ok(*paso, format!("firmado con la llave {}", encabezado.huella_emisor))));
    Ok(())
}

// [Tsubaki-73Q2HL]
#[derive(Debug, PartialEq)]
struct EstadoArchivo {
    tamano: u64,
    modificado: Option<SystemTime>,
}

impl EstadoArchivo {
    // [Tsubaki-QZA8W6]
    fn leer(ruta: &Path) -> Result<Self, ErrorCanal> {
        let datos = fs::metadata(ruta)?;
        Ok(Self { tamano: datos.len(), modificado: datos.modified().ok() })
    }
}

// [Tsubaki-2C2TVA]
fn capturar(contenido: &Contenido) -> Result<(String, u64, Option<EstadoArchivo>), ErrorCanal> {
    match contenido {
        Contenido::Texto(texto) => Ok((String::new(), texto.len() as u64, None)),
        Contenido::Archivo(ruta) => {
            let datos = fs::metadata(ruta)?;
            if !datos.is_file() {
                return Err(ErrorCanal::Formato(format!("{} no es un archivo", ruta.display())));
            }
            if datos.len() > MAX_CONTENIDO {
                return Err(ErrorCanal::Formato(format!("el archivo mide {} bytes, el máximo es 4 GiB", datos.len())));
            }
            let nombre = ruta.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            Ok((nombre, datos.len(), Some(EstadoArchivo::leer(ruta)?)))
        }
    }
}

// [Tsubaki-AJ9FWN]
fn espacio_necesario(tamano: u64, largo_nombre: u64) -> u64 {
    let claro = 4 + largo_nombre + tamano;
    let bloques = claro.div_ceil(TAM_BLOQUE as u64).max(1);
    let cifrado = claro + bloques * TAM_ETIQUETA as u64;
    cifrado.saturating_mul(2).saturating_add(4 + MAX_ENCABEZADO as u64)
}

// [Tsubaki-T4ZA7X]
fn comprobar_espacio(destino: &Path, necesario: u64) -> Result<(), ErrorCanal> {
    let carpeta = match destino.parent() {
        Some(c) if !c.as_os_str().is_empty() => c,
        _ => Path::new("."),
    };
    let libre = fs4::available_space(carpeta)?;
    if libre < necesario {
        return Err(ErrorCanal::Io(format!(
            "no hay espacio en el disco: se necesitan {} MiB y hay {} MiB libres",
            necesario.div_ceil(1 << 20),
            libre / (1 << 20)
        )));
    }
    Ok(())
}

// [Tsubaki-WHT62F]
fn comprobar_sin_cambios(contenido: &Contenido, antes: &Option<EstadoArchivo>) -> Result<(), ErrorCanal> {
    if let (Contenido::Archivo(ruta), Some(antes)) = (contenido, antes) {
        if EstadoArchivo::leer(ruta)? != *antes {
            return Err(ErrorCanal::Formato("el archivo cambió mientras se preparaba el envío, inténtalo de nuevo".to_string()));
        }
    }
    Ok(())
}

// [Tsubaki-YKZ6ZJ]
fn abrir(contenido: &Contenido) -> Result<Box<dyn Read + '_>, ErrorCanal> {
    Ok(match contenido {
        Contenido::Texto(texto) => Box::new(texto.as_bytes()),
        Contenido::Archivo(ruta) => Box::new(BufReader::with_capacity(TAM_BLOQUE, File::open(ruta)?)),
    })
}

// [Tsubaki-5M9A5E]
fn escribir_paquete(encabezado: &Encabezado, temporal: &Path, destino: &Path) -> Result<(), ErrorCanal> {
    let json = serde_json::to_vec(encabezado).map_err(|e| ErrorCanal::Formato(format!("no se pudo armar el encabezado: {e}")))?;
    if json.len() > MAX_ENCABEZADO {
        return Err(ErrorCanal::Formato("el encabezado mide más de 64 KiB".to_string()));
    }

    let archivo = OpenOptions::new().write(true).create_new(true).open(destino)?;
    let resultado = (|| -> io::Result<()> {
        let mut salida = BufWriter::new(archivo);
        salida.write_all(&(json.len() as u32).to_be_bytes())?;
        salida.write_all(&json)?;
        io::copy(&mut File::open(temporal)?, &mut salida)?;
        salida.flush()
    })();
    if resultado.is_err() {
        let _ = fs::remove_file(destino);
    }
    Ok(resultado?)
}

// [Tsubaki-9VV3B3]
fn ruta_temporal(destino: &Path) -> PathBuf {
    let mut nombre = destino.as_os_str().to_owned();
    nombre.push(format!(".{}.bloques.tmp", uuid::Uuid::new_v4()));
    PathBuf::from(nombre)
}

// [Tsubaki-VPBKL3]
struct ConAvance<'a, R> {
    interno: R,
    hechos: u64,
    total: u64,
    avisado: u64,
    avisar: &'a mut dyn FnMut(Avance),
}

impl<'a, R: Read> ConAvance<'a, R> {
    // [Tsubaki-58URMN]
    fn nuevo(interno: R, total: u64, avisar: &'a mut dyn FnMut(Avance)) -> Self {
        Self { interno, hechos: 0, total, avisado: 0, avisar }
    }
}

impl<R: Read> Read for ConAvance<'_, R> {
    // [Tsubaki-F8WCG4]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.interno.read(buf)?;
        self.hechos += n as u64;
        let al_final = n == 0 && self.avisado < self.hechos;
        if self.hechos - self.avisado >= TAM_BLOQUE as u64 || al_final {
            self.avisado = self.hechos;
            (self.avisar)(Avance::Bytes { hechos: self.hechos.min(self.total), total: self.total });
        }
        Ok(n)
    }
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use crate::codificacion::lp;
    use crate::cripto::{camellia_gcm, hashes, rsa_llaves};
    use crate::evento::PASOS_EMISOR;
    use crate::paquete::{Encabezado, MAX_ENCABEZADO, TAM_BLOQUE, VERSION};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::sync::OnceLock;

    fn llaves() -> &'static (Identidad, Identidad) {
        static LLAVES: OnceLock<(Identidad, Identidad)> = OnceLock::new();
        LLAVES.get_or_init(|| {
            let emisor = Identidad::cargar_o_generar(&carpeta_temporal()).unwrap();
            let receptor = Identidad::cargar_o_generar(&carpeta_temporal()).unwrap();
            (emisor, receptor)
        })
    }

    fn carpeta_temporal() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tsubakidrop-prueba-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn armar(contenido: &Contenido, destino: &Path) -> (Result<(), ErrorCanal>, Vec<Avance>) {
        let (emisor, receptor) = llaves();
        let mut avisos = Vec::new();
        let r = armar_paquete(contenido, &receptor.publica, emisor, destino, &mut |a| avisos.push(a));
        (r, avisos)
    }

    fn abrir(ruta: &Path) -> (Encabezado, String, Vec<u8>) {
        let (emisor, receptor) = llaves();
        let bytes = std::fs::read(ruta).unwrap();

        let largo = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
        assert!(largo <= MAX_ENCABEZADO);
        let enc: Encabezado = serde_json::from_slice(&bytes[4..4 + largo]).unwrap();
        let bloques = &bytes[4 + largo..];

        assert_eq!(enc.version, VERSION);
        assert!(uuid::Uuid::parse_str(&enc.id).is_ok());
        let fecha = chrono::DateTime::parse_from_rfc3339(&enc.fecha).unwrap();
        assert!((chrono::Utc::now() - fecha.with_timezone(&chrono::Utc)).num_minutes().abs() < 5);
        assert_eq!(enc.huella_emisor, rsa_llaves::huella(&emisor.publica));

        let firma = STANDARD.decode(&enc.firma).unwrap();
        rsa_llaves::verificar_pss(&emisor.publica, &enc.bytes_para_firmar(), &firma).unwrap();

        let password_cifrado = STANDARD.decode(&enc.password_cifrado).unwrap();
        assert_eq!(enc.blake2_password, hashes::blake2b_hex(&password_cifrado));

        let llave: [u8; 32] = rsa_llaves::descifrar_oaep(&receptor.privada, &password_cifrado).unwrap().try_into().unwrap();

        let prefijo: [u8; 7] = STANDARD.decode(&enc.nonce).unwrap().try_into().unwrap();
        let mut prefijo_y_bloques = prefijo.to_vec();
        prefijo_y_bloques.extend_from_slice(bloques);
        assert_eq!(enc.sha512_cifrado, hashes::sha512_hex(&prefijo_y_bloques[..]).unwrap());

        let mut claro = Vec::new();
        camellia_gcm::descifrar(&llave, &prefijo, &enc.aad(), bloques, &mut claro).unwrap();

        let largo_nombre = u32::from_be_bytes(claro[..4].try_into().unwrap()) as usize;
        let nombre = String::from_utf8(claro[4..4 + largo_nombre].to_vec()).unwrap();
        let contenido = claro[4 + largo_nombre..].to_vec();
        assert_eq!(&claro[..4 + largo_nombre], &lp(&[nombre.as_bytes()])[..]);

        assert_eq!(enc.sha384_original, hashes::sha384_hex(&contenido[..]).unwrap());

        (enc, nombre, contenido)
    }

    #[test]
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
    fn archivo_vacio() {
        let dir = carpeta_temporal();
        let original = dir.join("vacio.txt");
        std::fs::write(&original, b"").unwrap();
        let destino = dir.join("paquete.bin");
        let (r, _) = armar(&Contenido::Archivo(original), &destino);
        r.unwrap();
        assert!(abrir(&destino).2.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn avisa_los_pasos_en_orden() {
        let dir = carpeta_temporal();
        let (r, avisos) = armar(&Contenido::Texto("hola".into()), &dir.join("paquete.bin"));
        r.unwrap();

        let pasos: Vec<Evento> = avisos.iter().filter_map(|a| match a { Avance::Paso(e) => Some(e.clone()), _ => None }).collect();
        let nombres: Vec<&str> = pasos.iter().map(|e| e.paso.as_str()).collect();
        assert_eq!(nombres, PASOS_EMISOR);
        assert!(pasos.iter().all(|e| e.ok));

        let bytes: Vec<(u64, u64)> = avisos.iter().filter_map(|a| match a { Avance::Bytes { hechos, total } => Some((*hechos, *total)), _ => None }).collect();
        assert!(bytes.iter().all(|(h, t)| h <= t));
        assert!(bytes.iter().any(|(h, t)| h == t));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_deja_temporales() {
        let dir = carpeta_temporal();
        let (r, _) = armar(&Contenido::Texto("hola".into()), &dir.join("paquete.bin"));
        r.unwrap();
        let archivos: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(archivos, vec![std::ffi::OsString::from("paquete.bin")]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archivo_inexistente_falla_en_la_captura() {
        let dir = carpeta_temporal();
        let (r, avisos) = armar(&Contenido::Archivo(dir.join("no-existe.txt")), &dir.join("paquete.bin"));
        assert!(r.is_err());
        assert!(matches!(avisos.last(), Some(Avance::Paso(e)) if e.paso == "2 Captura" && !e.ok));
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn detecta_un_archivo_que_cambio() {
        let dir = carpeta_temporal();
        let ruta = dir.join("nota.txt");
        std::fs::write(&ruta, b"version original").unwrap();
        let contenido = Contenido::Archivo(ruta.clone());

        let (_, _, estado) = capturar(&contenido).unwrap();
        assert!(comprobar_sin_cambios(&contenido, &estado).is_ok());
        std::fs::write(&ruta, b"alguien lo cambio a la mitad del envio").unwrap();
        assert!(comprobar_sin_cambios(&contenido, &estado).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn calcula_el_espacio_necesario() {
        assert_eq!(espacio_necesario(0, 0), 2 * (4 + 16) + 4 + MAX_ENCABEZADO as u64);
        let claro = TAM_BLOQUE as u64 + 4 + 5;
        assert_eq!(espacio_necesario(TAM_BLOQUE as u64, 5), 2 * (claro + 2 * 16) + 4 + MAX_ENCABEZADO as u64);
    }

    #[test]
    fn revisa_el_espacio_libre() {
        let dir = carpeta_temporal();
        assert!(comprobar_espacio(&dir.join("paquete.bin"), 1).is_ok());
        assert!(comprobar_espacio(&dir.join("paquete.bin"), u64::MAX).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn una_carpeta_no_es_un_archivo() {
        let dir = carpeta_temporal();
        let (r, _) = armar(&Contenido::Archivo(dir.clone()), &dir.join("paquete.bin"));
        assert!(r.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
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
        assert_eq!(ea.sha384_original, eb.sha384_original);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_sobrescribe_ni_borra_un_archivo_que_ya_existe() {
        let dir = carpeta_temporal();
        let destino = dir.join("paquete.bin");
        std::fs::write(&destino, b"importante").unwrap();
        let (r, _) = armar(&Contenido::Texto("hola".into()), &destino);
        assert!(r.is_err());
        assert_eq!(std::fs::read(&destino).unwrap(), b"importante");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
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
    fn cada_temporal_tiene_nombre_propio() {
        let destino = Path::new("paquete.bin");
        assert_ne!(ruta_temporal(destino), ruta_temporal(destino));
    }
}
