// [Tsubaki-QKFSTS]

use crate::error::ErrorCanal;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::pss::{BlindedSigningKey, Signature, VerifyingKey};
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier};
use rsa::traits::PublicKeyParts;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

// [Tsubaki-TGUG89]
pub const BITS: usize = 3072;
// [Tsubaki-RGGLSY]
const MIN_BITS: usize = 2048;
// [Tsubaki-NV767T]
pub const ARCHIVO_PRIVADA: &str = "privada.pem";
// [Tsubaki-LE7NN2]
pub const ARCHIVO_PUBLICA: &str = "publica.pem";

// [Tsubaki-AQPS44]
pub struct Identidad {
    pub privada: RsaPrivateKey,
    pub publica: RsaPublicKey,
}

impl Identidad {
    // [Tsubaki-Y4H74L]
    pub fn cargar_o_generar(dir: &Path) -> Result<Self, ErrorCanal> {
        let ruta_privada = dir.join(ARCHIVO_PRIVADA);

        if ruta_privada.exists() {
            let pem = fs::read_to_string(&ruta_privada)?;
            let privada = RsaPrivateKey::from_pkcs8_pem(&pem)
                .map_err(|e| ErrorCanal::Cripto(format!("la llave privada guardada está dañada: {e}")))?;
            let publica = RsaPublicKey::from(&privada);
            return Ok(Self { privada, publica });
        }

        fs::create_dir_all(dir)?;
        let privada = generar(BITS)?;
        let publica = RsaPublicKey::from(&privada);

        let pem_privada = privada
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| ErrorCanal::Cripto(format!("no se pudo convertir la llave privada a texto: {e}")))?;

        guardar_privada(&ruta_privada, pem_privada.as_bytes())?;

        fs::write(dir.join(ARCHIVO_PUBLICA), publica_a_pem(&publica)?)?;

        Ok(Self { privada, publica })
    }
}

// [Tsubaki-AJMYL9]
fn guardar_privada(ruta: &Path, pem: &[u8]) -> Result<(), ErrorCanal> {
    let temporal = ruta.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let mut opciones = OpenOptions::new();
    opciones.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opciones.mode(0o600);
    }
    let escrito = (|| -> std::io::Result<()> {
        let mut archivo = opciones.open(&temporal)?;
        archivo.write_all(pem)?;
        archivo.sync_all()
    })();
    let resultado = escrito.and_then(|()| fs::hard_link(&temporal, ruta));
    let _ = fs::remove_file(&temporal);
    resultado.map_err(|e| ErrorCanal::Io(format!("no se pudo guardar la llave privada: {e}")))
}

// [Tsubaki-ZEFKWC]
fn generar(bits: usize) -> Result<RsaPrivateKey, ErrorCanal> {
    RsaPrivateKey::new(&mut rand::thread_rng(), bits)
        .map_err(|e| ErrorCanal::Cripto(format!("no se pudo generar la llave RSA: {e}")))
}

// [Tsubaki-7Z2WNB]
pub fn publica_a_pem(p: &RsaPublicKey) -> Result<String, ErrorCanal> {
    p.to_public_key_pem(LineEnding::LF)
        .map_err(|e| ErrorCanal::Cripto(format!("no se pudo convertir la llave pública a texto: {e}")))
}

// [Tsubaki-LRETNA]
pub fn publica_desde_pem(pem: &str) -> Result<RsaPublicKey, ErrorCanal> {
    let llave = RsaPublicKey::from_public_key_pem(pem)
        .map_err(|e| ErrorCanal::Formato(format!("la llave pública no es válida: {e}")))?;

    if llave.size() * 8 < MIN_BITS {
        return Err(ErrorCanal::Formato(format!("la llave pública mide {} bits, el mínimo es {MIN_BITS}", llave.size() * 8)));
    }
    Ok(llave)
}

// [Tsubaki-VRGDBT]
pub fn huella(p: &RsaPublicKey) -> String {
    let der = p.to_public_key_der().expect("una llave pública válida siempre se puede convertir a DER");
    let hash = Sha256::digest(der.as_bytes());

    let hex = hex::encode_upper(&hash[..16]);

    hex.as_bytes()
        .chunks(4)
        .map(|g| std::str::from_utf8(g).expect("el hexadecimal siempre es texto válido"))
        .collect::<Vec<_>>()
        .join(" ")
}

// [Tsubaki-7A5SEY]
pub fn cifrar_oaep(p: &RsaPublicKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
    p.encrypt(&mut rand::thread_rng(), Oaep::new::<Sha256>(), datos)
        .map_err(|e| ErrorCanal::Cripto(format!("no se pudo cifrar con RSA: {e}")))
}

// [Tsubaki-EB77AX]
pub fn descifrar_oaep(k: &RsaPrivateKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
    k.decrypt(Oaep::new::<Sha256>(), datos)
        .map_err(|_| ErrorCanal::Cripto("no se pudo descifrar con RSA".to_string()))
}

// [Tsubaki-PQ5LGX]
pub fn firmar_pss(k: &RsaPrivateKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
    let firmador = BlindedSigningKey::<Sha256>::new(k.clone());
    let firma = firmador
        .try_sign_with_rng(&mut rand::thread_rng(), datos)
        .map_err(|_| ErrorCanal::Cripto("no se pudo firmar con RSA".to_string()))?;
    Ok(firma.to_vec())
}

// [Tsubaki-3T54XN]
pub fn verificar_pss(p: &RsaPublicKey, datos: &[u8], firma: &[u8]) -> Result<(), ErrorCanal> {
    let verificador = VerifyingKey::<Sha256>::new(p.clone());
    let firma = Signature::try_from(firma).map_err(|_| ErrorCanal::Cripto("la firma no tiene un formato válido".to_string()))?;
    verificador
        .verify(datos, &firma)
        .map_err(|_| ErrorCanal::Cripto("la firma no es válida".to_string()))
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use rsa::traits::PublicKeyParts;
    use std::sync::OnceLock;

    fn llave() -> &'static RsaPrivateKey {
        static LLAVE: OnceLock<RsaPrivateKey> = OnceLock::new();
        LLAVE.get_or_init(|| generar(BITS).unwrap())
    }

    fn otra_llave() -> &'static RsaPrivateKey {
        static OTRA: OnceLock<RsaPrivateKey> = OnceLock::new();
        OTRA.get_or_init(|| generar(2048).unwrap())
    }

    fn carpeta_temporal() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("tsubakidrop-prueba-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn genera_guarda_y_vuelve_a_cargar() {
        let dir = carpeta_temporal();
        let primera = Identidad::cargar_o_generar(&dir).unwrap();
        assert!(dir.join(ARCHIVO_PRIVADA).exists());
        assert!(dir.join(ARCHIVO_PUBLICA).exists());
        assert_eq!(primera.publica.size() * 8, BITS);

        let segunda = Identidad::cargar_o_generar(&dir).unwrap();
        assert_eq!(huella(&primera.publica), huella(&segunda.publica));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn llave_danada_da_error_y_no_se_sobrescribe() {
        let dir = carpeta_temporal();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(ARCHIVO_PRIVADA), "esto no es una llave").unwrap();
        assert!(Identidad::cargar_o_generar(&dir).is_err());
        assert_eq!(std::fs::read_to_string(dir.join(ARCHIVO_PRIVADA)).unwrap(), "esto no es una llave");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pem_ida_y_vuelta() {
        let publica = RsaPublicKey::from(llave());
        let pem = publica_a_pem(&publica).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        assert_eq!(publica_desde_pem(&pem).unwrap(), publica);
    }

    #[test]
    fn pem_basura_da_error() {
        assert!(publica_desde_pem("hola").is_err());
        assert!(publica_desde_pem("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----").is_err());
    }

    #[test]
    fn rechaza_llaves_chicas() {
        let chica = generar(1024).unwrap();
        let pem = publica_a_pem(&RsaPublicKey::from(&chica)).unwrap();
        assert!(publica_desde_pem(&pem).is_err());
    }

    #[test]
    fn formato_de_la_huella() {
        let h = huella(&RsaPublicKey::from(llave()));
        let grupos: Vec<&str> = h.split(' ').collect();
        assert_eq!(grupos.len(), 8);
        assert!(grupos.iter().all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))));
        assert_eq!(h, huella(&RsaPublicKey::from(llave())));
        assert_ne!(h, huella(&RsaPublicKey::from(otra_llave())));
    }

    #[test]
    fn oaep_ida_y_vuelta() {
        let password = [7u8; 32];
        let cifrado = cifrar_oaep(&RsaPublicKey::from(llave()), &password).unwrap();
        assert_eq!(cifrado.len(), 384);
        assert_eq!(descifrar_oaep(llave(), &cifrado).unwrap(), password);
    }

    #[test]
    fn oaep_no_se_repite() {
        let publica = RsaPublicKey::from(llave());
        assert_ne!(cifrar_oaep(&publica, b"igual").unwrap(), cifrar_oaep(&publica, b"igual").unwrap());
    }

    #[test]
    fn oaep_falla_con_otra_llave_o_alterado() {
        let mut cifrado = cifrar_oaep(&RsaPublicKey::from(llave()), b"secreto").unwrap();
        assert!(descifrar_oaep(otra_llave(), &cifrado).is_err());
        cifrado[10] ^= 1;
        assert!(descifrar_oaep(llave(), &cifrado).is_err());
    }

    #[test]
    fn pss_ida_y_vuelta() {
        let firma = firmar_pss(llave(), b"paquete").unwrap();
        assert!(verificar_pss(&RsaPublicKey::from(llave()), b"paquete", &firma).is_ok());
    }

    #[test]
    fn pss_detecta_cualquier_cambio() {
        let publica = RsaPublicKey::from(llave());
        let mut firma = firmar_pss(llave(), b"paquete").unwrap();
        assert!(verificar_pss(&publica, b"paqueta", &firma).is_err());
        assert!(verificar_pss(&RsaPublicKey::from(otra_llave()), b"paquete", &firma).is_err());
        firma[0] ^= 1;
        assert!(verificar_pss(&publica, b"paquete", &firma).is_err());
        assert!(verificar_pss(&publica, b"paquete", b"corta").is_err());
    }

    #[test]
    fn generar_no_deja_temporales() {
        let dir = carpeta_temporal();
        Identidad::cargar_o_generar(&dir).unwrap();
        let mut archivos: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        archivos.sort();
        assert_eq!(archivos, [ARCHIVO_PRIVADA, ARCHIVO_PUBLICA]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn la_privada_solo_la_lee_su_dueno() {
        use std::os::unix::fs::PermissionsExt;
        let dir = carpeta_temporal();
        Identidad::cargar_o_generar(&dir).unwrap();
        let modo = std::fs::metadata(dir.join(ARCHIVO_PRIVADA)).unwrap().permissions().mode();
        assert_eq!(modo & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
