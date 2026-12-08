//! Identidad RSA de 3072 bits: OAEP para cifrar, PSS para firmar.
//!
//! Ojo: el crate `rsa` tiene el aviso RUSTSEC-2023-0071 ("Marvin"), un ataque que mide cuánto tarda en descifrar.
//! Por eso el receptor verifica la firma del emisor ANTES de descifrar la contraseña (paso B antes del 10).

use crate::error::ErrorCanal; // El tipo de error
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding}; // Para pasar llaves a texto PEM y de regreso
use rsa::pss::{BlindedSigningKey, Signature, VerifyingKey}; // Firmar y verificar con PSS
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier}; // Traits que dan sign_with_rng, to_vec y verify
use rsa::traits::PublicKeyParts; // Para preguntarle a una llave cuántos bytes mide
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey}; // Tipos de llave del crate rsa y el relleno OAEP
use sha2::{Digest, Sha256}; // SHA-256, el hash que usan OAEP, PSS y la huella
use std::fs::{self, OpenOptions}; // Leer y escribir archivos
use std::io::Write; // Trait para escribir bytes en un archivo abierto
use std::path::Path; // Path es una ruta de archivo o carpeta

pub const BITS: usize = 3072; // Tamaño de las llaves que genera el emisor
const MIN_BITS: usize = 2048; // Una llave pública más chica que esto se rechaza por ser insegura
pub const ARCHIVO_PRIVADA: &str = "privada.pem"; // Nombre del archivo de la llave privada dentro de la carpeta de llaves
pub const ARCHIVO_PUBLICA: &str = "publica.pem"; // Nombre del archivo de la llave pública

// El par de llaves de este equipo
pub struct Identidad {
    pub privada: RsaPrivateKey, // se crea la llave privada
    pub publica: RsaPublicKey, // se crea la llave publica
}

impl Identidad {
    // Lee las llaves de la carpeta, y si no existen, las crea
    pub fn cargar_o_generar(dir: &Path) -> Result<Self, ErrorCanal> {
        let ruta_privada = dir.join(ARCHIVO_PRIVADA); // crea la ruta para guardar las llaves

        if ruta_privada.exists() { //si ya existía la carpeta, la abre
            let pem = fs::read_to_string(&ruta_privada)?; // devuelve error si no se pudo leer
            // Si el archivo está dañado se avisa con error. la llave privada se pierde por seguridad
            // y se deberá de crear una nueva llave, lo que obligaría a todos los emisores a volver a aprobar este equipo
            let privada = RsaPrivateKey::from_pkcs8_pem(&pem)
                .map_err(|e| ErrorCanal::Cripto(format!("la llave privada guardada está dañada: {e}")))?;
            let publica = RsaPublicKey::from(&privada); // La pública se calcula desde la privada
            return Ok(Self { privada, publica });
        }

        // Se crea la carpeta y una llave nueva en caso de que NO existan
        fs::create_dir_all(dir)?;
        let privada = generar(BITS)?;
        let publica = RsaPublicKey::from(&privada);

        // to_pkcs8_pem convierte la privada a texto.  
        let pem_privada = privada
            .to_pkcs8_pem(LineEnding::LF) //LineEnding::LF usa saltos de línea "\n"
            .map_err(|e| ErrorCanal::Cripto(format!("no se pudo convertir la llave privada a texto: {e}")))?;

        guardar_privada(&ruta_privada, pem_privada.as_bytes())?;

        // y aqui se guarda la pública
        fs::write(dir.join(ARCHIVO_PUBLICA), publica_a_pem(&publica)?)?; // La pública se guarda para poder compartirla

        Ok(Self { privada, publica })
    }
}

// Guarda la llave privada sin riesgo de dejarla a medias ni de sobrescribir otra:
// 1) se escribe en un temporal nuevo (solo legible por su dueño en Mac/Linux), 2) se fuerza a disco,
// 3) se le da su nombre final con hard_link, que falla si ya existe un archivo con ese nombre
fn guardar_privada(ruta: &Path, pem: &[u8]) -> Result<(), ErrorCanal> {
    let temporal = ruta.with_extension(format!("{}.tmp", uuid::Uuid::new_v4())); // Nombre que nunca se repite
    let mut opciones = OpenOptions::new();
    opciones.write(true).create_new(true); // create_new: Falla si ya existe, nunca escribe encima
    #[cfg(unix)] // Solo en Mac y Linux: rw------- (en Windows la carpeta del usuario ya es privada)
    {
        use std::os::unix::fs::OpenOptionsExt;
        opciones.mode(0o600);
    }
    let escrito = (|| -> std::io::Result<()> {
        let mut archivo = opciones.open(&temporal)?;
        archivo.write_all(pem)?; // write_all escribe todo o da error
        archivo.sync_all() // Que de verdad llegue al disco antes de darlo por guardado
    })();
    // hard_link pone el nombre final sin poder pisar otro archivo; el temporal se borra pase lo que pase
    let resultado = escrito.and_then(|()| fs::hard_link(&temporal, ruta));
    let _ = fs::remove_file(&temporal);
    resultado.map_err(|e| ErrorCanal::Io(format!("no se pudo guardar la llave privada: {e}")))
}

// Crea una llave privada nueva del tamaño pedido
fn generar(bits: usize) -> Result<RsaPrivateKey, ErrorCanal> {
    // thread_rng es un generador de números aleatorios seguro para criptografía
    RsaPrivateKey::new(&mut rand::thread_rng(), bits)
        .map_err(|e| ErrorCanal::Cripto(format!("no se pudo generar la llave RSA: {e}")))
}

// PEM es la llave escrita como texto
pub fn publica_a_pem(p: &RsaPublicKey) -> Result<String, ErrorCanal> {
    // el texto empieza con el formato SPIK que es básicamente esto: "-----BEGIN PUBLIC KEY-----"
    p.to_public_key_pem(LineEnding::LF)
        .map_err(|e| ErrorCanal::Cripto(format!("no se pudo convertir la llave pública a texto: {e}")))
}

// De texto PEM a llave, lo contrario al anterior, para cuando recibimos la llave desde otro lado
pub fn publica_desde_pem(pem: &str) -> Result<RsaPublicKey, ErrorCanal> {
    // El PEM viene de la red, así que puede ser cualquier cosa: si no es una llave, da error
    let llave = RsaPublicKey::from_public_key_pem(pem)
        .map_err(|e| ErrorCanal::Formato(format!("la llave pública no es válida: {e}")))?;

    // comprueba que la llave sea de la longitud lo suficientemente segura
    if llave.size() * 8 < MIN_BITS {
        return Err(ErrorCanal::Formato(format!("la llave pública mide {} bits, el mínimo es {MIN_BITS}", llave.size() * 8)));
    }
    Ok(llave)
}

// Resumen corto de una llave pública para identificarla a simple vista
pub fn huella(p: &RsaPublicKey) -> String {
    // DER es la llave en bytes (el PEM es lo mismo pero en base64). Una llave válida siempre se puede convertir
    let der = p.to_public_key_der().expect("una llave pública válida siempre se puede convertir a DER");
    let hash = Sha256::digest(der.as_bytes()); // SHA-256 de la llave: 32 bytes

    // Se toman los primeros 16 bytes, en hexadecimal mayúsculas: 32 caracteres
    let hex = hex::encode_upper(&hash[..16]);

    // chunks parte el texto en pedazos de 4 caracteres, y join los une con un espacio:
    hex.as_bytes()
        .chunks(4)
        .map(|g| std::str::from_utf8(g).expect("el hexadecimal siempre es texto válido"))
        .collect::<Vec<_>>()
        .join(" ")
}

// Ciframos con Camellia
pub fn cifrar_oaep(p: &RsaPublicKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
    // cifra con OAEP, lo que hace que si se cifra lo mismo dos veces da resultados distintos
    p.encrypt(&mut rand::thread_rng(), Oaep::new::<Sha256>(), datos)
        .map_err(|e| ErrorCanal::Cripto(format!("no se pudo cifrar con RSA: {e}")))
}

// abre los archivo que llegan con la llave privada
pub fn descifrar_oaep(k: &RsaPrivateKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
    // Si los datos se alteraron o son de otra llave, el relleno no cuadra y da error.
    // El mensaje no dice por qué falló a propósito: dar detalles ayudaría a un atacante
    k.decrypt(Oaep::new::<Sha256>(), datos)
        .map_err(|_| ErrorCanal::Cripto("no se pudo descifrar con RSA".to_string()))
}

// Firmamos con la llave privada
pub fn firmar_pss(k: &RsaPrivateKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal> {
    // Blinded mezcla un número al azar en la operación para que el tiempo que tarda no delate la llave.
    // clone() copia la llave porque BlindedSigningKey se queda con ella
    let firmador = BlindedSigningKey::<Sha256>::new(k.clone());
    // try_sign_with_rng hace SHA-256 de los datos y lo firma; PSS también mete azar. Si no se puede firmar devuelve Err en vez de panic
    let firma = firmador
        .try_sign_with_rng(&mut rand::thread_rng(), datos)
        .map_err(|_| ErrorCanal::Cripto("no se pudo firmar con RSA".to_string()))?;
    Ok(firma.to_vec()) // to_vec da los bytes de la firma
}

// Comprueba con la pública. Ok(()) es válida, Err es inválida
pub fn verificar_pss(p: &RsaPublicKey, datos: &[u8], firma: &[u8]) -> Result<(), ErrorCanal> {
    let verificador = VerifyingKey::<Sha256>::new(p.clone());
    // try_from convierte los bytes en una firma; con un largo imposible da error en vez de panic
    let firma = Signature::try_from(firma).map_err(|_| ErrorCanal::Cripto("la firma no tiene un formato válido".to_string()))?;
    verificador
        .verify(datos, &firma)
        .map_err(|_| ErrorCanal::Cripto("la firma no es válida".to_string()))
}

#[cfg(test)] // Solo se compila al correr los tests
mod pruebas {
    use super::*; // Trae todo lo de este archivo
    use rsa::traits::PublicKeyParts; // Para preguntarle a una llave cuántos bytes mide
    use std::sync::OnceLock; // Guarda un valor que se calcula una sola vez y se comparte entre pruebas

    // Generar una llave de 3072 bits tarda, así que todas las pruebas comparten la misma.
    // OnceLock la genera la primera vez que alguien la pide y después solo la presta
    fn llave() -> &'static RsaPrivateKey {
        static LLAVE: OnceLock<RsaPrivateKey> = OnceLock::new();
        LLAVE.get_or_init(|| generar(BITS).unwrap())
    }

    // Otra llave distinta, para comprobar que con la llave equivocada nada funciona. 2048 bits basta y es más rápida
    fn otra_llave() -> &'static RsaPrivateKey {
        static OTRA: OnceLock<RsaPrivateKey> = OnceLock::new();
        OTRA.get_or_init(|| generar(2048).unwrap())
    }

    // Carpeta temporal nueva para cada prueba, con un nombre al azar para que no choquen entre sí
    fn carpeta_temporal() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("tsubakidrop-prueba-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    // La primera vez crea las llaves en la carpeta; la segunda carga exactamente las mismas
    fn genera_guarda_y_vuelve_a_cargar() {
        let dir = carpeta_temporal();
        let primera = Identidad::cargar_o_generar(&dir).unwrap();
        assert!(dir.join(ARCHIVO_PRIVADA).exists());
        assert!(dir.join(ARCHIVO_PUBLICA).exists());
        assert_eq!(primera.publica.size() * 8, BITS); // size() da bytes, por 8 son bits

        let segunda = Identidad::cargar_o_generar(&dir).unwrap();
        assert_eq!(huella(&primera.publica), huella(&segunda.publica));
        let _ = std::fs::remove_dir_all(&dir); // Limpia; el _ ignora si falla
    }

    #[test]
    // Si la llave privada guardada está dañada, da error y NO la reemplaza por una nueva
    fn llave_danada_da_error_y_no_se_sobrescribe() {
        let dir = carpeta_temporal();
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(ARCHIVO_PRIVADA), "esto no es una llave").unwrap();
        assert!(Identidad::cargar_o_generar(&dir).is_err());
        assert_eq!(std::fs::read_to_string(dir.join(ARCHIVO_PRIVADA)).unwrap(), "esto no es una llave");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    // De llave a PEM y de regreso da la misma llave
    fn pem_ida_y_vuelta() {
        let publica = RsaPublicKey::from(llave());
        let pem = publica_a_pem(&publica).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        assert_eq!(publica_desde_pem(&pem).unwrap(), publica);
    }

    #[test]
    // Texto que no es una llave da error, sin panic
    fn pem_basura_da_error() {
        assert!(publica_desde_pem("hola").is_err());
        assert!(publica_desde_pem("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----").is_err());
    }

    #[test]
    // Una llave de 1024 bits se puede romper, así que no se acepta aunque el PEM sea válido
    fn rechaza_llaves_chicas() {
        let chica = generar(1024).unwrap();
        let pem = publica_a_pem(&RsaPublicKey::from(&chica)).unwrap();
        assert!(publica_desde_pem(&pem).is_err());
    }

    #[test]
    // La huella son 8 grupos de 4 hexadecimales en mayúsculas, y es la misma cada vez
    fn formato_de_la_huella() {
        let h = huella(&RsaPublicKey::from(llave()));
        let grupos: Vec<&str> = h.split(' ').collect();
        assert_eq!(grupos.len(), 8);
        assert!(grupos.iter().all(|g| g.len() == 4 && g.chars().all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))));
        assert_eq!(h, huella(&RsaPublicKey::from(llave())));
        assert_ne!(h, huella(&RsaPublicKey::from(otra_llave())));
    }

    #[test]
    // Lo que se cifra con la pública se recupera con la privada; con 3072 bits el cifrado mide 384 bytes
    fn oaep_ida_y_vuelta() {
        let password = [7u8; 32]; // Una llave de Camellia de mentira, 32 bytes iguales a 7
        let cifrado = cifrar_oaep(&RsaPublicKey::from(llave()), &password).unwrap();
        assert_eq!(cifrado.len(), 384);
        assert_eq!(descifrar_oaep(llave(), &cifrado).unwrap(), password);
    }

    #[test]
    // OAEP mete azar: cifrar dos veces lo mismo da resultados distintos
    fn oaep_no_se_repite() {
        let publica = RsaPublicKey::from(llave());
        assert_ne!(cifrar_oaep(&publica, b"igual").unwrap(), cifrar_oaep(&publica, b"igual").unwrap());
    }

    #[test]
    // Con otra llave privada, o con el cifrado alterado, descifrar da error
    fn oaep_falla_con_otra_llave_o_alterado() {
        let mut cifrado = cifrar_oaep(&RsaPublicKey::from(llave()), b"secreto").unwrap();
        assert!(descifrar_oaep(otra_llave(), &cifrado).is_err());
        cifrado[10] ^= 1; // ^= 1 invierte el último bit de ese byte: un cambio mínimo
        assert!(descifrar_oaep(llave(), &cifrado).is_err());
    }

    #[test]
    // Una firma hecha con la privada se valida con la pública
    fn pss_ida_y_vuelta() {
        let firma = firmar_pss(llave(), b"paquete").unwrap();
        assert!(verificar_pss(&RsaPublicKey::from(llave()), b"paquete", &firma).is_ok());
    }

    #[test]
    // Cambiar el mensaje, la firma o la llave hace que la firma no valga
    fn pss_detecta_cualquier_cambio() {
        let publica = RsaPublicKey::from(llave());
        let mut firma = firmar_pss(llave(), b"paquete").unwrap();
        assert!(verificar_pss(&publica, b"paqueta", &firma).is_err()); // Mensaje alterado
        assert!(verificar_pss(&RsaPublicKey::from(otra_llave()), b"paquete", &firma).is_err()); // Llave equivocada
        firma[0] ^= 1;
        assert!(verificar_pss(&publica, b"paquete", &firma).is_err()); // Firma alterada
        assert!(verificar_pss(&publica, b"paquete", b"corta").is_err()); // Firma de largo imposible, sin panic
    }

    #[test]
    // Al generar solo quedan las dos llaves: el temporal donde se escribió la privada ya no está
    fn generar_no_deja_temporales() {
        let dir = carpeta_temporal();
        Identidad::cargar_o_generar(&dir).unwrap();
        let mut archivos: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        archivos.sort();
        assert_eq!(archivos, [ARCHIVO_PRIVADA, ARCHIVO_PUBLICA]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)] // En Mac y Linux: los permisos de Windows son otros
    #[test]
    // La llave privada solo la puede leer y escribir su dueño (0600)
    fn la_privada_solo_la_lee_su_dueno() {
        use std::os::unix::fs::PermissionsExt;
        let dir = carpeta_temporal();
        Identidad::cargar_o_generar(&dir).unwrap();
        let modo = std::fs::metadata(dir.join(ARCHIVO_PRIVADA)).unwrap().permissions().mode();
        assert_eq!(modo & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
