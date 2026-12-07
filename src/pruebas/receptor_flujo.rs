//! Pruebas de `receptor_flujo.rs`: Formato, pasos A, B y 9 a 13, guardado y acuse firmado.

use super::*; // Trae todo lo de receptor_flujo.rs, también lo privado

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
    assert_eq!(nombre_seguro("consola.txt"), "consola.txt"); // Solo empieza parecido: No es reservado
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
// Una "extensión" muy larga no es extensión: Se recorta todo parejo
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

// Arma un paquete: Largo del JSON, el JSON y `bloques` bytes de relleno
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
// Basura al azar nunca hace que el programa truene: Siempre es un error de formato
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

// Arma un paquete real firmado por quien se indique, sirve para armar el de un atacante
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
// Un paquete cerrado para otro equipo pasa Blake2, pero no se puede abrir: Falla en el 10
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
    // No empieza con "tsubakidrop-": Las pruebas del servidor cuentan esos archivos y este las confundía
    let archivo = std::env::temp_dir().join(format!("receptor-grande-{}.bin", uuid::Uuid::new_v4()));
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

// Los nombres de lo que quedó en una carpeta, ordenados, vacío si la carpeta no existe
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
    assert_eq!(archivos_en(&ctx.dir_recibidos), vec![esperado.clone()]); // Solo él: Ni temporales ni sobras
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
// Así se ve por qué hace falta el modo defensa: Con la firma, este cambio se atraparía antes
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
// Basura en lugar de paquete: Acuse de fallo en "Formato", sin id, y el archivo se borra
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
// El nombre que trae el mensaje se limpia antes de guardar: Nunca sale de la carpeta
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
    let _ = fs::remove_dir_all(&carpeta); // El paquete ya trae el contenido cifrado: El original sobra
    ruta
}

#[test]
// Cada forma de alterar el paquete falla en su paso y no deja nada en el disco:
// ni el cifrado, ni un descifrado a medias, ni el archivo en recibidos
fn ningun_fallo_deja_archivos() {
    // Cada caso: Qué se alteró, el paquete ya alterado y el paso donde debe fallar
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
        // El byte alterado está en el tercer bloque: Cuando GCM lo detecta, los dos primeros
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
        // Un archivo que ya estaba en recibidos antes del envío: Un fallo no debe tocarlo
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
// Con el modo defensa apagado, un paquete reenviado pasa otra vez: Los pasos 9 a 13 no detectan repeticiones.
// Esta prueba deja claro qué cubre el #6, el #7 agrega la contraparte con el modo encendido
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

// ---------- Modo defensa: Paso A ----------

// Un receptor con el modo defensa encendido que ya aprobó al emisor de las pruebas
fn contexto_defensa() -> ContextoReceptor {
    let mut ctx = contexto();
    ctx.modo_defensa = true;
    let emisor = &llaves().0;
    // insert agrega al diccionario: Huella → llave pública, como quedaría después del registro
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
    // Un paquete legítimo pero cerrado para otro equipo: Pasa A, y falla en el 10 sin haber sido alterado
    let ruta = paquete_real(&Contenido::Texto("no es para ti".into()), &llaves().2.publica);

    let resultado = procesar_minutos_despues(&ruta, &mut ctx, 1);

    assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("10 Extracción"));
    assert!(ctx.vistos.is_empty(), "no debió anotarse: {:?}", ctx.vistos);
    let _ = fs::remove_dir_all(&ctx.dir_recibidos);
}

// ---------- Modo defensa: Paso B ----------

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
    ctx.emisores.clear(); // clear vacía el diccionario: Nadie está aprobado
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

// ---------- Suplantación: Por qué existe el modo defensa ----------

#[test]
// Un atacante arma un paquete COMPLETO con su propio contenido: Su propia llave de Camellia,
// cerrada con la llave pública del receptor (que es pública), y los tres hashes bien calculados.
// Sin modo defensa, el receptor lo acepta como bueno. Con el modo encendido, falla en B
fn una_suplantacion_pasa_sin_defensa_y_falla_con_defensa() {
    let atacante = &llaves().2; // Un equipo que el receptor nunca aprobó
    let mensaje = Contenido::Texto("deposita a la cuenta 0000 del atacante".into());
    let ruta = paquete_de(atacante, &mensaje, &llaves().1.publica);
    let copia = ruta.with_extension("copia");
    fs::copy(&ruta, &copia).unwrap();

    // Sin modo defensa: Pasa del 9 al 13 y el mensaje del atacante queda guardado
    let mut sin_defensa = contexto();
    let resultado = procesar_minutos_despues(&ruta, &mut sin_defensa, 1);
    assert!(resultado.acuse.ok, "sin defensa la suplantación pasa");
    let guardado = resultado.ruta_guardada.unwrap();
    assert_eq!(fs::read_to_string(&guardado).unwrap(), "deposita a la cuenta 0000 del atacante");

    // Con modo defensa: Falla en B, antes de abrir nada, y no se guarda
    let mut con_defensa = contexto_defensa();
    let resultado = procesar_minutos_despues(&copia, &mut con_defensa, 1);
    assert_eq!(resultado.acuse.paso_fallido.as_deref(), Some("B Firma"));
    assert!(archivos_en(&con_defensa.dir_recibidos).is_empty());

    let _ = fs::remove_dir_all(&sin_defensa.dir_recibidos);
    let _ = fs::remove_dir_all(&con_defensa.dir_recibidos);
}

#[test]
// El atacante se hace pasar por el emisor real: Pone su huella en el encabezado y vuelve a firmar
// con su propia llave. B verifica con la llave registrada del emisor real, y no cuadra
fn una_suplantacion_con_la_huella_del_emisor_real_falla_en_b() {
    let atacante = &llaves().2;
    let huella_real = rsa_llaves::huella(&llaves().0.publica);
    let ruta = paquete_de(atacante, &Contenido::Texto("soy el emisor, créeme".into()), &llaves().1.publica);
    alterar_encabezado(&ruta, |e| {
        e.huella_emisor = huella_real; // Se presenta como el emisor aprobado
        let firma = rsa_llaves::firmar_pss(&atacante.privada, &e.bytes_para_firmar()).unwrap();
        e.firma = STANDARD.encode(firma); // Y firma todo de nuevo, con lo único que tiene: Su llave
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
// Lo visto se anota en procesar, después de firmar: Un paquete correcto queda anotado,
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
