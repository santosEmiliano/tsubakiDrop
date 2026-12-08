//! Equipos de confianza: los emisores que esta persona aprobó (por registro o emparejamiento).
//! Se guardan en un archivo para que sigan aprobados al volver a abrir la app.

use rsa::RsaPublicKey;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::Path;
use tsubakidrop::cripto::rsa_llaves;

/// Nombre del archivo dentro de la carpeta de datos de la app.
pub const ARCHIVO: &str = "confianza.json";

/// Un emisor aprobado.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Confiable {
    pub huella: String,   // Huella de su llave pública
    pub pem: String,      // Su llave pública, para volver a cargarla al abrir la app
    pub origen: String,   // Cómo se aprobó: "Emparejado desde 192.168.1.20", "Registro aprobado"...
    pub aprobado: String, // Cuándo, ya listo para mostrar ("07/12/2026 18:12")
}

impl Confiable {
    /// La llave ya lista para usarse, solo si su huella es de verdad la de esa llave.
    pub fn publica(&self) -> Option<RsaPublicKey> {
        // `.ok()` = de Result a Option; `filter` la deja pasar solo si la huella coincide
        rsa_llaves::publica_desde_pem(&self.pem).ok().filter(|p| rsa_llaves::huella(p) == self.huella)
    }
}

/// Lee la lista guardada. Sin archivo, la lista empieza vacía.
/// Una entrada cuya huella no corresponde a su llave se descarta: Así nadie puede editar el
/// archivo para que una llave se haga pasar por otra que la persona sí aprobó.
pub fn cargar(ruta: &Path) -> Result<Vec<Confiable>, String> {
    let texto = match fs::read_to_string(ruta) {
        Ok(t) => t,
        // NotFound = todavía no se ha aprobado a nadie; no es un error
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("no se pudo leer la lista de confianza: {e}")),
    };
    let lista: Vec<Confiable> =
        serde_json::from_str(&texto).map_err(|e| format!("la lista de confianza está dañada: {e}"))?;
    // `into_iter().filter(..)` se queda solo con las entradas cuya llave es válida
    Ok(lista.into_iter().filter(|c| c.publica().is_some()).collect())
}

/// Guarda la lista. Se escribe primero a un temporal y luego se renombra: Si la app se cierra
/// a la mitad, el archivo anterior queda entero en lugar de quedar cortado.
pub fn guardar(ruta: &Path, lista: &[Confiable]) -> io::Result<()> {
    if let Some(carpeta) = ruta.parent() {
        fs::create_dir_all(carpeta)?;
    }
    let texto = serde_json::to_string_pretty(lista).map_err(io::Error::other)?;
    let temporal = ruta.with_extension("json.tmp");
    fs::write(&temporal, texto)?;
    fs::rename(&temporal, ruta) // En Windows y en Mac reemplaza al anterior
}

/// Agrega un equipo. Si su huella ya estaba, se reemplaza (no se repite).
pub fn agregar(lista: &mut Vec<Confiable>, nuevo: Confiable) {
    quitar(lista, &nuevo.huella);
    lista.push(nuevo);
}

/// Quita el equipo con esa huella. Regresa `true` si estaba.
pub fn quitar(lista: &mut Vec<Confiable>, huella: &str) -> bool {
    let antes = lista.len();
    lista.retain(|c| c.huella != huella); // `retain` se queda con los que cumplen
    lista.len() != antes
}

/// La fecha y hora local como se muestra en Llaves: "07/12/2026 18:12".
pub fn ahora_legible() -> String {
    chrono::Local::now().format("%d/%m/%Y %H:%M").to_string()
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::sync::OnceLock;
    use tsubakidrop::cripto::rsa_llaves::{self, Identidad};

    /// Una llave real para las pruebas (generarla tarda, se hace una vez).
    fn llave() -> &'static (String, String) {
        static LLAVE: OnceLock<(String, String)> = OnceLock::new();
        LLAVE.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("tsubaki-confianza-llaves-{}", uuid::Uuid::new_v4()));
            let ident = Identidad::cargar_o_generar(&dir).unwrap();
            let _ = std::fs::remove_dir_all(&dir);
            (rsa_llaves::publica_a_pem(&ident.publica).unwrap(), rsa_llaves::huella(&ident.publica))
        })
    }

    fn confiable(origen: &str) -> Confiable {
        let (pem, huella) = llave().clone();
        Confiable { huella, pem, origen: origen.into(), aprobado: "07/12/2026 18:12".into() }
    }

    fn ruta() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("tsubaki-confianza-{}", uuid::Uuid::new_v4())).join(ARCHIVO)
    }

    #[test]
    fn sin_archivo_la_lista_empieza_vacia() {
        assert_eq!(cargar(&ruta()), Ok(Vec::new()));
    }

    #[test]
    fn lo_guardado_se_vuelve_a_cargar_igual() {
        let r = ruta();
        let lista = vec![confiable("Registro aprobado")];
        guardar(&r, &lista).unwrap(); // También crea la carpeta
        assert_eq!(cargar(&r), Ok(lista));
        let _ = std::fs::remove_dir_all(r.parent().unwrap());
    }

    #[test]
    fn un_archivo_danado_da_error() {
        let r = ruta();
        std::fs::create_dir_all(r.parent().unwrap()).unwrap();
        std::fs::write(&r, "esto no es json").unwrap();
        assert!(cargar(&r).is_err());
        let _ = std::fs::remove_dir_all(r.parent().unwrap());
    }

    #[test]
    fn se_descarta_una_entrada_cuya_huella_no_es_la_de_su_llave() {
        // Alguien editó el archivo para que una llave pase por otra
        let r = ruta();
        let mut falsa = confiable("Registro aprobado");
        falsa.huella = "AAAA BBBB CCCC DDDD EEEE FFFF 0000 1111".into();
        let buena = confiable("Emparejado desde 10.0.0.2");
        guardar(&r, &[falsa, buena.clone()]).unwrap();
        assert_eq!(cargar(&r), Ok(vec![buena]));
        let _ = std::fs::remove_dir_all(r.parent().unwrap());
    }

    #[test]
    fn agregar_la_misma_huella_reemplaza_en_vez_de_repetir() {
        let mut lista = Vec::new();
        agregar(&mut lista, confiable("Registro aprobado"));
        agregar(&mut lista, confiable("Emparejado desde 10.0.0.2"));
        assert_eq!(lista.len(), 1);
        assert_eq!(lista[0].origen, "Emparejado desde 10.0.0.2");
    }

    #[test]
    fn quitar_dice_si_habia_algo_que_quitar() {
        let mut lista = vec![confiable("Registro aprobado")];
        let huella = lista[0].huella.clone();
        assert!(!quitar(&mut lista, "ZZZZ"));
        assert_eq!(lista.len(), 1);
        assert!(quitar(&mut lista, &huella));
        assert!(lista.is_empty());
    }

    #[test]
    fn la_fecha_se_ve_como_dia_mes_ano_y_hora() {
        let f = ahora_legible(); // "07/12/2026 18:12"
        assert_eq!(f.len(), 16, "{f}");
        assert_eq!(&f[2..3], "/");
        assert_eq!(&f[10..11], " ");
    }
}
