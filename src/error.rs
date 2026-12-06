//! El único tipo de error de la librería.

use std::fmt;

#[derive(Debug)] // Esto permite ver el error en modo debug imprimiendolo
pub enum ErrorCanal { // Enumeración de los posibles errores
    Cripto(String), // Error criptográfico
    Formato(String), // Error en los formatos de los campos
    Red(String), // Error de red
    Io(String), // Error de entrada/salida
    Validacion { paso: String, motivo: String }, // Error en la validación
}

// impl X for Y significa "Y cumple el trait X", y Display indica que algo puede mostrarse como texto
impl fmt::Display for ErrorCanal { /// Cómo se muestra el error como texto.

    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { // Verifica qué tipo de error es según el enum de arriba
            Self::Cripto(m) => write!(f, "error criptográfico: {m}"),
            Self::Formato(m) => write!(f, "formato inválido: {m}"),
            Self::Red(m) => write!(f, "error de red: {m}"),
            Self::Io(m) => write!(f, "error de archivo: {m}"),
            Self::Validacion { paso, motivo } => write!(f, "falló {paso}: {motivo}"),
        }
    }
}

impl std::error::Error for ErrorCanal {} // ErrorCanal cumple el trait Error

/// Permite usar `?` sobre operaciones de archivo dentro de funciones que devuelven `ErrorCanal`.
impl From<std::io::Error> for ErrorCanal {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
