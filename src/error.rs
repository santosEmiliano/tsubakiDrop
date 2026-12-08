// [Tsubaki-U6ATW4]

use std::fmt;

// [Tsubaki-398FVC]
#[derive(Debug)]
pub enum ErrorCanal {
    Cripto(String),
    Formato(String),
    Red(String),
    Io(String),
    Validacion { paso: String, motivo: String },
}

impl fmt::Display for ErrorCanal {

    // [Tsubaki-Q4A7R9]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cripto(m) => write!(f, "error criptográfico: {m}"),
            Self::Formato(m) => write!(f, "formato inválido: {m}"),
            Self::Red(m) => write!(f, "error de red: {m}"),
            Self::Io(m) => write!(f, "error de archivo: {m}"),
            Self::Validacion { paso, motivo } => write!(f, "falló {paso}: {motivo}"),
        }
    }
}

impl std::error::Error for ErrorCanal {}

impl From<std::io::Error> for ErrorCanal {
    // [Tsubaki-V6LESJ]
    fn from(e: std::io::Error) -> Self {
        Self::Io(e.to_string())
    }
}
