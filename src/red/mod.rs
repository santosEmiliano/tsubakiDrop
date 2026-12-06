pub mod cliente; // Lo que usa el emisor para hablar con el receptor
pub mod descubrimiento; // Encontrar receptores en la red
pub mod emparejamiento; // Código de 6 dígitos
pub mod mac; // Dirección MAC del otro equipo
pub mod servidor; // Lo que usa el receptor para recibir

pub const PUERTO_SERVIDOR: u16 = 7878; // Puerto TCP donde el receptor espera los envíos
pub const PUERTO_DESCUBRIMIENTO: u16 = 7879; // Puerto UDP donde se mandan y se escuchan los anuncios
