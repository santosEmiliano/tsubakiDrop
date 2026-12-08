// [Tsubaki-FYZPSP]

use super::bitacora::Linea;
use super::camelia::{self, Camelia, Petalo};
use super::enviar::tamano_legible;
use super::identidad::EstadoIdentidad;
use super::confianza::Confiable;
use super::receptor::{self, Aviso, Escenario, Orden, Receptor};
use super::{piezas, tema};
use eframe::egui::{self, vec2, Color32, CornerRadius, Frame, Margin, RichText, Sense, Stroke};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::time::Duration;
use tsubakidrop::cripto::rsa_llaves::Identidad;
use tsubakidrop::evento::{Avance, Evento, PASOS_RECEPTOR};
use tsubakidrop::red::PUERTO_SERVIDOR;

// [Tsubaki-3SFGEH]
const PAUSA: f64 = 0.6;

// [Tsubaki-DZ7BZZ]
const PAUSA_FALLO: f64 = 1.7;

// [Tsubaki-GJTE5G]
const NOMBRES: [&str; 7] = [
    "Anti-repetición",
    "Firma del emisor",
    "Blake2 de la contraseña cifrada",
    "Extracción de la llave",
    "SHA-512 del mensaje cifrado",
    "Descifrado Camellia-GCM",
    "SHA-384 del mensaje original",
];

// [Tsubaki-5GHUT2]
enum Estado {
    Reposo,
    Armando,
    Registro { huella: String },
    Solicitud { ip: String, huella: String, tamano: u64 },
    Validando { ip: String, tamano: u64 },
    Listo { ruta: Option<PathBuf>, pasos: usize },
    Fallo { clave: String, detalle: String },
    Emparejando { ip: String, huella: String, codigo: String, confirmar: bool },
    Emparejado { huella: String },
}

// [Tsubaki-E2MMSD]
#[derive(Clone, Copy, PartialEq, Debug)]
enum Fila {
    Omitido,
    EnEspera,
    EnCurso,
    Paso,
    Fallo,
    SinSenal,
}

// [Tsubaki-ZSV9NS]
enum Accion {
    Defensa(bool),
    Escenario(Escenario),
    Simular,
    Registro(bool),
    Responder(bool),
    Emparejamiento(bool),
    Terminar,
    Servidor(bool),
}

// [Tsubaki-VADA4V]
pub struct PantallaRecibir {
    receptor: Option<Receptor>,
    camelia: Camelia,
    estado: Estado,
    defensa: bool,
    escenario: Escenario,
    cola: VecDeque<Aviso>,
    siguiente: f64,
    filas: [Fila; 7],
    fallo: Option<(String, String)>,
    caer_en: Option<f64>,
    bytes: Option<(u64, u64)>,
    error: Option<String>,
    servidor: Option<String>,
    equipo: String,
    pub bitacora: Vec<Linea>,
    pub confianza: Vec<Confiable>,
}

impl Default for PantallaRecibir {
    // [Tsubaki-LX3WB4]
    fn default() -> Self {
        Self {
            receptor: None,
            camelia: Camelia::nueva(),
            estado: Estado::Reposo,
            defensa: true,
            escenario: Escenario::SinAlteracion,
            cola: VecDeque::new(),
            siguiente: 0.0,
            filas: [Fila::EnEspera; 7],
            fallo: None,
            caer_en: None,
            bytes: None,
            error: None,
            servidor: None,
            equipo: String::new(),
            bitacora: Vec::new(),
            confianza: Vec::new(),
        }
    }
}

impl PantallaRecibir {
    // [Tsubaki-DPXDEF]
    pub fn revisar(&mut self, ctx: &egui::Context, identidad: &EstadoIdentidad, equipo: &str) {
        if self.receptor.is_none() {
            if let EstadoIdentidad::Lista { identidad, .. } = identidad {
                let copia = Identidad { privada: identidad.privada.clone(), publica: identidad.publica.clone() };
                let (datos, recibidos) = receptor::carpetas();
                self.receptor = Some(Receptor::iniciar(copia, datos, recibidos, ctx.clone()));
                self.equipo = equipo.to_string();
                self.ordenar(self.encender());
            }
        }
        if let Some(r) = &self.receptor {
            for aviso in r.avisos() {
                if let Aviso::Avance(Avance::Paso(evento)) = &aviso {
                    self.bitacora.push(Linea::del_receptor(evento));
                }
                self.cola.push_back(aviso);
            }
        }

        let ahora = ctx.input(|i| i.time);
        if let Some(t) = self.caer_en {
            if ahora >= t {
                self.camelia.caer(ahora);
                self.caer_en = None;
            } else {
                ctx.request_repaint_after(Duration::from_secs_f64(t - ahora));
            }
        }

        while let Some(aviso) = self.cola.pop_front() {
            let espera = matches!(aviso, Aviso::Avance(Avance::Paso(_)) | Aviso::Terminado { .. });
            if espera && ahora < self.siguiente {
                self.cola.push_front(aviso);
                ctx.request_repaint_after(Duration::from_secs_f64(self.siguiente - ahora));
                break;
            }
            self.aplicar(aviso, ahora);
        }
    }

    // [Tsubaki-3ZRNU3]
    fn aplicar(&mut self, aviso: Aviso, ahora: f64) {
        match aviso {
            Aviso::Listo => {}
            Aviso::Confianza(lista) => self.confianza = lista,
            Aviso::Servidor(direccion) => {
                if direccion.is_some() != self.servidor.is_some() {
                    self.camelia.senal(direccion.is_some(), ahora);
                }
                self.servidor = direccion;
            }
            Aviso::RegistroPendiente { huella } => {
                self.reposo(ahora);
                self.estado = Estado::Registro { huella };
            }
            Aviso::Solicitud { ip, huella_emisor, tamano } => {
                self.reposo(ahora);
                self.estado = Estado::Solicitud { ip, huella: huella_emisor, tamano };
            }
            Aviso::Avance(Avance::Bytes { hechos, total }) => self.bytes = Some((hechos, total)),
            Aviso::Avance(Avance::Paso(evento)) => self.paso(evento, ahora),
            Aviso::Terminado { acuse, ruta } => {
                if acuse.ok {
                    let pasos = self.filas.iter().filter(|f| **f == Fila::Paso).count();
                    self.estado = Estado::Listo { ruta, pasos };
                } else {
                    let (clave, detalle) = self.fallo.take().unwrap_or_else(|| (acuse.paso_fallido.unwrap_or_default(), String::new()));
                    self.estado = Estado::Fallo { clave, detalle };
                }
            }
            Aviso::Codigo { ip, huella, codigo } => {
                self.reposo(ahora);
                self.error = None;
                self.estado = Estado::Emparejando { ip, huella, codigo, confirmar: false };
            }
            Aviso::ConfirmarCodigo { ip, huella, codigo } => {
                self.reposo(ahora);
                self.estado = Estado::Emparejando { ip, huella, codigo, confirmar: true };
            }
            Aviso::Emparejado { huella } => {
                self.reposo(ahora);
                self.estado = Estado::Emparejado { huella };
            }
            Aviso::Error(e) => {
                self.error = Some(e);
                self.reposo(ahora);
            }
        }
    }

    // [Tsubaki-2TTYUA]
    fn paso(&mut self, evento: Evento, ahora: f64) {
        let indice = PASOS_RECEPTOR.iter().position(|p| *p == evento.paso);
        if evento.ok {
            if let Some(i) = indice {
                self.filas[i] = Fila::Paso;
                self.camelia.petalo(i, Petalo::Lleno, ahora);
                if i + 1 < self.filas.len() {
                    self.filas[i + 1] = Fila::EnCurso;
                    self.camelia.petalo(i + 1, Petalo::EnCurso, ahora);
                }
            }
            self.siguiente = ahora + PAUSA;
            return;
        }
        match indice {
            Some(i) => {
                self.filas[i] = Fila::Fallo;
                self.camelia.petalo(i, Petalo::Marchito, ahora);
                for fila in self.filas.iter_mut().skip(i + 1) {
                    *fila = Fila::SinSenal;
                }
                self.caer_en = Some(ahora + 0.5);
            }
            None => self.camelia.caer(ahora),
        }
        let clave = evento.paso.split_whitespace().next().unwrap_or("").to_string();
        self.fallo = Some((clave, evento.detalle));
        self.siguiente = ahora + PAUSA_FALLO;
    }

    // [Tsubaki-LRHRXY]
    fn reposo(&mut self, ahora: f64) {
        self.estado = Estado::Reposo;
        self.camelia.levantar();
        for i in 0..self.filas.len() {
            self.camelia.petalo(i, self.petalo_en_reposo(i), ahora);
        }
        self.fallo = None;
        self.caer_en = None;
        self.bytes = None;
    }

    // [Tsubaki-XNHQXD]
    fn petalo_en_reposo(&self, i: usize) -> Petalo {
        if i < 2 && !self.defensa { Petalo::Dormido } else { Petalo::Lleno }
    }

    // [Tsubaki-Z92E7U]
    fn aceptar(&mut self, ip: String, tamano: u64, ahora: f64) {
        self.ordenar(Orden::Responder(true));
        for i in 0..self.filas.len() {
            let omitido = i < 2 && !self.defensa;
            self.filas[i] = if omitido { Fila::Omitido } else { Fila::EnEspera };
            self.camelia.petalo(i, if omitido { Petalo::Dormido } else { Petalo::Vacio }, ahora);
        }
        let primero = if self.defensa { 0 } else { 2 };
        self.filas[primero] = Fila::EnCurso;
        self.camelia.petalo(primero, Petalo::EnCurso, ahora);
        self.siguiente = ahora + PAUSA;
        self.bytes = None;
        self.error = None;
        self.estado = Estado::Validando { ip, tamano };
    }

    // [Tsubaki-R3TEDX]
    fn encender(&self) -> Orden {
        Orden::Encender { direccion: format!("0.0.0.0:{PUERTO_SERVIDOR}"), anuncio: Some(self.equipo.clone()) }
    }

    // [Tsubaki-WBRQ6Q]
    fn ordenar(&self, orden: Orden) {
        if let Some(r) = &self.receptor {
            r.ordenar(orden);
        }
    }

    // [Tsubaki-E5Z4PZ]
    pub fn quitar_confianza(&self, huella: String) {
        self.ordenar(Orden::Quitar { huella });
    }

    // [Tsubaki-B2BD2B]
    fn hacer(&mut self, accion: Accion, ahora: f64) {
        match accion {
            Accion::Defensa(encendido) => {
                self.defensa = encendido;
                self.ordenar(Orden::ModoDefensa(encendido));
                self.camelia.escudo(encendido, ahora);
                for i in 0..2 {
                    self.camelia.petalo(i, self.petalo_en_reposo(i), ahora);
                }
            }
            Accion::Escenario(e) => self.escenario = e,
            Accion::Simular => {
                self.error = None;
                self.ordenar(Orden::Simular(self.escenario));
                self.estado = Estado::Armando;
            }
            Accion::Registro(aprobar) => {
                self.ordenar(Orden::Registro { aprobar });
                self.estado = Estado::Armando;
            }
            Accion::Responder(true) => {
                if let Estado::Solicitud { ip, tamano, .. } = std::mem::replace(&mut self.estado, Estado::Reposo) {
                    self.aceptar(ip, tamano, ahora);
                }
            }
            Accion::Responder(false) => {
                self.ordenar(Orden::Responder(false));
                self.reposo(ahora);
            }
            Accion::Emparejamiento(aprobar) => {
                self.ordenar(Orden::Emparejamiento { aprobar });
                self.reposo(ahora);
            }
            Accion::Terminar => self.reposo(ahora),
            Accion::Servidor(true) => self.ordenar(self.encender()),
            Accion::Servidor(false) => self.ordenar(Orden::Apagar),
        }
    }
}

// [Tsubaki-SGVVWZ]
pub fn mostrar(ui: &mut egui::Ui, pantalla: &mut PantallaRecibir, equipo: &str, identidad: &EstadoIdentidad) {
    let ahora = ui.input(|i| i.time);
    let mut accion = None;
    ui.columns(2, |col| {
        col[0].vertical_centered(|ui| {
            let lado = ui.available_width().min(500.0);
            if pantalla.camelia.dibujar(ui, lado) {
                ui.ctx().request_repaint();
            }
        });
        let ui = &mut col[1];
        ui.add_space(30.0);
        accion = panel(ui, pantalla, equipo, identidad);
    });
    if let Some(a) = accion {
        pantalla.hacer(a, ahora);
    }
}

// [Tsubaki-6P5BAZ]
fn panel(ui: &mut egui::Ui, p: &PantallaRecibir, equipo: &str, identidad: &EstadoIdentidad) -> Option<Accion> {
    let mut accion = None;
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
        let color = if p.servidor.is_some() { tema::DORADO } else { tema::TEXTO_SUAVE };
        ui.painter().circle_filled(rect.center(), 4.0, color);
        let texto = match &p.servidor {
            Some(d) => format!("En la red, puerto {}", d.rsplit(':').next().unwrap_or("")),
            None => "Servidor apagado".to_string(),
        };
        ui.label(RichText::new(texto).size(13.0).color(tema::TEXTO_MEDIO));
    });
    let (titulo, descripcion) = textos(&p.estado, equipo, p.servidor.is_some());
    piezas::encabezado(ui, &titulo, &descripcion);
    if let Some(e) = &p.error {
        let mut letras = e.chars();
        let mensaje: String = letras.next().map(|c| c.to_uppercase().chain(letras).collect()).unwrap_or_default();
        ui.label(RichText::new(format!("Algo falló: {mensaje}")).color(tema::ROSA));
    }

    if p.receptor.is_none() {
        match identidad {
            EstadoIdentidad::Error(e) => {
                ui.label(RichText::new(format!("No se pudieron cargar tus llaves: {e}")).color(tema::ROSA));
            }
            _ => {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new("Preparando tus llaves…").color(tema::TEXTO_MEDIO));
                });
            }
        }
        return None;
    }

    match &p.estado {
        Estado::Reposo => {
            piezas::tarjeta(ui, |ui| {
                piezas::rotulo(ui, "Código de emparejamiento");
                ui.label(tema::mono("Aparece al emparejar", 18.0).color(tema::TEXTO_SUAVE));
                ui.label(RichText::new("Díctaselo a quien te envía y confirma cuando te diga que coincide.").size(13.0).color(tema::TEXTO_MEDIO));
            });
        }
        Estado::Armando => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new("El emisor de la demo está armando el paquete…").color(tema::TEXTO_MEDIO));
            });
        }
        Estado::Registro { huella } => {
            piezas::tarjeta(ui, |ui| {
                huella_sin_verificar(ui, huella);
                ui.horizontal(|ui| {
                    if piezas::boton_principal(ui, "Aprobar", true).clicked() {
                        accion = Some(Accion::Registro(true));
                    }
                    if piezas::boton_contorno(ui, "Rechazar").clicked() {
                        accion = Some(Accion::Registro(false));
                    }
                });
            });
        }
        Estado::Solicitud { huella, .. } => {
            piezas::tarjeta(ui, |ui| {
                huella_sin_verificar(ui, huella);
                ui.horizontal(|ui| {
                    if piezas::boton_principal(ui, "Aceptar", true).clicked() {
                        accion = Some(Accion::Responder(true));
                    }
                    if piezas::boton_contorno(ui, "Rechazar").clicked() {
                        accion = Some(Accion::Responder(false));
                    }
                });
            });
        }
        Estado::Emparejando { huella, codigo, confirmar, .. } => {
            piezas::tarjeta(ui, |ui| {
                piezas::rotulo(ui, "Código de emparejamiento");
                ui.label(tema::mono(en_dos_grupos(codigo), 38.0).color(tema::TEXTO));
                ui.label(RichText::new("Díctaselo a quien te envía y confirma cuando te diga que coincide.").size(13.0).color(tema::TEXTO_MEDIO));
                ui.add_space(8.0);
                piezas::rotulo(ui, "Huella de su llave pública");
                ui.label(tema::mono(huella, 14.0).color(tema::TEXTO));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if *confirmar {
                        if piezas::boton_principal(ui, "Coincide, confirmar", true).clicked() {
                            accion = Some(Accion::Emparejamiento(true));
                        }
                        if piezas::boton_contorno(ui, "No coincide").clicked() {
                            accion = Some(Accion::Emparejamiento(false));
                        }
                    } else {
                        ui.spinner();
                        ui.label(RichText::new("Esperando a que teclee el código…").color(tema::TEXTO_MEDIO));
                        if piezas::boton_contorno(ui, "Cerrar").clicked() {
                            accion = Some(Accion::Terminar);
                        }
                    }
                });
            });
        }
        Estado::Emparejado { huella } => {
            piezas::tarjeta(ui, |ui| {
                piezas::rotulo(ui, "Huella de la llave aprobada");
                ui.label(tema::mono(huella, 14.0).color(tema::TEXTO));
                ui.add_space(6.0);
                if piezas::boton_contorno(ui, "Listo").clicked() {
                    accion = Some(Accion::Terminar);
                }
            });
        }
        Estado::Validando { .. } | Estado::Listo { .. } | Estado::Fallo { .. } => {
            piezas::tarjeta(ui, |ui| {
                lista_pasos(ui, &p.filas);
                if let (Estado::Validando { .. }, Some((hechos, total))) = (&p.estado, p.bytes) {
                    ui.add_space(6.0);
                    let avance = if total == 0 { 0.0 } else { hechos as f32 / total as f32 };
                    ui.add(egui::ProgressBar::new(avance).fill(tema::ROJO).desired_height(8.0));
                    let texto = format!("{} de {}", tamano_legible(hechos), tamano_legible(total));
                    ui.label(tema::mono(texto, 12.5).color(tema::TEXTO_SUAVE));
                }
            });
            ui.add_space(4.0);
            if let Some(a) = final_del_envio(ui, &p.estado) {
                accion = Some(a);
            }
        }
    }
    ui.add_space(10.0);

    let activo = matches!(p.estado, Estado::Reposo);
    ui.horizontal(|ui| {
        if interruptor(ui, p.defensa, activo).clicked() {
            accion = Some(Accion::Defensa(!p.defensa));
        }
        ui.vertical(|ui| {
            ui.label(tema::fuerte("Modo defensa", 15.0).color(tema::TEXTO));
            let texto = if p.defensa {
                "Revisa repetición y firma antes de los pasos de la rúbrica."
            } else {
                "Apagado: La revisión empieza en el paso 9."
            };
            ui.label(RichText::new(texto).size(12.5).color(tema::TEXTO_MEDIO));
        });
        if activo {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let encendido = p.servidor.is_some();
                if piezas::boton_contorno(ui, if encendido { "Apagar servidor" } else { "Encender servidor" }).clicked() {
                    accion = Some(Accion::Servidor(!encendido));
                }
            });
        }
    });
    ui.horizontal(|ui| {
        for paso in PASOS_RECEPTOR {
            let clave = paso.split_whitespace().next().unwrap_or("");
            let es_defensa = clave == "A" || clave == "B";
            if !es_defensa || p.defensa {
                chip_paso(ui, clave, es_defensa);
            }
        }
    });

    if matches!(p.estado, Estado::Reposo) {
        ui.add_space(10.0);
        if let Some(a) = panel_demo(ui, p.escenario) {
            accion = Some(a);
        }
    }
    accion
}

// [Tsubaki-ZN5EKE]
fn textos(estado: &Estado, equipo: &str, encendido: bool) -> (String, String) {
    match estado {
        Estado::Reposo | Estado::Armando if encendido => (
            "Listo para recibir".into(),
            format!("Visible en la red como {equipo}. Cuando alguien te mande algo, te preguntaremos antes de recibirlo."),
        ),
        Estado::Reposo | Estado::Armando => (
            "Servidor apagado".into(),
            "Nadie en la red te puede enviar nada. La demostración de abajo sigue funcionando.".into(),
        ),
        Estado::Registro { .. } => (
            "Un equipo pide registrarse".into(),
            "Si lo apruebas, este equipo usará su llave para comprobar sus firmas (paso B).".into(),
        ),
        Estado::Solicitud { ip, tamano, .. } => (
            "Alguien quiere enviarte un archivo".into(),
            format!("{} desde {ip}. Elige si lo aceptas.", tamano_legible(*tamano)),
        ),
        Estado::Validando { ip, tamano } => ("Te están enviando un archivo".into(), format!("{} desde {ip}.", tamano_legible(*tamano))),
        Estado::Listo { pasos, .. } => (
            "Archivo recibido".into(),
            format!("Pasaron las {pasos} validaciones. El archivo es idéntico al que se envió."),
        ),
        Estado::Emparejando { ip, confirmar: false, .. } => (
            "Un equipo quiere emparejarse".into(),
            format!("Desde {ip}. Que escriba en su pantalla el código que ves aquí."),
        ),
        Estado::Emparejando { ip, confirmar: true, .. } => (
            "¿Coincide el código?".into(),
            format!("{ip} ya lo tecleó. Confirma solo si es la persona que esperas."),
        ),
        Estado::Emparejado { .. } => (
            "Equipo emparejado".into(),
            "Desde ahora sus firmas se comprueban con esta llave (paso B).".into(),
        ),
        Estado::Fallo { clave, .. } => (
            "Mensaje descartado y borrado".into(),
            format!("Pétalo {clave} marchito: La flor cayó entera y el mensaje se borró."),
        ),
    }
}

// [Tsubaki-KUT53J]
fn en_dos_grupos(codigo: &str) -> String {
    match (codigo.get(..3), codigo.get(3..)) {
        (Some(primero), Some(segundo)) => format!("{primero} {segundo}"),
        _ => codigo.to_string(),
    }
}

// [Tsubaki-QX2FPU]
fn huella_sin_verificar(ui: &mut egui::Ui, huella: &str) {
    piezas::rotulo(ui, "Huella de su llave pública");
    ui.label(tema::mono(huella, 14.0).color(tema::TEXTO));
    ui.add_space(4.0);
    Frame::new()
        .fill(Color32::from_rgba_unmultiplied(0xe2, 0xb5, 0x4d, 20))
        .stroke(Stroke::new(1.0, tema::DORADO.gamma_multiply(0.45)))
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(14, 12))
        .show(ui, |ui| {
            let texto = "Sin verificar: Estos datos los declara el emisor y se comprueban al validar el paquete.";
            ui.add(egui::Label::new(RichText::new(texto).size(13.0).color(tema::DORADO_CLARO)).wrap());
        });
    ui.add_space(6.0);
}

// [Tsubaki-BSZ52C]
fn lista_pasos(ui: &mut egui::Ui, filas: &[Fila; 7]) {
    for (i, fila) in filas.iter().enumerate() {
        if i > 0 {
            ui.separator();
        }
        let clave = PASOS_RECEPTOR[i].split_whitespace().next().unwrap_or("");
        let es_hash = i == 2 || i == 4 || i == 6;
        let (estado, color, punto, nombre, color_clave) = match fila {
            Fila::Omitido => ("omitido", tema::TEXTO_SUAVE, tema::REJILLA, tema::TEXTO_SUAVE, tema::TEXTO_SUAVE),
            Fila::EnEspera => ("en espera", tema::TEXTO_SUAVE, tema::REJILLA, tema::TEXTO, tema::DORADO),
            Fila::EnCurso => ("en curso", tema::DORADO, tema::DORADO, tema::TEXTO, tema::DORADO),
            Fila::Paso => (if es_hash { "coincide" } else { "listo" }, tema::ROSA, tema::ROJO, tema::TEXTO, tema::DORADO),
            Fila::Fallo => ("falló", camelia::NARANJA, camelia::NARANJA, tema::TEXTO, camelia::NARANJA),
            Fila::SinSenal => ("sin señal", tema::TEXTO_SUAVE, tema::REJILLA, tema::TEXTO_SUAVE, tema::DORADO),
        };
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(9.0, 9.0), Sense::hover());
            ui.painter().circle_filled(rect.center(), 4.5, punto);
            ui.add_sized([26.0, 18.0], egui::Label::new(tema::mono(clave, 13.0).color(color_clave)));
            ui.label(RichText::new(NOMBRES[i]).size(14.0).color(nombre));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(RichText::new(estado).size(13.0).color(color));
            });
        });
    }
}

// [Tsubaki-T66Z4Z]
#[cfg(windows)]
fn mostrar_en_carpeta(ruta: &std::path::Path) {
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("explorer").raw_arg(format!("/select,\"{}\"", ruta.display())).spawn();
}

// [Tsubaki-JPGPDQ]
#[cfg(not(windows))]
fn mostrar_en_carpeta(ruta: &std::path::Path) {
    let _ = std::process::Command::new("open").arg("-R").arg(ruta).spawn();
}

// [Tsubaki-P2EEGL]
fn final_del_envio(ui: &mut egui::Ui, estado: &Estado) -> Option<Accion> {
    let mut accion = None;
    match estado {
        Estado::Listo { ruta, .. } => {
            ui.horizontal(|ui| {
                if piezas::boton_principal(ui, "Abrir carpeta", ruta.is_some()).clicked() {
                    if let Some(r) = ruta {
                        mostrar_en_carpeta(r);
                    }
                }
                if piezas::boton_contorno(ui, "Listo").clicked() {
                    accion = Some(Accion::Terminar);
                }
            });
            if let Some(r) = ruta {
                ui.label(tema::mono(r.display().to_string(), 12.5).color(tema::TEXTO_SUAVE));
            }
        }
        Estado::Fallo { clave, detalle } => {
            Frame::new()
                .fill(camelia::NARANJA.gamma_multiply(0.08))
                .stroke(Stroke::new(1.0, camelia::NARANJA))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::symmetric(16, 14))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let texto = format!("Falló la validación {clave}: {detalle}. No quedó ningún archivo en este equipo.");
                    ui.add(egui::Label::new(RichText::new(texto).size(14.0).color(camelia::NARANJA)).wrap());
                    if piezas::boton_contorno(ui, "Listo").clicked() {
                        accion = Some(Accion::Terminar);
                    }
                });
        }
        _ => {}
    }
    accion
}

// [Tsubaki-C54KM2]
fn interruptor(ui: &mut egui::Ui, encendido: bool, activo: bool) -> egui::Response {
    let sentido = if activo { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(vec2(46.0, 26.0), sentido);
    let t = ui.ctx().animate_bool(resp.id, encendido);
    let tenue = if activo { 1.0 } else { 0.55 };
    let fondo = camelia::mezcla(tema::REJILLA, tema::ROJO, t).gamma_multiply(tenue);
    ui.painter().rect_filled(rect, CornerRadius::same(13), fondo);
    let perilla = egui::pos2(rect.left() + 13.0 + 20.0 * t, rect.center().y);
    ui.painter().circle_filled(perilla, 9.0, tema::TEXTO.gamma_multiply(tenue));
    if activo {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

// [Tsubaki-84DZRA]
fn chip_paso(ui: &mut egui::Ui, clave: &str, es_defensa: bool) {
    let (orilla, color) = if es_defensa { (tema::ROJO, tema::ROSA) } else { (tema::REJILLA, tema::TEXTO_SUAVE) };
    Frame::new()
        .stroke(Stroke::new(1.0, orilla))
        .corner_radius(CornerRadius::same(tema::RADIO_CAJA))
        .inner_margin(Margin::symmetric(9, 4))
        .show(ui, |ui| {
            ui.label(tema::mono(clave, 12.0).color(color));
        });
}

// [Tsubaki-EE2GZJ]
fn panel_demo(ui: &mut egui::Ui, elegido: Escenario) -> Option<Accion> {
    let mut accion = None;
    Frame::new()
        .stroke(Stroke::new(1.0, tema::REJILLA))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::symmetric(18, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            egui::CollapsingHeader::new(tema::fuerte("Solo para la demo: Qué altera el atacante", 14.0).color(tema::TEXTO))
                .default_open(true)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        for escenario in Escenario::TODOS {
                            let on = escenario == elegido;
                            let boton = egui::Button::new(RichText::new(escenario.titulo()).size(12.5).color(if on { tema::TEXTO } else { tema::TEXTO_MEDIO }))
                                .fill(if on { tema::BORDE } else { Color32::TRANSPARENT })
                                .stroke(Stroke::new(1.0, if on { tema::ROSA } else { tema::REJILLA }))
                                .corner_radius(CornerRadius::same(255));
                            if ui.add(boton).clicked() {
                                accion = Some(Accion::Escenario(escenario));
                            }
                        }
                    });
                    ui.add_space(6.0);
                    if piezas::boton_contorno(ui, "Simular envío entrante").clicked() {
                        accion = Some(Accion::Simular);
                    }
                });
        });
    accion
}

#[cfg(test)]
#[path = "../pruebas/interfaz_recibir.rs"]
mod pruebas;
