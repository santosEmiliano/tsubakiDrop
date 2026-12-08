// [Tsubaki-KK2M53]

use super::cercanos::{self, Cercanos};
use super::emparejar::{self, Emparejamiento, Fase};
use super::envio::{self, Envio};
use super::identidad::EstadoIdentidad;
use super::mac::MacDestino;
use super::{piezas, tema};
use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Sense, Stroke};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use tsubakidrop::emisor_flujo::Contenido;
use tsubakidrop::paquete::MAX_CONTENIDO;
use tsubakidrop::red::{descubrimiento::Vecino, PUERTO_SERVIDOR};

// [Tsubaki-JZ3DCZ]
#[derive(Clone, Debug, PartialEq)]
pub struct Destino {
    pub nombre: String,
    pub ip: Ipv4Addr,
    pub puerto: u16,
    pub huella: Option<String>,
}

impl Destino {
    // [Tsubaki-Z4ULHN]
    pub fn desde_vecino(v: &Vecino) -> Self {
        Self {
            nombre: v.anuncio.nombre.clone(),
            ip: v.ip,
            puerto: v.anuncio.puerto,
            huella: Some(v.anuncio.huella.clone()),
        }
    }
}

// [Tsubaki-VWL5JW]
#[derive(Debug, PartialEq)]
pub enum Paso {
    Elegir,
    Emparejar(Destino),
    Componer(Destino),
    Enviando(Destino),
}

// [Tsubaki-BERD9A]
pub struct PantallaEnviar {
    pub paso: Paso,
    ip_texto: String,
    error_ip: Option<&'static str>,
    pub borrador: Borrador,
    envio: Option<Envio>,
    emparejamiento: Option<Emparejamiento>,
    mac: Option<MacDestino>,
    proxy_texto: String,
}

impl Default for PantallaEnviar {
    // [Tsubaki-RFUQTR]
    fn default() -> Self {
        Self { paso: Paso::Elegir, ip_texto: String::new(), error_ip: None, borrador: Borrador::default(), envio: None, emparejamiento: None, mac: None, proxy_texto: String::new() }
    }
}

// [Tsubaki-5AKTCF]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Tipo {
    #[default]
    Texto,
    Archivo,
}

// [Tsubaki-9RGUMB]
#[derive(Clone, Debug, PartialEq)]
pub struct ArchivoElegido {
    pub ruta: PathBuf,
    pub tamano: u64,
}

impl ArchivoElegido {
    // [Tsubaki-R7KGQ5]
    pub fn leer(ruta: PathBuf) -> Result<Self, String> {
        let datos = std::fs::metadata(&ruta).map_err(|e| format!("No se pudo leer el archivo: {e}"))?;
        if !datos.is_file() {
            return Err("Eso es una carpeta; elige un solo archivo.".into());
        }
        revisar_tamano(datos.len())?;
        Ok(Self { ruta, tamano: datos.len() })
    }

    // [Tsubaki-AHMFAF]
    pub fn nombre(&self) -> String {
        self.ruta.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }
}

// [Tsubaki-R3E75U]
pub fn revisar_tamano(bytes: u64) -> Result<(), String> {
    if bytes > MAX_CONTENIDO {
        return Err(format!("El archivo mide {}; lo más que se puede enviar es 4 GB.", tamano_legible(bytes)));
    }
    Ok(())
}

// [Tsubaki-4LSYHF]
#[derive(Debug, Default)]
pub struct Borrador {
    pub tipo: Tipo,
    pub texto: String,
    pub archivo: Option<ArchivoElegido>,
    error_archivo: Option<String>,
}

impl Borrador {
    // [Tsubaki-MNG6ZT]
    pub fn contenido(&self) -> Result<Contenido, &'static str> {
        match self.tipo {
            Tipo::Texto if self.texto.trim().is_empty() => Err("Escribe el mensaje que quieres enviar."),
            Tipo::Texto => Ok(Contenido::Texto(self.texto.clone())),
            Tipo::Archivo => match &self.archivo {
                Some(a) => Ok(Contenido::Archivo(a.ruta.clone())),
                None => Err("Elige el archivo que quieres enviar."),
            },
        }
    }

    // [Tsubaki-YX57GR]
    fn elegir_archivo(&mut self) {
        if let Some(ruta) = rfd::FileDialog::new().set_title("Elige el archivo que quieres enviar").pick_file() {
            match ArchivoElegido::leer(ruta) {
                Ok(a) => {
                    self.archivo = Some(a);
                    self.error_archivo = None;
                }
                Err(e) => self.error_archivo = Some(e),
            }
        }
    }
}

// [Tsubaki-SNQK56]
pub fn tamano_legible(bytes: u64) -> String {
    // [Tsubaki-KM4ZNX]
    const UNIDADES: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut valor = bytes as f64 / 1024.0;
    let mut i = 0;
    while valor >= 1024.0 && i < UNIDADES.len() - 1 {
        valor /= 1024.0;
        i += 1;
    }
    format!("{valor:.1} {}", UNIDADES[i])
}

impl PantallaEnviar {
    // [Tsubaki-BGUQ7H]
    pub fn conectar_por_ip(&mut self) {
        match cercanos::leer_ip(&self.ip_texto) {
            Ok(ip) => {
                self.error_ip = None;
                self.paso = Paso::Emparejar(Destino { nombre: ip.to_string(), ip, puerto: PUERTO_SERVIDOR, huella: None });
            }
            Err(mensaje) => self.error_ip = Some(mensaje),
        }
    }

    // [Tsubaki-B4J39U]
    fn avanzar_si_emparejado(&mut self) {
        if let Paso::Emparejar(destino) = &self.paso {
            if self.emparejamiento.as_ref().is_some_and(|e| e.fase == Fase::Emparejado) {
                self.paso = Paso::Componer(destino.clone());
            }
        }
    }

    // [Tsubaki-LK4N5P]
    pub fn volver(&mut self) {
        self.paso = Paso::Elegir;
        self.emparejamiento = None;
        self.mac = None;
    }

    // [Tsubaki-8A9Z72]
    fn proxy(&self) -> Option<String> {
        let texto = self.proxy_texto.trim();
        (!texto.is_empty()).then(|| texto.to_string())
    }

    // [Tsubaki-YAG999]
    fn revisar_mac(&mut self, ventana: &egui::Context) {
        let ip = match &self.paso {
            Paso::Elegir => return,
            Paso::Emparejar(d) | Paso::Componer(d) | Paso::Enviando(d) => d.ip,
        };
        if self.mac.as_ref().is_none_or(|m| m.ip != ip) {
            self.mac = Some(MacDestino::buscar(ip, ventana.clone()));
        }
        if let Some(m) = &mut self.mac {
            m.revisar();
        }
    }

    // [Tsubaki-5ALBGH]
    pub fn enviando(&self) -> bool {
        self.envio.as_ref().is_some_and(|e| e.fin.is_none())
    }
}

// [Tsubaki-XPGEV8]
pub fn mostrar(ui: &mut egui::Ui, pantalla: &mut PantallaEnviar, cercanos: &Cercanos, identidad: &EstadoIdentidad) {
    if let Some(e) = &mut pantalla.envio {
        e.revisar();
    }
    if let Some(e) = &mut pantalla.emparejamiento {
        e.revisar();
    }
    pantalla.avanzar_si_emparejado();
    pantalla.revisar_mac(ui.ctx());
    let mac = pantalla.mac.as_ref().map_or("Buscando…", |m| m.texto()).to_string();
    let mut nuevo_paso: Option<Paso> = None;
    match &pantalla.paso {
        Paso::Elegir => {
            if let Some(d) = elegir(ui, pantalla, cercanos) {
                pantalla.emparejamiento = None;
                nuevo_paso = Some(Paso::Emparejar(d));
            }
        }
        Paso::Emparejar(destino) => {
            if pantalla.emparejamiento.is_none() {
                if let EstadoIdentidad::Lista { identidad, .. } = identidad {
                    let llaves = std::sync::Arc::clone(identidad);
                    pantalla.emparejamiento = Some(Emparejamiento::iniciar(destino.clone(), llaves, pantalla.proxy(), ui.ctx().clone()));
                }
            }
            match emparejar::mostrar(ui, destino, &mac, pantalla.emparejamiento.as_mut()) {
                emparejar::Accion::Nada => {}
                emparejar::Accion::Confirmar => {
                    if let Some(e) = &mut pantalla.emparejamiento {
                        e.confirmar(ui.ctx().clone());
                    }
                }
                emparejar::Accion::Reintentar => pantalla.emparejamiento = None,
                emparejar::Accion::Volver => nuevo_paso = Some(Paso::Elegir),
                emparejar::Accion::Omitir => {
                    pantalla.emparejamiento = None;
                    nuevo_paso = Some(Paso::Componer(destino.clone()));
                }
            }
        }
        Paso::Componer(destino) => {
            let emparejado = pantalla.emparejamiento.as_ref().and_then(|e| e.pem_receptor()).is_some();
            match componer(ui, &mut pantalla.borrador, destino, &mac, identidad, emparejado) {
                Accion::Nada => {}
                Accion::Volver => nuevo_paso = Some(Paso::Elegir),
                Accion::Enviar(contenido, ident) => {
                    let emparejada = pantalla.emparejamiento.as_ref().and_then(|e| e.pem_receptor()).map(String::from);
                    pantalla.envio = Some(empezar_envio(ui.ctx(), ident, contenido, destino.clone(), emparejada, pantalla.proxy()));
                    nuevo_paso = Some(Paso::Enviando(destino.clone()));
                }
            }
        }
        Paso::Enviando(destino) => {
            match pantalla.envio.as_ref().map_or(AlTerminar::Reintentar, |e| enviando(ui, e)) {
                AlTerminar::Nada => {}
                AlTerminar::OtraCosa => {
                    pantalla.borrador = Borrador::default();
                    nuevo_paso = Some(Paso::Componer(destino.clone()));
                }
                AlTerminar::Reintentar => nuevo_paso = Some(Paso::Componer(destino.clone())),
                AlTerminar::OtroEquipo => {
                    pantalla.borrador = Borrador::default();
                    nuevo_paso = Some(Paso::Elegir);
                }
            }
        }
    }
    if let Some(p) = nuevo_paso {
        if p == Paso::Elegir {
            pantalla.volver();
        } else {
            pantalla.paso = p;
        }
    }
}

// [Tsubaki-TUKA2L]
enum Accion {
    Nada,
    Volver,
    Enviar(Contenido, std::sync::Arc<tsubakidrop::cripto::rsa_llaves::Identidad>),
}

// [Tsubaki-H2PTQ6]
fn empezar_envio(
    ctx: &egui::Context,
    identidad: std::sync::Arc<tsubakidrop::cripto::rsa_llaves::Identidad>,
    contenido: Contenido,
    destino: Destino,
    emparejada: Option<String>,
    proxy: Option<String>,
) -> Envio {
    let ctx = ctx.clone();
    let dir = envio::carpeta_paquetes();
    match envio::red_actual(proxy.as_deref()) {
        Ok(red) => Envio::iniciar(red, identidad, contenido, destino, emparejada, dir, move || ctx.request_repaint()),
        Err(e) => Envio::fallido(destino, e.to_string()),
    }
}

// [Tsubaki-5RR5TL]
fn componer(ui: &mut egui::Ui, borrador: &mut Borrador, destino: &Destino, mac: &str, identidad: &EstadoIdentidad, emparejado: bool) -> Accion {
    let mut accion = Accion::Nada;
    if piezas::boton_contorno(ui, "‹  Elegir otro equipo").clicked() {
        accion = Accion::Volver;
    }
    ui.add_space(10.0);
    piezas::encabezado(
        ui,
        "Qué quieres enviar",
        &format!("Se cifra en este equipo antes de salir. Solo {} podrá abrirlo.", destino.nombre),
    );

    let ancho = ui.available_width();
    let derecha = (ancho * 0.34).clamp(260.0, 380.0);
    let izquierda = ancho - derecha - 24.0;
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(izquierda);
            pestanas_tipo(ui, &mut borrador.tipo);
            ui.add_space(12.0);
            match borrador.tipo {
                Tipo::Texto => caja_texto(ui, borrador),
                Tipo::Archivo => caja_archivo(ui, borrador),
            }
            ui.add_space(16.0);

            let listo = listo_para_enviar(borrador, identidad);
            ui.horizontal(|ui| {
                if piezas::boton_principal(ui, "Cifrar y enviar", listo.is_ok()).clicked() {
                    if let Ok((contenido, ident)) = listo_para_enviar(borrador, identidad) {
                        accion = Accion::Enviar(contenido, ident);
                    }
                }
                if let Err(falta) = &listo {
                    ui.add_space(8.0);
                    ui.label(RichText::new(*falta).color(tema::TEXTO_SUAVE));
                }
            });
        });
        ui.add_space(24.0);
        ui.vertical(|ui| {
            ui.set_width(derecha);
            tarjeta_destino(ui, destino, mac, emparejado);
        });
    });
    accion
}

// [Tsubaki-D889HY]
fn listo_para_enviar(
    borrador: &Borrador,
    identidad: &EstadoIdentidad,
) -> Result<(Contenido, std::sync::Arc<tsubakidrop::cripto::rsa_llaves::Identidad>), &'static str> {
    let contenido = borrador.contenido()?;
    match identidad {
        EstadoIdentidad::Lista { identidad, .. } => Ok((contenido, std::sync::Arc::clone(identidad))),
        EstadoIdentidad::Cargando => Err("Preparando tus llaves…"),
        EstadoIdentidad::Error(_) => Err("No hay llaves para firmar; revisa la pestaña Llaves."),
    }
}

// [Tsubaki-AHSJCT]
enum AlTerminar {
    Nada,
    OtraCosa,
    Reintentar,
    OtroEquipo,
}

// [Tsubaki-F962NE]
fn enviando(ui: &mut egui::Ui, e: &Envio) -> AlTerminar {
    let mut accion = AlTerminar::Nada;
    let (titulo, descripcion) = match &e.fin {
        None => (format!("Enviando a {}", e.destino.nombre), "Se cifra en este equipo y luego se manda. Puedes seguir usando la ventana."),
        Some(Ok(_)) => ("Entregado".to_string(), "El receptor validó el paquete y firmó el acuse."),
        Some(Err(_)) => ("No se pudo enviar".to_string(), "No quedó ningún paquete en este equipo."),
    };
    piezas::encabezado(ui, &titulo, descripcion);

    let avance = e.progreso();
    ui.horizontal_top(|ui| {
        ui.vertical(|ui| {
            ui.set_width(240.0);
            ui.vertical_centered(|ui| {
                piezas::flor_avance(ui, 90.0, avance);
                ui.add_space(6.0);
                ui.label(tema::titulo(format!("{:.0} %", avance * 100.0), 30.0));
            });
        });
        ui.add_space(24.0);
        ui.vertical(|ui| {
            piezas::tarjeta(ui, |ui| {
                for (i, nombre) in envio::nombres_pasos().into_iter().enumerate() {
                    fila_paso(ui, nombre, estado_paso(e, i));
                }
                ui.add_space(8.0);
                ui.add(egui::ProgressBar::new(avance).fill(tema::ROJO).desired_height(8.0));
                if let (Some((hechos, total)), None) = (e.bytes, &e.fin) {
                    let texto = format!("{} de {}", tamano_legible(hechos), tamano_legible(total));
                    ui.label(tema::mono(texto, 12.5).color(tema::TEXTO_SUAVE));
                }
            });
            ui.add_space(14.0);

            match &e.fin {
                None => {}
                Some(Ok(acuse)) => {
                    piezas::rotulo(ui, "Revisado por el receptor");
                    piezas::tarjeta(ui, |ui| {
                        for ev in &acuse.eventos {
                            let estado = if ev.ok { EstadoPaso::Hecho } else { EstadoPaso::Fallo };
                            fila_paso(ui, &format!("{}  ·  {}", ev.paso, ev.detalle), estado);
                        }
                    });
                    ui.add_space(6.0);
                    ui.label(tema::mono(format!("Paquete {}", acuse.id), 12.5).color(tema::TEXTO_SUAVE));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if piezas::boton_principal(ui, "Enviar otra cosa", true).clicked() {
                            accion = AlTerminar::OtraCosa;
                        }
                        if piezas::boton_contorno(ui, "Elegir otro equipo").clicked() {
                            accion = AlTerminar::OtroEquipo;
                        }
                    });
                }
                Some(Err(motivo)) => {
                    ui.add(egui::Label::new(RichText::new(motivo).color(tema::ROSA)).wrap());
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if piezas::boton_principal(ui, "Intentar de nuevo", true).clicked() {
                            accion = AlTerminar::Reintentar;
                        }
                        if piezas::boton_contorno(ui, "Elegir otro equipo").clicked() {
                            accion = AlTerminar::OtroEquipo;
                        }
                    });
                }
            }
        });
    });
    accion
}

// [Tsubaki-L8H5AK]
#[derive(Clone, Copy, Debug, PartialEq)]
enum EstadoPaso {
    Hecho,
    Fallo,
    Actual,
    Pendiente,
}

// [Tsubaki-XMTM3R]
fn estado_paso(e: &Envio, i: usize) -> EstadoPaso {
    match e.pasos.get(i) {
        Some(ev) if ev.ok => EstadoPaso::Hecho,
        Some(_) => EstadoPaso::Fallo,
        None if i == e.pasos.len() && e.fin.is_none() => EstadoPaso::Actual,
        None => EstadoPaso::Pendiente,
    }
}

// [Tsubaki-PJWL9W]
fn fila_paso(ui: &mut egui::Ui, nombre: &str, estado: EstadoPaso) {
    ui.horizontal(|ui| {
        if estado == EstadoPaso::Actual {
            ui.add(egui::Spinner::new().size(14.0).color(tema::ROSA));
        } else {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), Sense::hover());
            let c = rect.center();
            let _ = match estado {
                EstadoPaso::Hecho => ui.painter().circle_filled(c, 6.0, tema::DORADO),
                EstadoPaso::Fallo => ui.painter().circle_filled(c, 6.0, tema::ROSA),
                _ => ui.painter().circle_stroke(c, 5.5, Stroke::new(1.2, tema::REJILLA)),
            };
        }
        let color = match estado {
            EstadoPaso::Pendiente => tema::TEXTO_SUAVE,
            EstadoPaso::Fallo => tema::ROSA,
            _ => tema::TEXTO,
        };
        ui.label(tema::fuerte(nombre, 14.5).color(color));
    });
}

// [Tsubaki-NLV5DB]
fn pestanas_tipo(ui: &mut egui::Ui, tipo: &mut Tipo) {
    Frame::new()
        .fill(tema::HUNDIDO)
        .stroke(Stroke::new(1.0, tema::BORDE_HUNDIDO))
        .corner_radius(CornerRadius::same(255))
        .inner_margin(Margin::same(4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for (opcion, texto) in [(Tipo::Texto, "Texto"), (Tipo::Archivo, "Archivo")] {
                    let activa = *tipo == opcion;
                    let (relleno, color) =
                        if activa { (tema::ROJO, tema::TEXTO) } else { (egui::Color32::TRANSPARENT, tema::TEXTO_MEDIO) };
                    let boton = egui::Button::new(tema::fuerte(texto, 14.0).color(color))
                        .fill(relleno)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(255))
                        .min_size(egui::vec2(96.0, 30.0));
                    if ui.add(boton).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                        *tipo = opcion;
                    }
                }
            });
        });
}

// [Tsubaki-XXA4QU]
fn caja_texto(ui: &mut egui::Ui, borrador: &mut Borrador) {
    ui.add(
        egui::TextEdit::multiline(&mut borrador.texto)
            .hint_text("Escribe aquí tu mensaje…")
            .desired_rows(9)
            .desired_width(f32::INFINITY)
            .margin(egui::vec2(12.0, 10.0)),
    );
    let letras = borrador.texto.chars().count();
    let aviso = if letras == 1 { "1 carácter".to_string() } else { format!("{letras} caracteres") };
    ui.label(RichText::new(aviso).size(12.5).color(tema::TEXTO_SUAVE));
}

// [Tsubaki-ECCXJR]
fn caja_archivo(ui: &mut egui::Ui, borrador: &mut Borrador) {
    let mut abrir_dialogo = false;
    let mut quitar = false;
    Frame::new()
        .fill(tema::HUNDIDO)
        .stroke(Stroke::new(1.0, tema::BORDE_HUNDIDO))
        .corner_radius(CornerRadius::same(tema::RADIO_TARJETA))
        .inner_margin(Margin::same(20))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(150.0);
            match &borrador.archivo {
                None => {
                    ui.vertical_centered(|ui| {
                        ui.add_space(14.0);
                        piezas::flor(ui, 16.0);
                        ui.add_space(6.0);
                        ui.label(RichText::new("Todavía no eliges un archivo.").color(tema::TEXTO_MEDIO));
                        ui.label(RichText::new("Puede ser de cualquier tipo, hasta 4 GB.").size(13.0).color(tema::TEXTO_SUAVE));
                        ui.add_space(8.0);
                        abrir_dialogo = piezas::boton_contorno(ui, "Elegir archivo…").clicked();
                    });
                }
                Some(a) => {
                    ui.horizontal(|ui| {
                        piezas::flor(ui, 16.0);
                        ui.vertical(|ui| {
                            ui.label(tema::fuerte(a.nombre(), 17.0).color(tema::TEXTO));
                            ui.label(tema::mono(tamano_legible(a.tamano), 13.0).color(tema::TEXTO_MEDIO));
                            if let Some(carpeta) = a.ruta.parent() {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(carpeta.display().to_string()).size(12.5).color(tema::TEXTO_SUAVE),
                                    )
                                    .truncate(),
                                );
                            }
                        });
                    });
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        abrir_dialogo = piezas::boton_contorno(ui, "Cambiar").clicked();
                        quitar = piezas::boton_contorno(ui, "Quitar").clicked();
                    });
                }
            }
        });
    if let Some(e) = &borrador.error_archivo {
        ui.label(RichText::new(e).color(tema::ROSA));
    }
    if quitar {
        borrador.archivo = None;
        borrador.error_archivo = None;
    }
    if abrir_dialogo {
        borrador.elegir_archivo();
    }
}

// [Tsubaki-HAUCEX]
fn tarjeta_destino(ui: &mut egui::Ui, destino: &Destino, mac: &str, emparejado: bool) {
    piezas::tarjeta(ui, |ui| {
        piezas::rotulo(ui, "Destino");
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            piezas::flor(ui, 14.0);
            ui.label(tema::titulo(&destino.nombre, 24.0));
        });
        ui.label(tema::mono(format!("{}:{}", destino.ip, destino.puerto), 13.0).color(tema::TEXTO_MEDIO));
        ui.add_space(10.0);

        piezas::rotulo(ui, "Dirección MAC");
        ui.label(tema::mono(mac, 16.0).color(tema::TEXTO));
        ui.add_space(10.0);

        piezas::rotulo(ui, "Huella que anunció");
        match &destino.huella {
            Some(h) => {
                ui.add(egui::Label::new(tema::mono(h, 13.0).color(tema::TEXTO)).wrap());
            }
            None => {
                ui.label(RichText::new("Se conocerá al conectar.").color(tema::TEXTO_SUAVE));
            }
        }
        ui.add_space(10.0);
        let (chip, explicacion) = if emparejado {
            ("Emparejado", "Los dos equipos comprobaron el mismo código de 6 dígitos. El envío se cifra con la llave que quedó emparejada.")
        } else {
            ("Sin emparejar", "Su llave se pide al enviar y se revisa que su huella corresponda, pero el receptor no podrá comprobar que eres tú.")
        };
        piezas::chip(ui, chip);
        ui.add_space(6.0);
        ui.add(egui::Label::new(RichText::new(explicacion).size(13.0).color(tema::TEXTO_MEDIO)).wrap());
    });
}

// [Tsubaki-2F57LG]
fn elegir(ui: &mut egui::Ui, pantalla: &mut PantallaEnviar, cercanos: &Cercanos) -> Option<Destino> {
    let mut elegido = None;
    ui.columns(2, |col| {
        col[0].vertical_centered(|ui| {
            if let Some(d) = radar(ui, cercanos) {
                elegido = Some(d);
            }
        });
        let ui = &mut col[1];
        ui.add_space(30.0);
        piezas::encabezado(
            ui,
            "Equipos cercanos",
            "Cada flor es un equipo que se anuncia en tu red. Toca una para empezar. Si no aparece, escribe su IP.",
        );

        if let Some(e) = &cercanos.error {
            ui.label(RichText::new(format!("No se puede buscar equipos: {e}")).color(tema::ROSA));
        } else if cercanos.lista.is_empty() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(
                    RichText::new("Buscando… cuando otro equipo abra tsubakiDrop para recibir, aparecerá aquí.")
                        .color(tema::TEXTO_SUAVE),
                );
            });
        }
        for v in &cercanos.lista {
            if fila_equipo(ui, v) {
                elegido = Some(Destino::desde_vecino(v));
            }
        }

        ui.add_space(14.0);
        piezas::rotulo(ui, "Dirección IP");
        ui.horizontal(|ui| {
            let caja = ui.add(
                egui::TextEdit::singleline(&mut pantalla.ip_texto)
                    .hint_text("192.168.100.20")
                    .desired_width(230.0)
                    .margin(egui::vec2(10.0, 8.0)),
            );
            let enter = caja.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if piezas::boton_contorno(ui, "Conectar por IP").clicked() || enter {
                pantalla.conectar_por_ip();
            }
        });
        if let Some(e) = pantalla.error_ip {
            ui.label(RichText::new(e).color(tema::ROSA));
        }

        ui.add_space(14.0);
        piezas::rotulo(ui, "Proxy (opcional)");
        ui.add(
            egui::TextEdit::singleline(&mut pantalla.proxy_texto)
                .hint_text("127.0.0.1:8080")
                .desired_width(230.0)
                .margin(egui::vec2(10.0, 8.0)),
        );
        ui.label(RichText::new("Solo para inspeccionar el tráfico con Burp. Vacío: conexión directa.").size(13.0).color(tema::TEXTO_SUAVE));
    });
    if elegido.is_some() {
        pantalla.error_ip = None;
    }
    elegido
}

// [Tsubaki-EQT4NH]
fn fila_equipo(ui: &mut egui::Ui, v: &Vecino) -> bool {
    let mut clic = false;
    egui::Frame::new()
        .fill(tema::TARJETA)
        .stroke(Stroke::new(1.0, tema::BORDE))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(14, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                piezas::flor(ui, 12.0);
                ui.vertical(|ui| {
                    ui.label(tema::fuerte(&v.anuncio.nombre, 15.0));
                    let datos = format!("{} · {}", v.ip, huella_corta(&v.anuncio.huella));
                    ui.label(tema::mono(datos, 12.0).color(tema::TEXTO_SUAVE));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let boton = egui::Label::new(tema::fuerte("Elegir", 14.0).color(tema::ROSA)).sense(Sense::click());
                    clic = ui.add(boton).on_hover_cursor(egui::CursorIcon::PointingHand).clicked();
                });
            });
        });
    ui.add_space(2.0);
    clic
}

// [Tsubaki-H2EPL4]
fn radar(ui: &mut egui::Ui, cercanos: &Cercanos) -> Option<Destino> {
    let lado = ui.available_width().min(460.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(lado, lado), Sense::hover());
    let centro = rect.center();
    let r = lado / 2.0 - 4.0;
    let pintor = ui.painter();
    let tenue = Stroke::new(1.0, tema::REJILLA);

    for i in 0..24 {
        let a = i as f32 * std::f32::consts::TAU / 24.0;
        pintor.line_segment([centro, centro + egui::vec2(a.cos(), a.sin()) * r], tenue);
    }
    for f in [0.55, 0.78] {
        pintor.circle_stroke(centro, r * f, tenue);
    }
    pintor.circle_stroke(centro, r * 0.3, Stroke::new(1.0, tema::ROJO_OSCURO));
    pintor.circle_stroke(centro, r, Stroke::new(2.0, tema::ROSA));

    pintor.circle_filled(centro, 12.0, tema::DORADO_CLARO);
    pintor.circle_filled(centro, 6.0, egui::Color32::from_rgb(0x9b, 0x7b, 0x3a));
    let fuente_rotulo = egui::FontId::new(12.0, egui::FontFamily::Name(tema::FAMILIA_FUERTE.into()));
    pintor.text(centro + egui::vec2(0.0, 18.0), egui::Align2::CENTER_TOP, "Tu equipo", fuente_rotulo.clone(), tema::TEXTO_MEDIO);

    let mut elegido = None;
    for v in &cercanos.lista {
        let (angulo, distancia) = cercanos::posicion_en_radar(&v.anuncio.huella);
        let p = centro + egui::vec2(angulo.cos(), angulo.sin()) * r * distancia;
        let zona = egui::Rect::from_center_size(p, egui::vec2(36.0, 36.0));
        let resp = ui
            .interact(zona, ui.scope_id().with((v.ip, v.anuncio.puerto)), Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        let tam = if resp.hovered() { 17.0 } else { 14.0 };
        piezas::pintar_flor(ui.painter(), p, tam);
        ui.painter().text(p + egui::vec2(0.0, tam + 4.0), egui::Align2::CENTER_TOP, &v.anuncio.nombre, fuente_rotulo.clone(), tema::TEXTO);
        if resp.clicked() {
            elegido = Some(Destino::desde_vecino(v));
        }
    }
    elegido
}

// [Tsubaki-ES2Q7H]
pub fn huella_corta(huella: &str) -> String {
    huella.split_whitespace().take(4).collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod pruebas {
    use super::*;
    use std::time::Instant;
    use tsubakidrop::red::descubrimiento::{Anuncio, APP};

    const HUELLA: &str = "0072 4806 87EF 17FF 7520 6A09 FFB9 F91C";

    #[test]
    fn el_destino_toma_los_datos_del_anuncio() {
        let vecino = Vecino {
            ip: Ipv4Addr::new(192, 168, 100, 15),
            anuncio: Anuncio { app: APP.into(), nombre: "MacBook Air".into(), puerto: 9000, huella: HUELLA.into() },
            visto: Instant::now(),
        };
        let d = Destino::desde_vecino(&vecino);
        assert_eq!(d.nombre, "MacBook Air");
        assert_eq!(d.ip, Ipv4Addr::new(192, 168, 100, 15));
        assert_eq!(d.puerto, 9000);
        assert_eq!(d.huella.as_deref(), Some(HUELLA));
    }

    #[test]
    fn una_ip_valida_pasa_a_emparejar_con_el_puerto_del_contrato() {
        let mut p = PantallaEnviar { ip_texto: "192.168.100.20".into(), ..Default::default() };
        p.conectar_por_ip();
        assert_eq!(
            p.paso,
            Paso::Emparejar(Destino {
                nombre: "192.168.100.20".into(),
                ip: Ipv4Addr::new(192, 168, 100, 20),
                puerto: PUERTO_SERVIDOR,
                huella: None,
            })
        );
        assert!(p.error_ip.is_none());
    }

    #[test]
    fn una_ip_invalida_deja_el_error_y_no_avanza() {
        let mut p = PantallaEnviar { ip_texto: "192.168".into(), ..Default::default() };
        p.conectar_por_ip();
        assert_eq!(p.paso, Paso::Elegir);
        assert!(p.error_ip.is_some());
    }

    #[test]
    fn la_huella_corta_son_los_primeros_cuatro_grupos() {
        assert_eq!(huella_corta(HUELLA), "0072 4806 87EF 17FF");
    }

    #[test]
    fn el_borrador_empieza_en_texto_y_vacio() {
        let b = Borrador::default();
        assert_eq!(b.tipo, Tipo::Texto);
        assert!(b.texto.is_empty());
        assert!(b.archivo.is_none());
    }

    #[test]
    fn un_texto_vacio_o_solo_espacios_no_se_puede_enviar() {
        let mut b = Borrador::default();
        assert!(b.contenido().is_err());
        b.texto = "   
	 ".into();
        assert!(b.contenido().is_err());
    }

    #[test]
    fn un_texto_escrito_se_envia_tal_cual() {
        let b = Borrador { texto: "  hola, Harim 
".into(), ..Default::default() };
        assert!(matches!(b.contenido(), Ok(Contenido::Texto(t)) if t == "  hola, Harim 
"));
    }

    #[test]
    fn en_archivo_sin_elegir_no_se_puede_enviar_aunque_haya_texto() {
        let b = Borrador { tipo: Tipo::Archivo, texto: "hola".into(), ..Default::default() };
        assert!(b.contenido().is_err());
    }

    fn archivo_temporal(bytes: &[u8]) -> PathBuf {
        let ruta = std::env::temp_dir().join(format!("tsubaki-enviar-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(&ruta, bytes).unwrap();
        ruta
    }

    #[test]
    fn elegir_un_archivo_guarda_su_ruta_y_tamano() {
        let ruta = archivo_temporal(b"doce bytes!!");
        let a = ArchivoElegido::leer(ruta.clone()).unwrap();
        assert_eq!(a, ArchivoElegido { ruta: ruta.clone(), tamano: 12 });
        assert_eq!(a.nombre(), ruta.file_name().unwrap().to_string_lossy());
        let b = Borrador { tipo: Tipo::Archivo, archivo: Some(a), ..Default::default() };
        assert!(matches!(b.contenido(), Ok(Contenido::Archivo(r)) if r == ruta));
        let _ = std::fs::remove_file(ruta);
    }

    #[test]
    fn una_carpeta_o_un_archivo_que_no_existe_no_se_aceptan() {
        assert!(ArchivoElegido::leer(std::env::temp_dir()).is_err());
        let falta = std::env::temp_dir().join(format!("no-existe-{}", uuid::Uuid::new_v4()));
        assert!(ArchivoElegido::leer(falta).is_err());
    }

    #[test]
    fn un_archivo_de_mas_de_4_gib_no_se_acepta() {
        assert!(revisar_tamano(MAX_CONTENIDO).is_ok());
        assert!(revisar_tamano(MAX_CONTENIDO + 1).is_err());
    }

    #[test]
    fn el_tamano_se_muestra_en_la_unidad_que_corresponde() {
        assert_eq!(tamano_legible(0), "0 B");
        assert_eq!(tamano_legible(1023), "1023 B");
        assert_eq!(tamano_legible(1024), "1.0 KB");
        assert_eq!(tamano_legible(1536), "1.5 KB");
        assert_eq!(tamano_legible(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(tamano_legible(MAX_CONTENIDO), "4.0 GB");
    }

    #[test]
    fn cada_fila_de_pasos_toma_su_estado_de_los_avisos() {
        use tsubakidrop::evento::Evento;
        let d = Destino { nombre: "PC".into(), ip: Ipv4Addr::LOCALHOST, puerto: 7878, huella: None };
        let mut e = Envio::fallido(d, String::new());
        e.fin = None;
        e.pasos.push(Evento::ok("1 Llave del receptor", ""));
        assert_eq!(estado_paso(&e, 0), EstadoPaso::Hecho);
        assert_eq!(estado_paso(&e, 1), EstadoPaso::Actual);
        assert_eq!(estado_paso(&e, 2), EstadoPaso::Pendiente);
        e.pasos.push(Evento::fallo("2 Captura", "no existe"));
        e.fin = Some(Err("no existe".into()));
        assert_eq!(estado_paso(&e, 1), EstadoPaso::Fallo);
        assert_eq!(estado_paso(&e, 2), EstadoPaso::Pendiente);
    }

    #[test]
    fn solo_emparejado_pasa_a_componer() {
        use tsubakidrop::cripto::rsa_llaves::Identidad;
        let dir = std::env::temp_dir().join(format!("tsubaki-enviar-llaves-{}", uuid::Uuid::new_v4()));
        let llaves = std::sync::Arc::new(Identidad::cargar_o_generar(&dir).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        let mut p = PantallaEnviar { ip_texto: "127.0.0.1".into(), ..Default::default() };
        p.conectar_por_ip();
        let Paso::Emparejar(destino) = &p.paso else { panic!("debió ir a Emparejar") };
        let mut e = Emparejamiento::iniciar(destino.clone(), llaves, None, egui::Context::default());
        e.fase = Fase::Confirmando;
        p.emparejamiento = Some(e);
        p.avanzar_si_emparejado();
        assert!(matches!(p.paso, Paso::Emparejar(_)));
        p.emparejamiento.as_mut().unwrap().fase = Fase::Fallo("no".into());
        p.avanzar_si_emparejado();
        assert!(matches!(p.paso, Paso::Emparejar(_)));
        p.emparejamiento.as_mut().unwrap().fase = Fase::Emparejado;
        p.avanzar_si_emparejado();
        assert!(matches!(p.paso, Paso::Componer(_)));
    }

    #[test]
    fn la_mac_se_busca_para_el_destino_y_se_olvida_al_soltarlo() {
        let ventana = egui::Context::default();
        let mut p = PantallaEnviar::default();
        p.revisar_mac(&ventana);
        assert!(p.mac.is_none());
        p.ip_texto = "10.0.0.5".into();
        p.conectar_por_ip();
        p.revisar_mac(&ventana);
        assert_eq!(p.mac.as_ref().map(|m| m.ip), Some(Ipv4Addr::new(10, 0, 0, 5)));
        p.paso = Paso::Componer(Destino { nombre: "PC".into(), ip: Ipv4Addr::new(10, 0, 0, 9), puerto: 7878, huella: None });
        p.revisar_mac(&ventana);
        assert_eq!(p.mac.as_ref().map(|m| m.ip), Some(Ipv4Addr::new(10, 0, 0, 9)));
        p.volver();
        assert!(p.mac.is_none());
    }

    #[test]
    fn el_proxy_vacio_es_conexion_directa() {
        let mut p = PantallaEnviar::default();
        assert_eq!(p.proxy(), None);
        p.proxy_texto = "   ".into();
        assert_eq!(p.proxy(), None);
        p.proxy_texto = " 127.0.0.1:8080 ".into();
        assert_eq!(p.proxy().as_deref(), Some("127.0.0.1:8080"));
        p.volver();
        assert!(p.proxy().is_some());
    }

    #[test]
    fn volver_a_elegir_equipo_conserva_lo_escrito() {
        let mut p = PantallaEnviar { ip_texto: "10.0.0.5".into(), ..Default::default() };
        p.conectar_por_ip();
        p.borrador.texto = "no lo pierdas".into();
        p.volver();
        assert_eq!(p.paso, Paso::Elegir);
        assert_eq!(p.borrador.texto, "no lo pierdas");
    }

    #[test]
    fn solo_cuenta_como_enviando_mientras_el_envio_sigue() {
        let mut p = PantallaEnviar::default();
        assert!(!p.enviando());
        let d = Destino { nombre: "PC".into(), ip: Ipv4Addr::LOCALHOST, puerto: 7878, huella: None };
        let mut e = Envio::fallido(d, String::new());
        e.fin = None;
        p.envio = Some(e);
        assert!(p.enviando());
        p.envio.as_mut().unwrap().fin = Some(Err("listo".into()));
        assert!(!p.enviando());
    }
}
