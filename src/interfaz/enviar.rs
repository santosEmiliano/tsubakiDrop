//! Pantalla Enviar. Va por pasos: primero se elige a quién (de la lista de equipos
//! cercanos, del radar o escribiendo su IP) y luego qué se le envía.

use super::cercanos::{self, Cercanos};
use super::emparejar::{self, Emparejamiento, Fase}; // El paso del código de 6 dígitos
use super::envio::{self, Envio};
use super::identidad::EstadoIdentidad;
use super::mac::MacDestino; // La MAC del equipo elegido
use super::{piezas, tema};
use eframe::egui::{self, CornerRadius, Frame, Margin, RichText, Sense, Stroke};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use tsubakidrop::emisor_flujo::Contenido; // Lo que recibe armar_paquete: un texto o la ruta de un archivo
use tsubakidrop::paquete::MAX_CONTENIDO; // 4 GiB, lo más grande que permite el formato
use tsubakidrop::red::{descubrimiento::Vecino, PUERTO_SERVIDOR};

/// A quién se le va a enviar.
#[derive(Clone, Debug, PartialEq)]
pub struct Destino {
    pub nombre: String,
    pub ip: Ipv4Addr,
    pub puerto: u16,
    /// La huella que anunció. `None` si se escribió la IP a mano (todavía no la conocemos).
    pub huella: Option<String>,
}

impl Destino {
    /// Destino a partir de un equipo que se anunció en la red.
    pub fn desde_vecino(v: &Vecino) -> Self {
        Self {
            nombre: v.anuncio.nombre.clone(), // `clone` porque el Vecino sigue en la lista
            ip: v.ip,                         // Ipv4Addr es Copy: se copia solo
            puerto: v.anuncio.puerto,         // El puerto donde dijo que escucha su servidor
            huella: Some(v.anuncio.huella.clone()),
        }
    }
}

/// En qué paso va la pantalla.
#[derive(Debug, PartialEq)]
pub enum Paso {
    /// Eligiendo a quién enviar.
    Elegir,
    /// Ya hay destino; se teclea el código que muestra su pantalla.
    Emparejar(Destino),
    /// Ya hay destino; falta decir qué se envía.
    Componer(Destino),
    /// Cifrando (o ya terminó): el avance vive en `PantallaEnviar::envio`.
    Enviando(Destino),
}

/// Lo que la pantalla Enviar recuerda entre cuadros.
pub struct PantallaEnviar {
    pub paso: Paso,
    ip_texto: String,                 // Lo escrito en la caja "Dirección IP"
    error_ip: Option<&'static str>,   // Por qué no se aceptó esa IP
    pub borrador: Borrador,           // Lo que se va a enviar (sobrevive si se cambia de destino)
    envio: Option<Envio>,             // El envío en curso o el último que terminó
    emparejamiento: Option<Emparejamiento>, // Con el equipo elegido; guarda su llave ya comprobada
    mac: Option<MacDestino>,                // La MAC del equipo elegido
    proxy_texto: String,                    // Proxy opcional (Burp), "IP:puerto"
}

impl Default for PantallaEnviar {
    fn default() -> Self {
        Self { paso: Paso::Elegir, ip_texto: String::new(), error_ip: None, borrador: Borrador::default(), envio: None, emparejamiento: None, mac: None, proxy_texto: String::new() }
    }
}

/// Qué tipo de cosa se va a enviar: la pestaña elegida.
// `#[default]` marca cuál variante usa `Default`: se empieza en Texto
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Tipo {
    #[default]
    Texto,
    Archivo,
}

/// Un archivo que la persona eligió, con su tamaño ya leído.
#[derive(Clone, Debug, PartialEq)]
pub struct ArchivoElegido {
    pub ruta: PathBuf,
    pub tamano: u64, // En bytes
}

impl ArchivoElegido {
    /// Revisa que la ruta sea un archivo que se pueda enviar y lee su tamaño.
    /// El error ya viene listo para mostrarse.
    pub fn leer(ruta: PathBuf) -> Result<Self, String> {
        // `metadata` pregunta al sistema por el archivo sin abrirlo
        let datos = std::fs::metadata(&ruta).map_err(|e| format!("No se pudo leer el archivo: {e}"))?;
        if !datos.is_file() {
            return Err("Eso es una carpeta; elige un solo archivo.".into());
        }
        revisar_tamano(datos.len())?; // `?` regresa el error si pasa de 4 GiB
        Ok(Self { ruta, tamano: datos.len() })
    }

    /// Solo el nombre, sin la carpeta ("tarea.pdf").
    pub fn nombre(&self) -> String {
        // `file_name` da el último pedazo de la ruta; `to_string_lossy` lo vuelve texto
        // aunque tenga caracteres raros (los cambia por "?")
        self.ruta.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
    }
}

/// El formato del paquete no admite más de 4 GiB. Se avisa al elegir, no a medio cifrar.
pub fn revisar_tamano(bytes: u64) -> Result<(), String> {
    if bytes > MAX_CONTENIDO {
        return Err(format!("El archivo mide {}; lo más que se puede enviar es 4 GB.", tamano_legible(bytes)));
    }
    Ok(())
}

/// Lo que se lleva escrito o elegido en "Qué quieres enviar".
#[derive(Debug, Default)]
pub struct Borrador {
    pub tipo: Tipo,
    pub texto: String,                   // Lo escrito en la pestaña Texto
    pub archivo: Option<ArchivoElegido>, // Lo elegido en la pestaña Archivo
    error_archivo: Option<String>,       // Por qué no se aceptó el último archivo
}

impl Borrador {
    /// Lo que se le pasará a `armar_paquete`, o por qué todavía no se puede enviar.
    /// Solo cuenta la pestaña elegida: el texto no se manda si se está en Archivo.
    pub fn contenido(&self) -> Result<Contenido, &'static str> {
        match self.tipo {
            // `trim` quita espacios y saltos de línea de las orillas, solo para revisar;
            // lo que se envía es el texto completo, tal como se escribió
            Tipo::Texto if self.texto.trim().is_empty() => Err("Escribe el mensaje que quieres enviar."),
            Tipo::Texto => Ok(Contenido::Texto(self.texto.clone())),
            // `match` sobre una referencia al Option: `Some(a)` presta el archivo sin moverlo
            Tipo::Archivo => match &self.archivo {
                Some(a) => Ok(Contenido::Archivo(a.ruta.clone())),
                None => Err("Elige el archivo que quieres enviar."),
            },
        }
    }

    /// Abre el diálogo de Windows para elegir un archivo y lo guarda si sirve.
    fn elegir_archivo(&mut self) {
        // `pick_file` muestra el diálogo y espera a que la persona elija o cancele.
        // Regresa `None` si cancela: entonces no cambia nada
        if let Some(ruta) = rfd::FileDialog::new().set_title("Elige el archivo que quieres enviar").pick_file() {
            match ArchivoElegido::leer(ruta) {
                Ok(a) => {
                    self.archivo = Some(a);
                    self.error_archivo = None;
                }
                Err(e) => self.error_archivo = Some(e), // El anterior (si había) se queda
            }
        }
    }
}

/// Bytes en la unidad que se lee mejor: "512 B", "1.5 KB", "3.2 MB", "4.0 GB".
pub fn tamano_legible(bytes: u64) -> String {
    const UNIDADES: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    // Dividimos entre 1024 hasta que el número quede abajo de 1024
    let mut valor = bytes as f64 / 1024.0;
    let mut i = 0;
    while valor >= 1024.0 && i < UNIDADES.len() - 1 {
        valor /= 1024.0;
        i += 1;
    }
    format!("{valor:.1} {}", UNIDADES[i]) // `:.1` = un decimal
}

impl PantallaEnviar {
    /// Intenta usar la IP escrita como destino. Si no sirve, deja el mensaje de error.
    pub fn conectar_por_ip(&mut self) {
        match cercanos::leer_ip(&self.ip_texto) {
            Ok(ip) => {
                self.error_ip = None;
                // Sin anuncio no sabemos su nombre ni su huella: usamos la IP como nombre
                // y el puerto que fija el contrato
                self.paso = Paso::Emparejar(Destino { nombre: ip.to_string(), ip, puerto: PUERTO_SERVIDOR, huella: None });
            }
            Err(mensaje) => self.error_ip = Some(mensaje), // Nos quedamos en Elegir con el aviso
        }
    }

    /// Si el emparejamiento ya terminó bien, pasa a escribir qué se envía.
    fn avanzar_si_emparejado(&mut self) {
        if let Paso::Emparejar(destino) = &self.paso {
            if self.emparejamiento.as_ref().is_some_and(|e| e.fase == Fase::Emparejado) {
                self.paso = Paso::Componer(destino.clone());
            }
        }
    }

    /// Regresa a elegir equipo. Lo escrito o elegido para enviar se conserva, pero el
    /// emparejamiento se olvida: Era con el equipo que se está soltando.
    pub fn volver(&mut self) {
        self.paso = Paso::Elegir;
        self.emparejamiento = None;
        self.mac = None;
    }

    /// El proxy escrito, o `None` si la caja está vacía (conexión directa).
    /// Si está mal escrito lo rechaza `Cliente::nuevo`, y el error sale en pantalla.
    fn proxy(&self) -> Option<String> {
        let texto = self.proxy_texto.trim(); // Sin espacios en las orillas
        (!texto.is_empty()).then(|| texto.to_string()) // `then` = Some(...) solo si se cumple
    }

    /// Con un destino elegido, busca su MAC (una sola vez por equipo) y recoge la respuesta.
    fn revisar_mac(&mut self, ventana: &egui::Context) {
        let ip = match &self.paso {
            Paso::Elegir => return,
            // `|` = cualquiera de las tres variantes; las tres llevan el destino
            Paso::Emparejar(d) | Paso::Componer(d) | Paso::Enviando(d) => d.ip,
        };
        if self.mac.as_ref().is_none_or(|m| m.ip != ip) {
            self.mac = Some(MacDestino::buscar(ip, ventana.clone()));
        }
        if let Some(m) = &mut self.mac {
            m.revisar();
        }
    }

    /// ¿Hay un envío trabajando ahora? Cerrar la app en este momento lo cortaría.
    pub fn enviando(&self) -> bool {
        // `is_some_and` = hay envío Y todavía no termina
        self.envio.as_ref().is_some_and(|e| e.fin.is_none())
    }
}

/// Dibuja la pantalla Enviar según el paso en que va.
pub fn mostrar(ui: &mut egui::Ui, pantalla: &mut PantallaEnviar, cercanos: &Cercanos, identidad: &EstadoIdentidad) {
    // Recogemos lo que haya avanzado el hilo del envío, si hay uno
    if let Some(e) = &mut pantalla.envio {
        e.revisar();
    }
    if let Some(e) = &mut pantalla.emparejamiento {
        e.revisar(); // Y lo que haya contestado el emparejamiento
    }
    pantalla.avanzar_si_emparejado();
    pantalla.revisar_mac(ui.ctx());
    // Copia del texto, para no tener prestada la pantalla mientras se dibuja
    let mac = pantalla.mac.as_ref().map_or("Buscando…", |m| m.texto()).to_string();
    // Si en este cuadro se eligió destino o se pidió volver, lo guardamos aquí y lo aplicamos
    // al final: no se puede cambiar `pantalla.paso` mientras lo estamos leyendo en el `match`
    let mut nuevo_paso: Option<Paso> = None;
    match &pantalla.paso {
        Paso::Elegir => {
            if let Some(d) = elegir(ui, pantalla, cercanos) {
                pantalla.emparejamiento = None; // Destino nuevo, emparejamiento nuevo
                nuevo_paso = Some(Paso::Emparejar(d));
            }
        }
        Paso::Emparejar(destino) => {
            // Se empieza en cuanto están las llaves, porque hacen falta para firmar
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
                emparejar::Accion::Reintentar => pantalla.emparejamiento = None, // Se vuelve a iniciar solo
                emparejar::Accion::Volver => nuevo_paso = Some(Paso::Elegir),
                emparejar::Accion::Omitir => {
                    pantalla.emparejamiento = None;
                    nuevo_paso = Some(Paso::Componer(destino.clone()));
                }
            }
        }
        Paso::Componer(destino) => {
            // `componer` necesita el borrador para escribir en él (&mut) y el destino solo para
            // leerlo. Son campos distintos de `pantalla`, así que Rust deja prestar los dos a la vez
            // pem_receptor() solo da algo si el emparejamiento terminó bien
            let emparejado = pantalla.emparejamiento.as_ref().and_then(|e| e.pem_receptor()).is_some();
            match componer(ui, &mut pantalla.borrador, destino, &mac, identidad, emparejado) {
                Accion::Nada => {}
                Accion::Volver => nuevo_paso = Some(Paso::Elegir),
                Accion::Enviar(contenido, ident) => {
                    // La llave que quedó del emparejamiento (si lo hubo) viaja con el envío.
                    // `map(String::from)` copia el &str prestado en un String propio para el hilo
                    let emparejada = pantalla.emparejamiento.as_ref().and_then(|e| e.pem_receptor()).map(String::from);
                    pantalla.envio = Some(empezar_envio(ui.ctx(), ident, contenido, destino.clone(), emparejada, pantalla.proxy()));
                    nuevo_paso = Some(Paso::Enviando(destino.clone()));
                }
            }
        }
        Paso::Enviando(destino) => {
            // Si por alguna razón no hay envío, regresamos a componer.
            // `map_or` = si hay envío, dibújalo; si no, pide reintentar (que regresa a componer)
            match pantalla.envio.as_ref().map_or(AlTerminar::Reintentar, |e| enviando(ui, e)) {
                AlTerminar::Nada => {}
                // Otro envío al mismo equipo: se limpia lo que ya se mandó
                AlTerminar::OtraCosa => {
                    pantalla.borrador = Borrador::default();
                    nuevo_paso = Some(Paso::Componer(destino.clone()));
                }
                // Falló: regresamos con lo escrito intacto para intentar de nuevo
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
            pantalla.volver(); // Al soltar el destino se olvida su emparejamiento
        } else {
            pantalla.paso = p;
        }
    }
}

/// Lo que pidió la persona en el paso Componer.
enum Accion {
    Nada,
    Volver,                                // "Elegir otro equipo"
    Enviar(Contenido, std::sync::Arc<tsubakidrop::cripto::rsa_llaves::Identidad>), // "Cifrar y enviar"
}

/// Lanza el envío en otro hilo. El hilo pide redibujar con cada avance.
fn empezar_envio(
    ctx: &egui::Context,
    identidad: std::sync::Arc<tsubakidrop::cripto::rsa_llaves::Identidad>,
    contenido: Contenido,
    destino: Destino,
    emparejada: Option<String>,
    proxy: Option<String>,
) -> Envio {
    let ctx = ctx.clone(); // Copia barata del contexto para el hilo
    // El paquete se arma en la carpeta temporal del sistema y se borra al terminar de enviarlo
    let dir = envio::carpeta_paquetes();
    // El mismo proxy que usó el emparejamiento; `None` = directo al receptor
    match envio::red_actual(proxy.as_deref()) {
        Ok(red) => Envio::iniciar(red, identidad, contenido, destino, emparejada, dir, move || ctx.request_repaint()),
        Err(e) => Envio::fallido(destino, e.to_string()),
    }
}

/// Paso 2: qué se envía (izquierda) y a quién (tarjeta Destino, derecha).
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

    // Dos columnas de distinto ancho: lo que se envía ocupa más que la tarjeta del destino
    let ancho = ui.available_width();
    let derecha = (ancho * 0.34).clamp(260.0, 380.0); // Ni muy angosta ni muy ancha
    let izquierda = ancho - derecha - 24.0; // 24 de separación
    // `horizontal_top` = fila con todo alineado arriba (no al centro)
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

            // El botón solo se activa cuando hay algo que enviar y ya están las llaves
            // para firmar; si no, se dice qué falta
            let listo = listo_para_enviar(borrador, identidad);
            ui.horizontal(|ui| {
                if piezas::boton_principal(ui, "Cifrar y enviar", listo.is_ok()).clicked() {
                    // `if let Ok(..)` = solo si de verdad está listo (el botón ya lo garantiza)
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

/// Lo que hace falta para enviar: algo que mandar y nuestras llaves para firmarlo.
fn listo_para_enviar(
    borrador: &Borrador,
    identidad: &EstadoIdentidad,
) -> Result<(Contenido, std::sync::Arc<tsubakidrop::cripto::rsa_llaves::Identidad>), &'static str> {
    let contenido = borrador.contenido()?;
    match identidad {
        // `Arc::clone` = otra referencia a las MISMAS llaves, sin copiarlas
        EstadoIdentidad::Lista { identidad, .. } => Ok((contenido, std::sync::Arc::clone(identidad))),
        EstadoIdentidad::Cargando => Err("Preparando tus llaves…"),
        EstadoIdentidad::Error(_) => Err("No hay llaves para firmar; revisa la pestaña Llaves."),
    }
}

/// Lo que pidió la persona en la pantalla Enviando, ya terminado el envío.
enum AlTerminar {
    Nada,
    OtraCosa,   // "Enviar otra cosa" al mismo equipo
    Reintentar, // "Intentar de nuevo" después de un fallo
    OtroEquipo, // "Elegir otro equipo"
}

/// Paso 3: la flor que se llena, los pasos con su detalle y la barra de avance.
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
        // Izquierda: la flor y el porcentaje
        ui.vertical(|ui| {
            ui.set_width(240.0);
            ui.vertical_centered(|ui| {
                piezas::flor_avance(ui, 90.0, avance);
                ui.add_space(6.0);
                ui.label(tema::titulo(format!("{:.0} %", avance * 100.0), 30.0)); // `:.0` = sin decimales
            });
        });
        ui.add_space(24.0);
        // Derecha: la lista de pasos y la barra
        ui.vertical(|ui| {
            piezas::tarjeta(ui, |ui| {
                for (i, nombre) in envio::nombres_pasos().into_iter().enumerate() {
                    fila_paso(ui, nombre, estado_paso(e, i));
                }
                ui.add_space(8.0);
                ui.add(egui::ProgressBar::new(avance).fill(tema::ROJO).desired_height(8.0));
                // Cuántos bytes lleva el paso actual, si es de los que leen el contenido
                if let (Some((hechos, total)), None) = (e.bytes, &e.fin) {
                    let texto = format!("{} de {}", tamano_legible(hechos), tamano_legible(total));
                    ui.label(tema::mono(texto, 12.5).color(tema::TEXTO_SUAVE));
                }
            });
            ui.add_space(14.0);

            match &e.fin {
                None => {}
                Some(Ok(acuse)) => {
                    // Lo que revisó el receptor, tal como viene en su acuse firmado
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

/// En qué va cada paso de la lista.
#[derive(Clone, Copy, Debug, PartialEq)]
enum EstadoPaso {
    Hecho,
    Fallo,
    Actual,
    Pendiente,
}

/// Estado del paso número `i`, según los avisos que han llegado.
fn estado_paso(e: &Envio, i: usize) -> EstadoPaso {
    // `.get(i)` regresa `None` si todavía no llega el aviso de ese paso
    match e.pasos.get(i) {
        Some(ev) if ev.ok => EstadoPaso::Hecho,
        Some(_) => EstadoPaso::Fallo,
        // Es el siguiente y el envío sigue vivo: es el que se está haciendo
        None if i == e.pasos.len() && e.fin.is_none() => EstadoPaso::Actual,
        None => EstadoPaso::Pendiente,
    }
}

/// Una fila de la lista de pasos: un círculo de color (o la ruedita) y el nombre.
fn fila_paso(ui: &mut egui::Ui, nombre: &str, estado: EstadoPaso) {
    ui.horizontal(|ui| {
        if estado == EstadoPaso::Actual {
            ui.add(egui::Spinner::new().size(14.0).color(tema::ROSA));
        } else {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), Sense::hover());
            let c = rect.center();
            // `let _ =` porque pintar regresa un índice de la figura que no necesitamos
            let _ = match estado {
                EstadoPaso::Hecho => ui.painter().circle_filled(c, 6.0, tema::DORADO),
                EstadoPaso::Fallo => ui.painter().circle_filled(c, 6.0, tema::ROSA),
                // Pendiente: solo el contorno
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

/// Las dos pestañas "Texto" y "Archivo" dentro de una pastilla hundida.
/// La elegida va en rojo.
fn pestanas_tipo(ui: &mut egui::Ui, tipo: &mut Tipo) {
    Frame::new()
        .fill(tema::HUNDIDO)
        .stroke(Stroke::new(1.0, tema::BORDE_HUNDIDO))
        .corner_radius(CornerRadius::same(255))
        .inner_margin(Margin::same(4))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0; // Pestañas casi pegadas
                // Recorremos las dos opciones con su texto
                for (opcion, texto) in [(Tipo::Texto, "Texto"), (Tipo::Archivo, "Archivo")] {
                    let activa = *tipo == opcion; // `*tipo` = el valor al que apunta la referencia
                    let (relleno, color) =
                        if activa { (tema::ROJO, tema::TEXTO) } else { (egui::Color32::TRANSPARENT, tema::TEXTO_MEDIO) };
                    let boton = egui::Button::new(tema::fuerte(texto, 14.0).color(color))
                        .fill(relleno)
                        .stroke(Stroke::NONE)
                        .corner_radius(CornerRadius::same(255))
                        .min_size(egui::vec2(96.0, 30.0));
                    if ui.add(boton).on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                        *tipo = opcion; // Escribimos en la variable de afuera a través de la referencia
                    }
                }
            });
        });
}

/// Pestaña Texto: caja grande de varias líneas y cuántos caracteres lleva.
fn caja_texto(ui: &mut egui::Ui, borrador: &mut Borrador) {
    ui.add(
        egui::TextEdit::multiline(&mut borrador.texto)
            .hint_text("Escribe aquí tu mensaje…")
            .desired_rows(9) // Alto inicial, en renglones
            .desired_width(f32::INFINITY) // Todo el ancho de la columna
            .margin(egui::vec2(12.0, 10.0)),
    );
    // `chars().count()` cuenta letras, no bytes ("ñ" ocupa 2 bytes pero es 1 letra)
    let letras = borrador.texto.chars().count();
    let aviso = if letras == 1 { "1 carácter".to_string() } else { format!("{letras} caracteres") };
    ui.label(RichText::new(aviso).size(12.5).color(tema::TEXTO_SUAVE));
}

/// Pestaña Archivo: recuadro hundido con el archivo elegido o el botón para elegirlo.
fn caja_archivo(ui: &mut egui::Ui, borrador: &mut Borrador) {
    // Se decide aquí y se hace después del dibujo, porque dentro del Frame tenemos
    // prestado `borrador.archivo` para leerlo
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
                // Sin archivo: centrado, la flor, un texto y el botón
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
                // Con archivo: nombre, tamaño y carpeta, y los botones Cambiar y Quitar
                Some(a) => {
                    ui.horizontal(|ui| {
                        piezas::flor(ui, 16.0);
                        ui.vertical(|ui| {
                            ui.label(tema::fuerte(a.nombre(), 17.0).color(tema::TEXTO));
                            ui.label(tema::mono(tamano_legible(a.tamano), 13.0).color(tema::TEXTO_MEDIO));
                            // `parent` = la carpeta donde está; `display` la vuelve texto para mostrar
                            if let Some(carpeta) = a.ruta.parent() {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(carpeta.display().to_string()).size(12.5).color(tema::TEXTO_SUAVE),
                                    )
                                    .truncate(), // Si no cabe, se corta con "…"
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

/// Tarjeta de la derecha: a quién se envía y qué tan seguro es que sea él.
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
        ui.label(tema::mono(mac, 16.0).color(tema::TEXTO)); // Grande: La persona la compara a ojo
        ui.add_space(10.0);

        piezas::rotulo(ui, "Huella que anunció");
        match &destino.huella {
            // `.wrap()` deja que la huella baje de renglón si la tarjeta es angosta
            Some(h) => {
                ui.add(egui::Label::new(tema::mono(h, 13.0).color(tema::TEXTO)).wrap());
            }
            None => {
                ui.label(RichText::new("Se conocerá al conectar.").color(tema::TEXTO_SUAVE));
            }
        }
        ui.add_space(10.0);
        // Un solo chip, con lo que de verdad pasó: emparejado (código comprobado) o no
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

/// Paso 1: radar a la izquierda; lista y caja de IP a la derecha.
/// Regresa `Some(destino)` en el cuadro en que se eligió uno.
fn elegir(ui: &mut egui::Ui, pantalla: &mut PantallaEnviar, cercanos: &Cercanos) -> Option<Destino> {
    let mut elegido = None;
    // `columns(2, ..)` parte el ancho en dos columnas iguales; `col` es un arreglo con sus dos Ui
    ui.columns(2, |col| {
        // `vertical_centered` pone el radar a la mitad de su columna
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

        // Si no se pudo abrir el puerto, se explica en lugar de mostrar una lista vacía para siempre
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
                    .hint_text("192.168.100.20") // Texto gris de ejemplo mientras está vacía
                    .desired_width(230.0)
                    .margin(egui::vec2(10.0, 8.0)),
            );
            // Se conecta con el botón o con Enter dentro de la caja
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
    // Si se eligió de la lista o del radar, el texto de la IP ya no aplica
    if elegido.is_some() {
        pantalla.error_ip = None;
    }
    elegido
}

/// Una fila de la lista de equipos. Regresa `true` si le dieron clic a "Elegir".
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

/// El radar: aros y rayos tenues, "Tu equipo" en el centro y una flor por equipo.
/// Regresa `Some(destino)` si le dieron clic a una flor.
fn radar(ui: &mut egui::Ui, cercanos: &Cercanos) -> Option<Destino> {
    // Cuadrado del ancho de la columna, sin pasar de 440 puntos
    let lado = ui.available_width().min(460.0);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(lado, lado), Sense::hover());
    let centro = rect.center();
    let r = lado / 2.0 - 4.0; // Radio del aro exterior (4 puntos de margen para su grosor)
    let pintor = ui.painter();
    let tenue = Stroke::new(1.0, tema::REJILLA);

    // 24 rayos desde el centro hasta la orilla
    for i in 0..24 {
        let a = i as f32 * std::f32::consts::TAU / 24.0;
        pintor.line_segment([centro, centro + egui::vec2(a.cos(), a.sin()) * r], tenue);
    }
    // Aros concéntricos: los de adentro tenues, uno rosado alrededor de "Tu equipo"
    for f in [0.55, 0.78] {
        pintor.circle_stroke(centro, r * f, tenue);
    }
    pintor.circle_stroke(centro, r * 0.3, Stroke::new(1.0, tema::ROJO_OSCURO));
    pintor.circle_stroke(centro, r, Stroke::new(2.0, tema::ROSA)); // Aro exterior

    // "Tu equipo": círculo dorado con el centro más oscuro
    pintor.circle_filled(centro, 12.0, tema::DORADO_CLARO);
    pintor.circle_filled(centro, 6.0, egui::Color32::from_rgb(0x9b, 0x7b, 0x3a));
    let fuente_rotulo = egui::FontId::new(12.0, egui::FontFamily::Name(tema::FAMILIA_FUERTE.into()));
    pintor.text(centro + egui::vec2(0.0, 18.0), egui::Align2::CENTER_TOP, "Tu equipo", fuente_rotulo.clone(), tema::TEXTO_MEDIO);

    // Una flor por equipo, en el lugar fijo que le toca según su huella
    let mut elegido = None;
    for v in &cercanos.lista {
        let (angulo, distancia) = cercanos::posicion_en_radar(&v.anuncio.huella);
        let p = centro + egui::vec2(angulo.cos(), angulo.sin()) * r * distancia;
        // Zona de clic alrededor de la flor; el id distingue a cada equipo por IP y puerto
        let zona = egui::Rect::from_center_size(p, egui::vec2(36.0, 36.0));
        let resp = ui
            .interact(zona, ui.scope_id().with((v.ip, v.anuncio.puerto)), Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        // La flor crece un poco al pasar el mouse
        let tam = if resp.hovered() { 17.0 } else { 14.0 };
        piezas::pintar_flor(ui.painter(), p, tam);
        ui.painter().text(p + egui::vec2(0.0, tam + 4.0), egui::Align2::CENTER_TOP, &v.anuncio.nombre, fuente_rotulo.clone(), tema::TEXTO);
        if resp.clicked() {
            elegido = Some(Destino::desde_vecino(v));
        }
    }
    elegido
}



/// Los primeros 4 grupos de la huella, para las filas de la lista (la completa no cabe).
pub fn huella_corta(huella: &str) -> String {
    // `take(4)` se queda con los primeros 4 grupos; `join` los vuelve a unir con espacios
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
        assert_eq!(d.puerto, 9000); // El puerto que anunció, no el de fábrica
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

    // ---- Paso "Qué quieres enviar" ----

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
        // Se manda exactamente lo escrito, sin recortar espacios
        assert!(matches!(b.contenido(), Ok(Contenido::Texto(t)) if t == "  hola, Harim 
"));
    }

    #[test]
    fn en_archivo_sin_elegir_no_se_puede_enviar_aunque_haya_texto() {
        // El texto escrito antes no cuenta: lo que se envía depende de la pestaña elegida
        let b = Borrador { tipo: Tipo::Archivo, texto: "hola".into(), ..Default::default() };
        assert!(b.contenido().is_err());
    }

    /// Archivo temporal con `bytes` de contenido; regresa su ruta.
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
        assert!(ArchivoElegido::leer(std::env::temp_dir()).is_err()); // Carpeta
        let falta = std::env::temp_dir().join(format!("no-existe-{}", uuid::Uuid::new_v4()));
        assert!(ArchivoElegido::leer(falta).is_err());
    }

    #[test]
    fn un_archivo_de_mas_de_4_gib_no_se_acepta() {
        assert!(revisar_tamano(MAX_CONTENIDO).is_ok()); // Justo el máximo sí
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
        e.fin = None; // Lo hacemos pasar por uno que sigue trabajando
        e.pasos.push(Evento::ok("1 Llave del receptor", ""));
        assert_eq!(estado_paso(&e, 0), EstadoPaso::Hecho);
        assert_eq!(estado_paso(&e, 1), EstadoPaso::Actual); // El siguiente es el que corre
        assert_eq!(estado_paso(&e, 2), EstadoPaso::Pendiente);
        // Falla el segundo y termina: ya no hay ninguno "actual"
        e.pasos.push(Evento::fallo("2 Captura", "no existe"));
        e.fin = Some(Err("no existe".into()));
        assert_eq!(estado_paso(&e, 1), EstadoPaso::Fallo);
        assert_eq!(estado_paso(&e, 2), EstadoPaso::Pendiente);
    }

    #[test]
    // Solo al quedar emparejado se pasa a componer; mientras tanto (o si falla) se queda en Emparejar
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
        assert!(p.mac.is_none()); // Sin destino no se busca nada
        p.ip_texto = "10.0.0.5".into();
        p.conectar_por_ip();
        p.revisar_mac(&ventana);
        assert_eq!(p.mac.as_ref().map(|m| m.ip), Some(Ipv4Addr::new(10, 0, 0, 5)));
        // Si el destino cambia, se busca la del nuevo y no se queda la anterior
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
        p.volver(); // Cambiar de equipo no borra el proxy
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
        assert!(!p.enviando()); // Sin envío
        let d = Destino { nombre: "PC".into(), ip: Ipv4Addr::LOCALHOST, puerto: 7878, huella: None };
        let mut e = Envio::fallido(d, String::new());
        e.fin = None; // Como uno que sigue trabajando
        p.envio = Some(e);
        assert!(p.enviando());
        p.envio.as_mut().unwrap().fin = Some(Err("listo".into()));
        assert!(!p.enviando()); // Ya terminó: se puede cerrar sin perder nada
    }
}
