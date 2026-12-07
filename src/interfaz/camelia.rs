//! La camelia de la pantalla Recibir: siete pétalos, uno por paso (A, B y 9 a 13), y los
//! anillos del escudo del modo defensa. Todo se dibuja a mano con el Painter de egui.
//!
//! Las animaciones no guardan cuadros: guardan cuándo empezó cada cambio, y en cada cuadro
//! se calcula cómo debe verse según el tiempo que ha pasado desde entonces.

// Quitar al conectar la pantalla Recibir (commit 3): hasta entonces nadie usa este módulo
#![allow(dead_code)]

use super::tema; // Los colores del proyecto
use eframe::egui::{self, vec2, Color32, Pos2, Shape, Stroke, Vec2};
use std::f32::consts::TAU; // TAU = 2π, una vuelta completa en radianes

/// Medida del dibujo original: todo se escala a partir de un cuadro de 520 × 520.
const LADO_BASE: f32 = 520.0;

/// Cuánto tarda un pétalo en pasar de un color a otro.
const FUNDIDO: f64 = 0.5;

/// Cuánto tarda la flor en caer cuando un paso falla.
const CAIDA: f64 = 1.4;

/// Café del pétalo marchito y naranja de su orilla (no están en el tema).
const MARCHITO: Color32 = Color32::from_rgb(0x5e, 0x3b, 0x24);
const NARANJA: Color32 = Color32::from_rgb(0xf0, 0xa0, 0x4b);

/// Dorado oscuro del centro de la flor.
const DORADO_OSCURO: Color32 = Color32::from_rgb(0xb5, 0x85, 0x2a);

/// Cómo se ve un pétalo.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Petalo {
    Lleno, // Su paso pasó (o la flor está en reposo)
    Vacio, // Su paso todavía no corre
    EnCurso, // Su paso está corriendo: late
    Marchito, // Su paso falló
    Dormido, // Su paso no corre porque el modo defensa está apagado (A y B)
}

/// Los tres anillos del escudo: radio, grosor, largo de la raya, hueco, vuelta al cerrarse y duración.
// Del más interno al más externo. Los grados positivos giran a favor del reloj
const ANILLOS: [(f32, f32, f32, f32, f32, f64); 3] = [
    (192.0, 7.0, 2.5, 9.0, 540.0, 1.1),
    (212.0, 2.0, 46.0, 10.0, -480.0, 1.35),
    (232.0, 12.0, 1.5, 6.5, 360.0, 1.6),
];

/// Cuándo se trabó el último anillo, contado desde que se encendió el modo (el exterior tarda 1.6 s y arranca 0.1 s después).
const TRABADO: f64 = 1.7;

/// Estado de la flor y del escudo.
pub struct Camelia {
    petalos: [(Petalo, f64); 7], // Cómo se ve cada pétalo y desde cuándo (para el fundido)
    caida: Option<f64>, // Cuándo empezó a caer la flor; None si está en su lugar
    escudo: (bool, f64), // Si el escudo está cerrado y desde cuándo (para la animación)
}

impl Camelia {
    /// Flor completa con el escudo cerrado y sin animaciones pendientes.
    pub fn nueva() -> Self {
        // -100.0: los cambios "ya pasaron hace mucho", así que todo se ve en su estado final
        Self { petalos: [(Petalo::Lleno, -100.0); 7], caida: None, escudo: (true, -100.0) }
    }

    /// Cambia un pétalo (0 = A, 1 = B, 2 = 9, … 6 = 13). Si ya estaba así, no reinicia el fundido.
    pub fn petalo(&mut self, indice: usize, estado: Petalo, ahora: f64) {
        if let Some(p) = self.petalos.get_mut(indice) {
            if p.0 != estado {
                *p = (estado, ahora);
            }
        }
    }

    /// Cómo se ve un pétalo ahora mismo.
    pub fn estado(&self, indice: usize) -> Option<Petalo> {
        self.petalos.get(indice).map(|p| p.0)
    }

    /// La flor cae entera y se desvanece: un paso falló.
    pub fn caer(&mut self, ahora: f64) {
        self.caida = Some(ahora);
    }

    /// La flor vuelve a su lugar, para el siguiente envío.
    pub fn levantar(&mut self) {
        self.caida = None;
    }

    /// Cierra o abre el escudo. Si ya estaba así, no repite la animación.
    pub fn escudo(&mut self, cerrado: bool, ahora: f64) {
        if self.escudo.0 != cerrado {
            self.escudo = (cerrado, ahora);
        }
    }

    /// Dibuja la flor en un cuadro de `lado` × `lado`. Regresa true si algo se está moviendo,
    /// para que la pantalla pida el siguiente cuadro.
    pub fn dibujar(&self, ui: &mut egui::Ui, lado: f32) -> bool {
        let (rect, _) = ui.allocate_exact_size(vec2(lado, lado), egui::Sense::hover());
        let pintor = ui.painter_at(rect); // Un pintor que no dibuja fuera de este cuadro
        let ahora = ui.input(|i| i.time); // Segundos desde que se abrió la app
        let escala = lado / LADO_BASE;
        let mut centro = rect.center();

        // El golpecito del escudo al trabarse: la flor tiembla 3 px
        let (cerrado, desde) = self.escudo;
        let t_escudo = ahora - desde;
        if cerrado {
            centro += golpe(t_escudo - TRABADO) * escala;
        }

        // Fondo: el círculo grabado y sus rayos
        pintor.circle_stroke(centro, 250.0 * escala, Stroke::new(1.0, tema::BORDE));
        for k in 0..36 {
            let a = k as f32 * TAU / 36.0;
            let dir = vec2(a.cos(), a.sin());
            pintor.line_segment([centro + dir * 150.0 * escala, centro + dir * 250.0 * escala], Stroke::new(1.0, tema::BORDE));
        }

        let escudo_moviendo = self.dibujar_escudo(&pintor, centro, escala, t_escudo);
        let flor_moviendo = self.dibujar_flor(&pintor, centro, escala, ahora);
        escudo_moviendo || flor_moviendo
    }

    // Los tres anillos, los pernos y la onda. Regresa true si la animación sigue
    fn dibujar_escudo(&self, pintor: &egui::Painter, centro: Pos2, escala: f32, t: f64) -> bool {
        let (cerrado, _) = self.escudo;
        for (i, &(radio, grosor, raya, hueco, vuelta, dur)) in ANILLOS.iter().enumerate() {
            // Cada anillo arranca un poco después que el anterior
            let retraso = [0.0, 0.05, 0.1][i];
            let (giro, rojo) = if cerrado { giro_al_cerrar(t - retraso, vuelta, dur) } else { giro_al_abrir(t - retraso * 1.2) };
            let color = mezcla(tema::REJILLA, tema::ROJO, rojo);
            pintor.extend(anillo_rayado(centro, radio * escala, giro, Stroke::new(grosor * escala, color), raya * escala, hueco * escala));
        }

        // Los cuatro pernos entran en diagonal cuando se traba el último anillo
        let entrada = if cerrado { suave(progreso(t - TRABADO, 0.3)) } else { 1.0 - progreso(t, 0.3) };
        if entrada > 0.0 {
            for k in 0..4 {
                let a = (45.0 + 90.0 * k as f32).to_radians() - TAU / 4.0; // 45°, 135°… medidos desde arriba
                let dir = vec2(a.cos(), a.sin());
                let distancia = (251.0 + 18.0 * (1.0 - entrada)) * escala;
                let perno = centro + dir * distancia;
                let color = con_alfa(tema::ROJO, entrada);
                pintor.line_segment([perno - dir * 8.0 * escala, perno + dir * 8.0 * escala], Stroke::new(8.0 * escala, color));
            }
        }

        // La onda roja que sale al trabarse
        if cerrado {
            let p = progreso(t - TRABADO - 0.02, 0.9);
            if p > 0.0 && p < 1.0 {
                let radio = 232.0 * escala * (1.0 + 0.28 * sale(p));
                pintor.circle_stroke(centro, radio, Stroke::new(3.0 * escala, con_alfa(tema::ROJO, 0.9 * (1.0 - p))));
            }
        }
        t < 2.8 // Después de 2.8 s ya no se mueve nada del escudo
    }

    // Los siete pétalos y el centro, con la caída si hay. Regresa true si algo se mueve
    fn dibujar_flor(&self, pintor: &egui::Painter, centro: Pos2, escala: f32, ahora: f64) -> bool {
        // La caída: un saltito hacia arriba y luego cae girando mientras se desvanece
        let (desplazo, giro_caida, alfa) = match self.caida {
            Some(desde) => {
                let p = progreso(ahora - desde, CAIDA);
                let salto = if p < 0.15 { -6.0 * (p / 0.15) } else { -6.0 + 306.0 * entra((p - 0.15) / 0.85) };
                (vec2(0.0, salto * escala), -28.0_f32.to_radians() * entra(p), 1.0 - entra(p))
            }
            None => (Vec2::ZERO, 0.0, 1.0),
        };
        if alfa <= 0.0 {
            return false; // Ya cayó: no hay nada que dibujar
        }
        let mueve = |p: Pos2| girar(p, centro, giro_caida) + desplazo; // Aplica la caída a cada punto

        let mut moviendo = self.caida.is_some_and(|desde| ahora - desde < CAIDA);
        for (i, &(estado, desde)) in self.petalos.iter().enumerate() {
            let t = ahora - desde;
            let angulo = i as f32 * TAU / 7.0;
            let contorno: Vec<Pos2> = contorno_petalo(centro, angulo, escala).into_iter().map(mueve).collect();
            let (relleno, orilla) = colores_petalo(estado, t, ahora);
            let relleno = con_alfa(relleno, alfa);
            let orilla = con_alfa(orilla, alfa);
            if estado == Petalo::Dormido {
                // Dormido: sin relleno de color y con la orilla punteada
                pintor.add(Shape::convex_polygon(contorno.clone(), relleno, Stroke::NONE));
                let mut cerrada = contorno.clone();
                cerrada.push(contorno[0]);
                pintor.extend(Shape::dashed_line(&cerrada, Stroke::new(1.4 * escala, orilla), 4.0 * escala, 5.0 * escala));
            } else {
                pintor.add(Shape::convex_polygon(contorno, relleno, Stroke::new(1.4 * escala, orilla)));
                if estado == Petalo::Lleno || estado == Petalo::Marchito {
                    // La vena: una línea del centro hacia la punta
                    let base = petalo_en(centro, angulo, escala, vec2(0.0, -14.0));
                    let punta = petalo_en(centro, angulo, escala, vec2(0.0, -120.0));
                    let vena = if estado == Petalo::Lleno { tema::ROJO_OSCURO } else { NARANJA };
                    pintor.line_segment([mueve(base), mueve(punta)], Stroke::new(2.0 * escala, con_alfa(vena, alfa * 0.8)));
                }
            }
            moviendo |= t < FUNDIDO || estado == Petalo::EnCurso; // EnCurso late sin parar
        }

        // El centro dorado con su anillo de estambres
        pintor.circle_filled(mueve(centro), 34.0 * escala, con_alfa(tema::DORADO, alfa));
        for k in 0..12 {
            let a = k as f32 * TAU / 12.0;
            pintor.circle_filled(mueve(centro + vec2(a.cos(), a.sin()) * 22.0 * escala), 4.0 * escala, con_alfa(tema::DORADO_CLARO, alfa));
        }
        pintor.circle_filled(mueve(centro), 11.0 * escala, con_alfa(DORADO_OSCURO, alfa));
        moviendo
    }
}

// ---------- Geometría ----------

/// Contorno de un pétalo: una gota con la base cerca del centro y la punta hacia afuera.
// Se muestrean dos curvas de Bézier (la orilla izquierda y la derecha) y se juntan
pub fn contorno_petalo(centro: Pos2, angulo: f32, escala: f32) -> Vec<Pos2> {
    // Puntos de control del dibujo original, con la base en (0, 0) y la punta en (0, -194)
    let izquierda = [vec2(0.0, 0.0), vec2(-90.0, -32.0), vec2(-98.0, -164.0), vec2(0.0, -194.0)];
    let derecha = [vec2(0.0, -194.0), vec2(98.0, -164.0), vec2(90.0, -32.0), vec2(0.0, 0.0)];
    let mut puntos = Vec::new();
    for curva in [izquierda, derecha] {
        for k in 0..16 {
            // 16 puntos por curva; el último de cada una lo pone la siguiente
            let p = bezier(curva, k as f32 / 16.0);
            puntos.push(petalo_en(centro, angulo, escala, p));
        }
    }
    puntos
}

/// Lleva un punto del dibujo del pétalo a la pantalla: lo achica a 0.85, lo corre para el
/// efecto de molinete y lo gira `angulo` alrededor del centro de la flor.
fn petalo_en(centro: Pos2, angulo: f32, escala: f32, p: Vec2) -> Pos2 {
    let local = (p * 0.85 + vec2(8.0, -6.0)) * escala;
    girar(centro + local, centro, angulo)
}

/// Un punto de una curva de Bézier cúbica en `t` (0 = inicio, 1 = fin).
fn bezier(c: [Vec2; 4], t: f32) -> Vec2 {
    let u = 1.0 - t;
    c[0] * u * u * u + c[1] * 3.0 * u * u * t + c[2] * 3.0 * u * t * t + c[3] * t * t * t
}

/// Gira el punto `p` alrededor de `centro` (positivo = a favor del reloj, porque en pantalla la y baja).
pub fn girar(p: Pos2, centro: Pos2, angulo: f32) -> Pos2 {
    let d = p - centro;
    let (s, c) = angulo.sin_cos();
    centro + vec2(d.x * c - d.y * s, d.x * s + d.y * c)
}

/// Un anillo rayado girado `giro` grados: se recorre el círculo empezando en ese ángulo.
fn anillo_rayado(centro: Pos2, radio: f32, giro: f32, trazo: Stroke, raya: f32, hueco: f32) -> Vec<Shape> {
    let inicio = giro.to_radians();
    let puntos: Vec<Pos2> = (0..=180).map(|k| centro + Vec2::angled(inicio + k as f32 * TAU / 180.0) * radio).collect();
    Shape::dashed_line(&puntos, trazo, raya, hueco)
}

// ---------- Tiempo y curvas de animación ----------

/// Cuánto va de una animación de `duracion` segundos, de 0 a 1, después de `t` segundos.
pub fn progreso(t: f64, duracion: f64) -> f32 {
    (t / duracion).clamp(0.0, 1.0) as f32
}

/// Arranca rápido y frena al final.
fn sale(p: f32) -> f32 {
    1.0 - (1.0 - p).powi(3)
}

/// Arranca lento y acelera: para caer.
fn entra(p: f32) -> f32 {
    p * p * p
}

/// Arranca y frena suave, con un pequeño rebote al final: para los pernos.
fn suave(p: f32) -> f32 {
    let x = p - 1.0;
    1.0 + 2.7 * x * x * x + 1.7 * x * x
}

/// Giro de un anillo al cerrar el escudo: se pasa un poco, rebota y se traba. También dice cuánto rojo lleva (0 a 1).
pub fn giro_al_cerrar(t: f64, vuelta: f32, duracion: f64) -> (f32, f32) {
    let p = progreso(t, duracion);
    let fraccion = if p < 0.78 {
        1.03 * sale(p / 0.78) // Gira y se pasa un 3 %
    } else if p < 0.86 {
        1.03 - 0.04 * (p - 0.78) / 0.08 // Rebota hacia atrás
    } else if p < 0.93 {
        0.99 + 0.015 * (p - 0.86) / 0.07 // Se acomoda
    } else {
        1.005 - 0.005 * (p - 0.93) / 0.07 // Se traba
    };
    let rojo = ((p - 0.74) / 0.06).clamp(0.0, 1.0); // Se pone rojo justo al trabarse
    (vuelta * fraccion, rojo)
}

/// Giro de un anillo al abrir el escudo: se destraba hacia atrás y gira 120° mientras pierde el rojo.
pub fn giro_al_abrir(t: f64) -> (f32, f32) {
    let p = progreso(t, 0.8);
    let giro = if p < 0.25 { -12.0 * p / 0.25 } else { -12.0 + 132.0 * sale((p - 0.25) / 0.75) };
    (giro, 1.0 - p)
}

/// El temblor de la flor cuando se traba el escudo: 3 px que se apagan en un cuarto de segundo.
fn golpe(t: f64) -> Vec2 {
    if !(0.02..0.28).contains(&t) {
        return Vec2::ZERO;
    }
    let p = ((t - 0.02) / 0.26) as f32;
    vec2(3.0 * (1.0 - p) * (p * 25.0).sin(), -2.0 * (1.0 - p) * (p * 19.0).cos())
}

// ---------- Colores ----------

/// Relleno y orilla de un pétalo, con el fundido desde el color de "vacío".
fn colores_petalo(estado: Petalo, t: f64, ahora: f64) -> (Color32, Color32) {
    let fundido = progreso(t, FUNDIDO);
    match estado {
        Petalo::Lleno => (mezcla(tema::TARJETA, tema::ROJO, fundido), mezcla(tema::REJILLA, tema::ROSA, fundido)),
        Petalo::Vacio | Petalo::Dormido => (tema::TARJETA, tema::REJILLA),
        Petalo::EnCurso => {
            // Late: va y viene entre vacío y rojo oscuro cada 1.4 s
            let latido = 0.5 - 0.5 * ((ahora * TAU as f64 / 1.4).cos() as f32);
            (mezcla(tema::TARJETA, tema::ROJO_OSCURO, latido), mezcla(tema::REJILLA, tema::ROSA, latido))
        }
        Petalo::Marchito => (mezcla(tema::TARJETA, MARCHITO, fundido), mezcla(tema::REJILLA, NARANJA, fundido)),
    }
}

/// Mezcla dos colores: `t` = 0 da `a`, `t` = 1 da `b`.
pub fn mezcla(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let canal = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(canal(a.r(), b.r()), canal(a.g(), b.g()), canal(a.b(), b.b()))
}

/// El mismo color con transparencia (`alfa` de 0 a 1).
fn con_alfa(c: Color32, alfa: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), (alfa.clamp(0.0, 1.0) * 255.0).round() as u8)
}

#[cfg(test)] // Las pruebas solo se compilan al correr cargo test
#[path = "../pruebas/interfaz_camelia.rs"] // Viven en src/pruebas, como las demás
mod pruebas;
