// [Tsubaki-64JDRU]

use super::tema;
use eframe::egui::{self, vec2, Color32, Pos2, Shape, Stroke, Vec2};
use std::f32::consts::{PI, TAU};

// [Tsubaki-4H94TH]
const LADO_BASE: f32 = 520.0;

// [Tsubaki-ENR5XE]
const FUNDIDO: f64 = 0.5;

// [Tsubaki-HK9AJA]
const CAIDA: f64 = 1.4;

// [Tsubaki-8SB69P]
const DORMIR: f64 = 0.9;

// [Tsubaki-7ZKUYZ]
const MARCHITO: Color32 = Color32::from_rgb(0x5e, 0x3b, 0x24);
// [Tsubaki-4KL867]
pub const NARANJA: Color32 = Color32::from_rgb(0xf0, 0xa0, 0x4b);

// [Tsubaki-W3HFTH]
const DORADO_OSCURO: Color32 = Color32::from_rgb(0xb5, 0x85, 0x2a);

// [Tsubaki-YH8H4W]
const ESTAMBRE_DORMIDO: Color32 = Color32::from_rgb(0x8a, 0x6a, 0x2c);

// [Tsubaki-Z22QH6]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Petalo {
    Lleno,
    Vacio,
    EnCurso,
    Marchito,
    Dormido,
}

// [Tsubaki-5YXEJ7]
const ANILLOS: [(f32, f32, f32, f32, f32, f64); 3] = [
    (192.0, 7.0, 2.5, 9.0, 540.0, 1.1),
    (212.0, 2.0, 46.0, 10.0, -480.0, 1.35),
    (232.0, 12.0, 1.5, 6.5, 360.0, 1.6),
];

// [Tsubaki-2KNBZ8]
const TRABADO: f64 = 1.7;

// [Tsubaki-MHGZNG]
const DESPERTAR: f64 = 1.2;

// [Tsubaki-7DAXMD]
const CORONA: Color32 = Color32::from_rgb(0x6e, 0x16, 0x26);

// [Tsubaki-YTV9UD]
const SOMBRA: Color32 = Color32::from_rgb(0x05, 0x10, 0x0b);

// [Tsubaki-SJCTMD]
const POLEN: usize = 34;

// [Tsubaki-5MSKFP]
pub struct Camelia {
    petalos: [(Petalo, f64); 7],
    caida: Option<f64>,
    escudo: (bool, f64),
    senal: (bool, f64),
}

impl Camelia {
    // [Tsubaki-DFPLVE]
    pub fn nueva() -> Self {
        Self { petalos: [(Petalo::Lleno, -100.0); 7], caida: None, escudo: (true, -100.0), senal: (false, -100.0) }
    }

    // [Tsubaki-JZWCYT]
    pub fn senal(&mut self, encendida: bool, ahora: f64) {
        if self.senal.0 != encendida {
            self.senal = (encendida, ahora);
        }
    }

    // [Tsubaki-Q876WQ]
    pub fn petalo(&mut self, indice: usize, estado: Petalo, ahora: f64) {
        if let Some(p) = self.petalos.get_mut(indice) {
            if p.0 != estado {
                *p = (estado, ahora);
            }
        }
    }

    // [Tsubaki-QW4KJL]
    #[cfg(test)]
    pub fn estado(&self, indice: usize) -> Option<Petalo> {
        self.petalos.get(indice).map(|p| p.0)
    }

    // [Tsubaki-MMMBCY]
    pub fn caer(&mut self, ahora: f64) {
        self.caida = Some(ahora);
    }

    // [Tsubaki-ZBJXQG]
    pub fn levantar(&mut self) {
        self.caida = None;
    }

    // [Tsubaki-NSQS5U]
    pub fn escudo(&mut self, cerrado: bool, ahora: f64) {
        if self.escudo.0 != cerrado {
            self.escudo = (cerrado, ahora);
        }
    }

    // [Tsubaki-YU7ZUG]
    pub fn dibujar(&self, ui: &mut egui::Ui, lado: f32) -> bool {
        let (rect, _) = ui.allocate_exact_size(vec2(lado, lado), egui::Sense::hover());
        let pintor = ui.painter_at(rect);
        let ahora = ui.input(|i| i.time);
        let escala = lado / LADO_BASE;
        let mut centro = rect.center();

        let (cerrado, desde) = self.escudo;
        let t_escudo = ahora - desde;
        if cerrado {
            centro += golpe(t_escudo - TRABADO) * escala;
        }

        pintor.circle_stroke(centro, 250.0 * escala, Stroke::new(1.0, tema::BORDE));
        for k in 0..36 {
            let a = k as f32 * TAU / 36.0;
            let dir = vec2(a.cos(), a.sin());
            pintor.line_segment([centro + dir * 150.0 * escala, centro + dir * 250.0 * escala], Stroke::new(1.0, tema::BORDE));
        }

        let fondo_moviendo = self.dibujar_vida(&pintor, centro, escala, ahora, false);
        let escudo_moviendo = self.dibujar_escudo(&pintor, centro, escala, t_escudo);
        let flor_moviendo = self.dibujar_flor(&pintor, centro, escala, ahora);
        let frente_moviendo = self.dibujar_vida(&pintor, centro, escala, ahora, true);
        fondo_moviendo || escudo_moviendo || flor_moviendo || frente_moviendo
    }

    // [Tsubaki-Y2BCTT]
    fn dibujar_vida(&self, pintor: &egui::Painter, centro: Pos2, escala: f32, ahora: f64, cerca: bool) -> bool {
        let (encendida, desde) = self.senal;
        let t = ahora - desde;
        let v = vida(encendida, t);
        let respiro = 0.5 - 0.5 * (ahora * TAU as f64 / 4.0).cos() as f32;

        if !cerca {
            for r in 0..7 {
                let radio = (70.0 + r as f32 * 22.0) * (0.9 + 0.1 * v) * escala;
                let alfa = 0.05 * v * (1.0 - r as f32 / 7.0) * (0.7 + 0.3 * respiro);
                pintor.circle_filled(centro, radio, con_alfa(tema::DORADO, alfa));
            }
        }

        let flujo = if encendida { progreso(t - 0.6, 0.8) } else { 1.0 - progreso(t, 1.0) };
        if flujo > 0.0 {
            let frenado = t.min(1.0) - t.min(1.0).powi(2) / 2.0;
            let reloj = if encendida { ahora } else { desde + frenado };
            for i in 0..POLEN {
                let azar = ((i * 7919) % 100) as f32 / 100.0;
                if (azar > 0.5) != cerca {
                    continue;
                }
                let velocidad = 0.07 + 0.11 * azar as f64;
                let avance = ((reloj * velocidad + (i as f64 * 0.618)).rem_euclid(1.0)) as f32;
                let giro = (if i % 2 == 0 { -1.0 } else { 1.0 }) * (0.6 + 0.8 * azar);
                let angulo = i as f32 * TAU * 0.381_966 + giro * avance * 1.6;
                let punto = centro + Vec2::angled(angulo) * (36.0 + 214.0 * avance) * escala;
                let tamano = (1.0 + 2.8 * azar) * escala;
                let alfa = flujo * (avance * std::f32::consts::PI).sin() * if cerca { 0.9 } else { 0.45 };
                if cerca {
                    pintor.circle_filled(punto, tamano * 2.6, con_alfa(tema::DORADO, alfa * 0.22));
                }
                pintor.circle_filled(punto, if cerca { tamano } else { tamano * 0.7 }, con_alfa(tema::DORADO_CLARO, alfa));
            }
        }

        if cerca {
            if encendida {
                let p = progreso(t, 0.9);
                if p < 1.0 {
                    pintor.circle_stroke(centro, (34.0 + 200.0 * sale(p)) * escala, Stroke::new(2.0 * escala, con_alfa(tema::DORADO_CLARO, 0.6 * (1.0 - p))));
                }
            } else {
                let p = progreso(t - 0.4, 0.7);
                if p > 0.0 && p < 1.0 {
                    pintor.circle_stroke(centro, (190.0 * (1.0 - sale(p)) + 12.0) * escala, Stroke::new(2.0 * escala, con_alfa(tema::DORADO, 0.7 * (1.0 - p))));
                }
            }
        }
        encendida || t < 1.7
    }

    // [Tsubaki-BTK5VY]
    fn dibujar_escudo(&self, pintor: &egui::Painter, centro: Pos2, escala: f32, t: f64) -> bool {
        let (cerrado, _) = self.escudo;
        for (i, &(radio, grosor, raya, hueco, vuelta, dur)) in ANILLOS.iter().enumerate() {
            let retraso = [0.0, 0.05, 0.1][i];
            let (giro, rojo) = if cerrado { giro_al_cerrar(t - retraso, vuelta, dur) } else { giro_al_abrir(t - retraso * 1.2) };
            let color = mezcla(tema::REJILLA, tema::ROJO, rojo);
            pintor.extend(anillo_rayado(centro, radio * escala, giro, Stroke::new(grosor * escala, color), raya * escala, hueco * escala));
        }

        let entrada = if cerrado { suave(progreso(t - TRABADO, 0.3)) } else { 1.0 - progreso(t, 0.3) };
        if entrada > 0.0 {
            for k in 0..4 {
                let a = (45.0 + 90.0 * k as f32).to_radians() - TAU / 4.0;
                let dir = vec2(a.cos(), a.sin());
                let distancia = (251.0 + 18.0 * (1.0 - entrada)) * escala;
                let perno = centro + dir * distancia;
                let color = con_alfa(tema::ROJO, entrada);
                pintor.line_segment([perno - dir * 8.0 * escala, perno + dir * 8.0 * escala], Stroke::new(8.0 * escala, color));
            }
        }

        if cerrado {
            let p = progreso(t - TRABADO - 0.02, 0.9);
            if p > 0.0 && p < 1.0 {
                let radio = 232.0 * escala * (1.0 + 0.28 * sale(p));
                pintor.circle_stroke(centro, radio, Stroke::new(3.0 * escala, con_alfa(tema::ROJO, 0.9 * (1.0 - p))));
            }
        }
        t < 2.8
    }

    // [Tsubaki-954FF7]
    fn dibujar_flor(&self, pintor: &egui::Painter, centro: Pos2, escala: f32, ahora: f64) -> bool {
        let (desplazo, giro_caida, alfa) = match self.caida {
            Some(desde) => {
                let p = progreso(ahora - desde, CAIDA);
                let salto = if p < 0.15 { -6.0 * (p / 0.15) } else { -6.0 + 306.0 * entra((p - 0.15) / 0.85) };
                (vec2(0.0, salto * escala), -28.0_f32.to_radians() * entra(p), 1.0 - entra(p))
            }
            None => (Vec2::ZERO, 0.0, 1.0),
        };
        if alfa <= 0.0 {
            return false;
        }
        let mueve = |p: Pos2| girar(p, centro, giro_caida) + desplazo;

        let (encendida, desde_senal) = self.senal;
        let t_senal = ahora - desde_senal;
        let v = vida(encendida, t_senal);
        let respiro = 0.5 - 0.5 * (ahora * TAU as f64 / 4.0).cos() as f32;

        let lento = (ahora * TAU as f64 / 90.0) as f32;
        for i in 0..7 {
            let orden = (if encendida { i } else { 6 - i }) as f64;
            let p = if encendida { progreso(t_senal - 0.15 - orden * 0.09, 0.7) } else { 1.0 - progreso(t_senal - orden * 0.07, 0.55) };
            if p <= 0.0 {
                continue;
            }
            let abre = if encendida { suave(p) } else { sale(p) };
            let vuelta = (1.0 - abre) * if encendida { -0.45 } else { 0.35 };
            let angulo = i as f32 * TAU / 7.0 + TAU / 14.0 + lento + vuelta;
            let tamano = escala * (0.45 + 0.73 * abre) * (1.0 + 0.012 * respiro * v);
            let contorno: Vec<Pos2> = contorno_petalo(centro, angulo, tamano).into_iter().map(mueve).collect();
            let orilla = con_alfa(mezcla(tema::ROJO_OSCURO, tema::ROSA, 0.45), 0.85 * p * alfa);
            pintor.add(Shape::convex_polygon(contorno, con_alfa(CORONA, 0.92 * p * alfa), Stroke::new(1.3 * escala, orilla)));
            let luz: Vec<Pos2> = contorno_petalo(centro, angulo, tamano * 0.82).into_iter().map(|q| mueve(q + Vec2::angled(angulo - TAU / 4.0) * 7.0 * tamano)).collect();
            pintor.add(Shape::convex_polygon(luz, con_alfa(tema::ROJO_OSCURO, 0.55 * p * alfa), Stroke::NONE));
        }

        let cierre = escala * (0.95 + 0.05 * v + 0.01 * respiro * v);
        for i in 0..7 {
            let sombra: Vec<Pos2> = contorno_petalo(centro + vec2(3.0, 6.0) * escala, i as f32 * TAU / 7.0, cierre).into_iter().map(mueve).collect();
            pintor.add(Shape::convex_polygon(sombra, con_alfa(SOMBRA, 0.35 * alfa), Stroke::NONE));
        }

        let mut moviendo = self.caida.is_some_and(|desde| ahora - desde < CAIDA);
        for (i, &(estado, desde)) in self.petalos.iter().enumerate() {
            let t = ahora - desde;
            let dormir = if estado == Petalo::Dormido { sale(progreso(t - 0.08 * i as f64, DORMIR)) } else { 1.0 };
            let meneo = 0.14 * (1.0 - dormir).powi(2) * (dormir * 3.0 * PI).sin();
            let angulo = i as f32 * TAU / 7.0 + meneo;
            let tamano = cierre * (1.0 - 0.08 * (dormir * PI).sin());
            let contorno: Vec<Pos2> = contorno_petalo(centro, angulo, tamano).into_iter().map(mueve).collect();
            let (relleno, orilla) = if dormir < 1.0 {
                (mezcla(tema::ROJO, tema::TARJETA, dormir), mezcla(tema::ROSA, tema::REJILLA, dormir))
            } else {
                colores_petalo(estado, t, ahora)
            };
            let relleno = con_alfa(mezcla(relleno, tema::FONDO, 0.22 * (1.0 - v)), alfa);
            let orilla = mezcla(orilla, tema::FONDO, 0.3 * (1.0 - v));
            if estado == Petalo::Dormido {
                pintor.add(Shape::convex_polygon(contorno.clone(), relleno, Stroke::new(1.4 * escala, con_alfa(orilla, (1.0 - dormir) * alfa))));
                let mut cerrada = contorno.clone();
                cerrada.push(contorno[0]);
                pintor.extend(Shape::dashed_line(&cerrada, Stroke::new(1.4 * escala, con_alfa(orilla, dormir * alfa)), 4.0 * escala, 5.0 * escala));
                if dormir < 1.0 {
                    let base = petalo_en(centro, angulo, tamano, vec2(0.0, -14.0));
                    let punta = petalo_en(centro, angulo, tamano, vec2(0.0, -120.0));
                    pintor.line_segment([mueve(base), mueve(punta)], Stroke::new(2.0 * escala, con_alfa(tema::ROJO_OSCURO, alfa * 0.8 * (1.0 - dormir))));
                }
            } else {
                pintor.add(Shape::convex_polygon(contorno, relleno, Stroke::new(1.4 * escala, con_alfa(orilla, alfa))));
                if estado == Petalo::Lleno || estado == Petalo::Marchito {
                    let base = petalo_en(centro, angulo, tamano, vec2(0.0, -14.0));
                    let punta = petalo_en(centro, angulo, tamano, vec2(0.0, -120.0));
                    let vena = if estado == Petalo::Lleno { tema::ROJO_OSCURO } else { NARANJA };
                    pintor.line_segment([mueve(base), mueve(punta)], Stroke::new(2.0 * escala, con_alfa(vena, alfa * 0.8)));
                }
            }
            moviendo |= t < FUNDIDO || dormir < 1.0 || estado == Petalo::EnCurso;
        }

        for r in 0..4 {
            let radio = (40.0 + r as f32 * 9.0 + 4.0 * respiro * v) * escala;
            pintor.circle_filled(mueve(centro), radio, con_alfa(tema::DORADO_CLARO, 0.10 * v * (1.0 - r as f32 / 4.0) * alfa));
        }
        pintor.circle_filled(mueve(centro), 34.0 * escala, con_alfa(mezcla(DORADO_OSCURO, tema::DORADO, v), alfa));
        for k in 0..12 {
            let a = k as f32 * TAU / 12.0;
            let estambre = mezcla(ESTAMBRE_DORMIDO, tema::DORADO_CLARO, v);
            pintor.circle_filled(mueve(centro + vec2(a.cos(), a.sin()) * 22.0 * escala), 4.0 * escala, con_alfa(estambre, alfa));
        }
        pintor.circle_filled(mueve(centro), 11.0 * escala, con_alfa(DORADO_OSCURO, alfa));
        moviendo || encendida || t_senal < DESPERTAR + 0.6
    }
}

// [Tsubaki-8BUZLU]
pub fn contorno_petalo(centro: Pos2, angulo: f32, escala: f32) -> Vec<Pos2> {
    let izquierda = [vec2(0.0, 0.0), vec2(-90.0, -32.0), vec2(-98.0, -164.0), vec2(0.0, -194.0)];
    let derecha = [vec2(0.0, -194.0), vec2(98.0, -164.0), vec2(90.0, -32.0), vec2(0.0, 0.0)];
    let mut puntos = Vec::new();
    for curva in [izquierda, derecha] {
        for k in 0..16 {
            let p = bezier(curva, k as f32 / 16.0);
            puntos.push(petalo_en(centro, angulo, escala, p));
        }
    }
    puntos
}

// [Tsubaki-V4QZPF]
fn petalo_en(centro: Pos2, angulo: f32, escala: f32, p: Vec2) -> Pos2 {
    let local = (p * 0.85 + vec2(8.0, -6.0)) * escala;
    girar(centro + local, centro, angulo)
}

// [Tsubaki-3EVNR5]
fn bezier(c: [Vec2; 4], t: f32) -> Vec2 {
    let u = 1.0 - t;
    c[0] * u * u * u + c[1] * 3.0 * u * u * t + c[2] * 3.0 * u * t * t + c[3] * t * t * t
}

// [Tsubaki-AQVXP8]
pub fn girar(p: Pos2, centro: Pos2, angulo: f32) -> Pos2 {
    let d = p - centro;
    let (s, c) = angulo.sin_cos();
    centro + vec2(d.x * c - d.y * s, d.x * s + d.y * c)
}

// [Tsubaki-FL3KGB]
fn anillo_rayado(centro: Pos2, radio: f32, giro: f32, trazo: Stroke, raya: f32, hueco: f32) -> Vec<Shape> {
    let inicio = giro.to_radians();
    let puntos: Vec<Pos2> = (0..=180).map(|k| centro + Vec2::angled(inicio + k as f32 * TAU / 180.0) * radio).collect();
    Shape::dashed_line(&puntos, trazo, raya, hueco)
}

// [Tsubaki-EVKRB8]
pub fn progreso(t: f64, duracion: f64) -> f32 {
    (t / duracion).clamp(0.0, 1.0) as f32
}

// [Tsubaki-YWARQB]
fn sale(p: f32) -> f32 {
    1.0 - (1.0 - p).powi(3)
}

// [Tsubaki-53V6Q4]
fn entra(p: f32) -> f32 {
    p * p * p
}

// [Tsubaki-3N4HE2]
fn suave(p: f32) -> f32 {
    let x = p - 1.0;
    1.0 + 2.7 * x * x * x + 1.7 * x * x
}

// [Tsubaki-2W5QAX]
pub fn giro_al_cerrar(t: f64, vuelta: f32, duracion: f64) -> (f32, f32) {
    let p = progreso(t, duracion);
    let fraccion = if p < 0.78 {
        1.03 * sale(p / 0.78)
    } else if p < 0.86 {
        1.03 - 0.04 * (p - 0.78) / 0.08
    } else if p < 0.93 {
        0.99 + 0.015 * (p - 0.86) / 0.07
    } else {
        1.005 - 0.005 * (p - 0.93) / 0.07
    };
    let rojo = ((p - 0.74) / 0.06).clamp(0.0, 1.0);
    (vuelta * fraccion, rojo)
}

// [Tsubaki-9M5QTT]
pub fn giro_al_abrir(t: f64) -> (f32, f32) {
    let p = progreso(t, 0.8);
    let giro = if p < 0.25 { -12.0 * p / 0.25 } else { -12.0 + 132.0 * sale((p - 0.25) / 0.75) };
    (giro, 1.0 - p)
}

// [Tsubaki-ZWR59Q]
pub fn vida(encendida: bool, t: f64) -> f32 {
    let p = sale(progreso(t, DESPERTAR));
    if encendida { p } else { 1.0 - p }
}

// [Tsubaki-7U78HZ]
fn golpe(t: f64) -> Vec2 {
    if !(0.02..0.28).contains(&t) {
        return Vec2::ZERO;
    }
    let p = ((t - 0.02) / 0.26) as f32;
    vec2(3.0 * (1.0 - p) * (p * 25.0).sin(), -2.0 * (1.0 - p) * (p * 19.0).cos())
}

// [Tsubaki-DECRCY]
fn colores_petalo(estado: Petalo, t: f64, ahora: f64) -> (Color32, Color32) {
    let fundido = progreso(t, FUNDIDO);
    match estado {
        Petalo::Lleno => (mezcla(tema::TARJETA, tema::ROJO, fundido), mezcla(tema::REJILLA, tema::ROSA, fundido)),
        Petalo::Vacio | Petalo::Dormido => (tema::TARJETA, tema::REJILLA),
        Petalo::EnCurso => {
            let latido = 0.5 - 0.5 * ((ahora * TAU as f64 / 1.4).cos() as f32);
            (mezcla(tema::TARJETA, tema::ROJO_OSCURO, latido), mezcla(tema::REJILLA, tema::ROSA, latido))
        }
        Petalo::Marchito => (mezcla(tema::TARJETA, MARCHITO, fundido), mezcla(tema::REJILLA, NARANJA, fundido)),
    }
}

// [Tsubaki-SNY8HJ]
pub fn mezcla(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let canal = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(canal(a.r(), b.r()), canal(a.g(), b.g()), canal(a.b(), b.b()))
}

// [Tsubaki-GV9R5M]
fn con_alfa(c: Color32, alfa: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), (alfa.clamp(0.0, 1.0) * 255.0).round() as u8)
}

#[cfg(test)]
#[path = "../pruebas/interfaz_camelia.rs"]
mod pruebas;
