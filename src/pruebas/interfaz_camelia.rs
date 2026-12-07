//! Pruebas de `interfaz/camelia.rs`: Las curvas de las animaciones, la forma de los pétalos y el dibujo.

use super::*; // Trae todo lo de interfaz/camelia.rs, también lo privado
use eframe::egui::pos2; // Para armar puntos en las pruebas

#[test]
// El progreso nunca sale de 0 a 1, aunque el tiempo sea negativo o ya haya pasado
fn el_progreso_va_de_cero_a_uno() {
    assert_eq!(progreso(-5.0, 1.0), 0.0);
    assert_eq!(progreso(0.5, 1.0), 0.5);
    assert_eq!(progreso(9.0, 1.0), 1.0);
}

#[test]
// Al cerrar, cada anillo se pasa un poco de su vuelta, rebota y termina exacto y en rojo
fn al_cerrar_el_anillo_se_pasa_rebota_y_se_traba() {
    for &(_, _, _, _, vuelta, duracion) in &ANILLOS {
        let (inicio, rojo_inicio) = giro_al_cerrar(0.0, vuelta, duracion);
        let (fin, rojo_fin) = giro_al_cerrar(duracion, vuelta, duracion);
        assert_eq!(inicio, 0.0);
        assert!((fin - vuelta).abs() < 0.01, "terminó en {fin} y no en {vuelta}");
        assert_eq!((rojo_inicio, rojo_fin), (0.0, 1.0));
        // En algún momento se pasa de la vuelta completa: Es el rebote de la caja fuerte
        let maximo = (0..100).map(|k| giro_al_cerrar(duracion * k as f64 / 100.0, vuelta, duracion).0.abs()).fold(0.0, f32::max);
        assert!(maximo > vuelta.abs(), "el anillo de {vuelta}° nunca se pasó");
    }
}

#[test]
// Al abrir, primero se destraba hacia atrás, gira 120° y pierde el rojo
fn al_abrir_el_anillo_se_destraba() {
    assert_eq!(giro_al_abrir(0.0), (0.0, 1.0));
    assert!(giro_al_abrir(0.2).0 < 0.0, "primero gira hacia atrás");
    let (fin, rojo) = giro_al_abrir(0.8);
    assert!((fin - 120.0).abs() < 0.01);
    assert_eq!(rojo, 0.0);
}

#[test]
// El pétalo tiene la base cerca del centro y la punta lejos, y girarlo lo lleva a su lugar
fn el_petalo_tiene_base_y_punta() {
    let centro = pos2(260.0, 260.0);
    let contorno = contorno_petalo(centro, 0.0, 1.0);
    assert_eq!(contorno.len(), 32);
    let distancias: Vec<f32> = contorno.iter().map(|p| p.distance(centro)).collect();
    let cerca = distancias.iter().cloned().fold(f32::MAX, f32::min);
    let lejos = distancias.iter().cloned().fold(0.0, f32::max);
    assert!(cerca < 15.0, "la base quedó a {cerca} del centro");
    assert!(lejos > 160.0 && lejos < 175.0, "la punta quedó a {lejos} del centro");
    // El primer pétalo apunta hacia arriba (y menor que el centro), el que está a media vuelta, hacia abajo
    let punta_arriba = contorno[16];
    let punta_abajo = contorno_petalo(centro, TAU / 2.0, 1.0)[16];
    assert!(punta_arriba.y < centro.y && punta_abajo.y > centro.y);
}

#[test]
// Girar un cuarto de vuelta lleva un punto de la derecha a abajo (en pantalla la y crece hacia abajo)
fn girar_va_a_favor_del_reloj() {
    let p = girar(pos2(10.0, 0.0), pos2(0.0, 0.0), TAU / 4.0);
    assert!((p.x - 0.0).abs() < 1e-4 && (p.y - 10.0).abs() < 1e-4);
}

#[test]
// Mezclar con 0 da el primer color y con 1 el segundo
fn la_mezcla_va_de_un_color_al_otro() {
    assert_eq!(mezcla(tema::TARJETA, tema::ROJO, 0.0), tema::TARJETA);
    assert_eq!(mezcla(tema::TARJETA, tema::ROJO, 1.0), tema::ROJO);
    assert_eq!(mezcla(Color32::BLACK, Color32::WHITE, 0.5), Color32::from_rgb(128, 128, 128));
}

#[test]
// Poner un pétalo en el mismo estado no reinicia su fundido, y el escudo no repite su animación
fn repetir_un_estado_no_reinicia_la_animacion() {
    let mut camelia = Camelia::nueva();
    camelia.petalo(2, Petalo::Vacio, 10.0);
    camelia.petalo(2, Petalo::Vacio, 20.0);
    assert_eq!(camelia.petalos[2], (Petalo::Vacio, 10.0));
    camelia.escudo(true, 30.0); // Ya estaba cerrado
    assert_eq!(camelia.escudo, (true, -100.0));
    camelia.escudo(false, 30.0);
    assert_eq!(camelia.escudo, (false, 30.0));
    assert_eq!(camelia.estado(9), None); // Un índice que no existe no truena
}

#[test]
// Dibujar la flor en todos sus estados, en una ventana invisible, no truena
fn dibujar_no_truena() {
    let ctx = egui::Context::default();
    let mut camelia = Camelia::nueva();
    let estados = [Petalo::Lleno, Petalo::Vacio, Petalo::EnCurso, Petalo::Marchito, Petalo::Dormido, Petalo::Lleno, Petalo::Vacio];
    for (i, estado) in estados.into_iter().enumerate() {
        camelia.petalo(i, estado, 0.0);
    }
    camelia.escudo(false, 0.0);
    camelia.caer(0.0);
    let mut moviendo = false;
    // run_ui arma un cuadro completo, como lo haría la ventana, y entrega el ui de la raíz
    let mut cuadro = ctx.run_ui(egui::RawInput::default(), |ui| {
        moviendo = camelia.dibujar(ui, 300.0);
    });
    // Sin ventana de verdad nadie sube las texturas (las letras) a la tarjeta de video: Se descartan a mano
    cuadro.textures_delta.clear();
    assert!(moviendo, "recién cambiada, la flor debe estar animándose");
}

#[test]
// La flor despierta poco a poco al encender el servidor y se duerme al apagarlo
fn la_flor_despierta_y_se_duerme() {
    assert_eq!(vida(true, 0.0), 0.0); // Recién encendido: Todavía dormida
    assert!(vida(true, 0.4) > 0.3 && vida(true, 0.4) < 1.0); // A medio despertar
    assert_eq!(vida(true, 5.0), 1.0); // Despierta
    assert_eq!(vida(false, 0.0), 1.0); // Recién apagado: Todavía despierta
    assert_eq!(vida(false, 5.0), 0.0); // Dormida
}

#[test]
// Dibujar con el servidor encendido, a media animación, tampoco truena
fn dibujar_despierta_no_truena() {
    let ctx = egui::Context::default();
    let mut camelia = Camelia::nueva();
    camelia.senal(true, 0.0);
    let mut cuadro = ctx.run_ui(egui::RawInput { time: Some(0.5), ..Default::default() }, |ui| {
        assert!(camelia.dibujar(ui, 300.0), "a media animación algo se debe estar moviendo");
    });
    cuadro.textures_delta.clear(); // Sin ventana nadie sube las texturas: Se descartan a mano
}

#[test]
// Avisar dos veces que el servidor está encendido no reinicia la animación de los rayos
fn repetir_la_senal_no_reinicia_los_rayos() {
    let mut camelia = Camelia::nueva();
    camelia.senal(true, 5.0);
    camelia.senal(true, 9.0);
    assert_eq!(camelia.senal, (true, 5.0));
    camelia.senal(false, 12.0);
    assert_eq!(camelia.senal, (false, 12.0));
}

#[test]
// Cuando A se duerme (se apagó el modo defensa) se anima un momento y después se queda quieto
fn dormir_un_petalo_se_anima_y_termina() {
    let ctx = egui::Context::default();
    let mut camelia = Camelia::nueva();
    camelia.petalo(0, Petalo::Dormido, 0.0);
    for (segundo, se_mueve) in [(0.3, true), (5.0, false)] {
        let mut cuadro = ctx.run_ui(egui::RawInput { time: Some(segundo), ..Default::default() }, |ui| {
            assert_eq!(camelia.dibujar(ui, 300.0), se_mueve, "a los {segundo} s");
        });
        cuadro.textures_delta.clear(); // Sin ventana nadie sube las texturas: Se descartan a mano
    }
}
