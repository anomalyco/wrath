//! Calm flat-tonal surfaces, soft contrast tokens, and device icons.

use rune::{Color, El, Icon, Shadow, Spring};

use crate::devices::model::DeviceKind;

pub(super) const R_PAGE: f32 = 16.0;
pub(super) const R_INNER: f32 = 12.0;
pub(super) const R_CTRL: f32 = 11.0;
pub(super) const R_TRACK: f32 = R_CTRL;
pub(super) const INSET: f32 = 3.0;
pub(super) const R_SEGMENT: f32 = R_TRACK - INSET;
pub(super) const R_BADGE: f32 = 10.0;
pub(super) const R_TAG: f32 = 6.0;

pub(super) const H_CTRL_NARROW: f32 = 36.0;
pub(super) const H_CTRL_WIDE: f32 = 30.0;
pub(super) const H_TOUCH: f32 = 44.0;

/// Converts 8-bit sRGB channels with alpha into Rune's linear sRGB `Color`.
pub(super) fn srgba(r: u8, g: u8, b: u8, a: f32) -> Color {
    fn to_lin(v: u8) -> f32 {
        let c = f32::from(v) / 255.0;
        if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
    }
    Color { r: to_lin(r), g: to_lin(g), b: to_lin(b), a }
}

/// Converts opaque 8-bit sRGB channels into Rune's linear sRGB `Color`.
pub(super) fn srgb(r: u8, g: u8, b: u8) -> Color {
    srgba(r, g, b, 1.0)
}

/// Smoothly interpolates two 8-bit sRGB triples in perceptual sRGB space, then converts to linear.
fn lerp_srgb(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> Color {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    srgb(mix(a.0, b.0), mix(a.1, b.1), mix(a.2, b.2))
}

/// Samples a 7-stop OKLCH gradient from `start` to `end` along the positive hue arc
/// (warm -> sage/teal -> cool) with slightly softened midpoint chroma so complementary
/// hues stay luminous without crossing the muddy grey neutral axis or turning neon.
pub(super) fn oklch_ramp(start: Color, end: Color) -> [(f32, Color); 7] {
    let [l1, a1, b1, _] = start.to_oklab();
    let [l2, a2, b2, _] = end.to_oklab();
    let c1 = a1.hypot(b1);
    let c2 = a2.hypot(b2);
    let h1 = b1.atan2(a1).to_degrees().rem_euclid(360.0);
    let h2 = b2.atan2(a2).to_degrees().rem_euclid(360.0);
    let dh = (h2 - h1).rem_euclid(360.0);
    let mut stops = [(0.0, start); 7];
    for (i, slot) in stops.iter_mut().enumerate() {
        let t = i as f32 / 6.0;
        let l = l1 + (l2 - l1) * t;
        // Gently ease chroma in the center (0.72 at midpoint) to keep the teal transition serene.
        let arch = 4.0 * t * (1.0 - t);
        let c = (c1 + (c2 - c1) * t) * (1.0 - 0.28 * arch);
        let h = (h1 + dh * t).rem_euclid(360.0);
        *slot = (t, rune::color::oklch_mapped(l, c, h));
    }
    stops
}

/// Converts HSV (`hue_deg` in 0..360, `sat` in 0..1, full value) into Rune's linear sRGB `Color`.
pub(super) fn hsv_to_color(hue_deg: f64, sat: f64) -> Color {
    let h = hue_deg.rem_euclid(360.0) / 60.0;
    let s = sat.clamp(0.0, 1.0);
    let c = s;
    let x = c * (1.0 - (h % 2.0 - 1.0).abs());
    let (r1, g1, b1) = match h as i32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = 1.0 - c;
    let to_u8 = |v: f64| ((v + m).clamp(0.0, 1.0) * 255.0).round() as u8;
    srgb(to_u8(r1), to_u8(g1), to_u8(b1))
}

/// Keep outer shadows on an unclipped parent when contents need rounded clipping.
fn shadow(y: f32, blur: f32, spread: f32, color: Color, inset: bool) -> Shadow {
    Shadow { x: 0.0, y, blur, spread, color, inset }
}

pub(super) fn style_canvas(node: El, dark: bool) -> El {
    node.fill(if dark { srgb(24, 26, 31) } else { srgb(236, 235, 231) })
}

pub(super) fn frost(node: El, dark: bool) -> El {
    let tint = if dark { srgba(24, 26, 31, 0.78) } else { srgba(236, 235, 231, 0.80) };
    node.backdrop_blur(24.0)
        .fill(tint)
        .child(rune::el().pin(Some(0.0), None, Some(0.0), Some(0.0)).h(0.5).fill(hairline(dark)).a11y_hidden())
}

fn edge(dark: bool) -> Color {
    if dark { srgba(216, 224, 238, 0.055) } else { srgba(0, 0, 0, 0.05) }
}

fn panel(node: El, dark: bool, radius: f32, fill: Color) -> El {
    let out = node
        .radius(radius)
        .continuous_corners()
        .fill(fill)
        .box_shadow(shadow(0.0, 0.0, 0.5, edge(dark), true));
    if dark {
        out
    } else {
        out.box_shadow(shadow(1.0, 2.0, 0.0, srgba(0, 0, 0, 0.025), false))
    }
}

pub(super) fn style_card(node: El, dark: bool, radius: f32) -> El {
    panel(node, dark, radius, if dark { srgb(33, 36, 43) } else { srgb(247, 246, 243) })
}

/// Safety alerts need a stronger field than a recoverable inline error.
pub(super) fn alert_card(node: El, dark: bool, urgent: bool) -> El {
    let card = if urgent {
        panel(node, dark, R_INNER, if dark { srgb(56, 31, 36) } else { srgb(249, 236, 236) })
    } else {
        style_card(node, dark, R_INNER)
    };
    card.child(
        rune::el()
            .pin(Some(7.0), Some(10.0), None, Some(10.0))
            .w(2.5)
            .radius(1.25)
            .fill(crimson(dark))
            .a11y_hidden(),
    )
}

pub(super) fn confirmation(node: El, dark: bool) -> El {
    panel(node, dark, R_INNER, if dark { srgb(39, 43, 51) } else { srgb(241, 240, 236) })
        .mx(16.0)
        .mb(12.0)
        .pt(12.0)
}

#[derive(Clone, Copy)]
pub(super) struct DevicePalette {
    surface: Option<Color>,
    pub badge: Color,
    pub ink: Color,
}

fn climate_palette(mode: &str, dark: bool) -> DevicePalette {
    let (surface, badge, ink) = match (mode, dark) {
        ("cool" | "cooling", true) => (srgb(28, 46, 62), srgb(37, 60, 81), srgb(126, 180, 226)),
        ("cool" | "cooling", false) => (srgb(233, 241, 249), srgb(212, 228, 243), srgb(38, 96, 152)),
        ("heat" | "heating", true) => (srgb(58, 39, 32), srgb(74, 50, 41), srgb(220, 146, 110)),
        ("heat" | "heating", false) => (srgb(249, 238, 232), srgb(240, 218, 206), srgb(154, 70, 36)),
        (_, true) => (srgb(29, 46, 50), srgb(39, 61, 66), srgb(120, 180, 182)),
        (_, false) => (srgb(232, 242, 242), srgb(211, 229, 229), srgb(36, 104, 108)),
    };
    DevicePalette { surface: Some(surface), badge, ink }
}

pub(super) fn device_palette(kind: DeviceKind, active: bool, intensity: f32, mode: Option<&str>, dark: bool) -> DevicePalette {
    if !active || mode == Some("off") {
        return DevicePalette {
            surface: None,
            badge: if dark { srgba(255, 255, 255, 0.085) } else { srgba(0, 0, 0, 0.055) },
            ink: if dark { srgba(240, 242, 246, 0.68) } else { srgb(88, 92, 100) },
        };
    }
    let (surface, badge, ink) = match (kind, dark) {
        (DeviceKind::Thermostat, _) => return climate_palette(mode.unwrap_or("idle"), dark),
        (DeviceKind::Light, true) => (
            lerp_srgb((38, 39, 44), (56, 50, 41), intensity),
            srgb(68, 59, 46),
            brass(dark),
        ),
        (DeviceKind::Light, false) => (
            lerp_srgb((246, 245, 242), (245, 239, 227), intensity),
            srgb(236, 226, 206),
            brass(dark),
        ),
        (DeviceKind::Fan, true) => (srgb(35, 44, 52), srgb(45, 57, 67), srgb(156, 188, 210)),
        (DeviceKind::Fan, false) => (srgb(236, 242, 246), srgb(218, 230, 238), srgb(70, 112, 140)),
        (_, true) => (srgb(39, 43, 52), control_active(dark), silver(dark)),
        (_, false) => (srgb(250, 249, 246), srgb(232, 231, 226), silver(dark)),
    };
    DevicePalette { surface: Some(surface), badge, ink }
}

pub(super) fn style_device_surface(node: El, palette: DevicePalette, dark: bool) -> El {
    match palette.surface {
        Some(fill) => panel(node, dark, R_PAGE, fill),
        None => style_card(node, dark, R_PAGE),
    }
}

pub(super) fn style_approval_card(node: El, dark: bool) -> El {
    style_card(node, dark, R_PAGE).child(
        rune::el()
            .pin(Some(7.0), Some(12.0), None, Some(12.0))
            .w(2.5)
            .radius(1.25)
            .fill(amber(dark))
            .a11y_hidden(),
    )
}

pub(super) fn tactile_press(node: El, scale: f32, dark: bool) -> El {
    node.press_scale(scale)
        .press_offset(0.0, 0.5)
        .press_brightness(if dark { 1.03 } else { 0.985 })
        .press_motion(Spring::new(0.12, 0.0), Spring::new(0.26, 0.10))
}

/// The single tactile layer: subtle top sheen, hairline edge, and soft lift on interactive
/// foreground pieces (buttons, icon badges, thumbs). All parent cards, trays, and tracks stay flat.
fn tactile(node: El, dark: bool, radius: f32, top: Color, bottom: Color, glint: Color) -> El {
    node.radius(radius)
        .continuous_corners()
        .fill(bottom)
        .gradient(top, bottom)
        .box_shadow(shadow(1.0, 0.0, 0.0, glint, true))
        .box_shadow(shadow(0.0, 0.0, 0.5, edge(dark), true))
        .box_shadow(shadow(1.0, 1.5, 0.0, srgba(0, 0, 0, if dark { 0.22 } else { 0.055 }), false))
}

fn sheen(dark: bool, night: f32, day: f32) -> Color {
    if dark { srgba(218, 224, 236, night) } else { srgba(255, 255, 255, day) }
}

pub(super) fn style_control_outset(node: El, active: bool, dark: bool) -> El {
    let (top, bottom) = match (active, dark) {
        (false, true) => (srgb(46, 50, 60), srgb(40, 44, 53)),
        (false, false) => (srgb(240, 239, 235), srgb(233, 231, 226)),
        (true, true) => (srgb(62, 67, 79), srgb(54, 59, 70)),
        (true, false) => (srgb(253, 252, 250), srgb(248, 247, 244)),
    };
    tactile(node, dark, R_CTRL, top, bottom, sheen(dark, 0.08, 0.80))
}

pub(super) fn style_control_primary(node: El, dark: bool) -> El {
    let (top, bottom) = if dark {
        (srgb(202, 206, 214), srgb(188, 192, 200))
    } else {
        (srgb(66, 70, 78), srgb(54, 58, 66))
    };
    tactile(node, dark, R_CTRL, top, bottom, sheen(!dark, 0.12, 0.72))
}

pub(super) fn primary_ink(dark: bool) -> Color {
    if dark { srgb(26, 28, 33) } else { srgb(246, 245, 242) }
}

pub(super) fn icon_face(size: f32, dark: bool) -> El {
    style_control_outset(rune::el().size(size, size).center(), false, dark)
}

pub(super) fn badge(palette: DevicePalette, dark: bool) -> El {
    let fill = palette.badge;
    tactile(
        rune::el().size(32.0, 32.0).center(),
        dark,
        R_BADGE,
        fill,
        fill,
        sheen(dark, 0.075, 0.78),
    )
}

/// Flat translucent tray (no sunken bevel) so it harmonizes on neutral and tinted cards alike,
/// leaving the active thumb inside as the sole tactile layer.
pub(super) fn style_segment_track(node: El, dark: bool) -> El {
    let fill = if dark { srgba(0, 0, 0, 0.24) } else { srgba(0, 0, 0, 0.065) };
    node.radius(R_TRACK)
        .continuous_corners()
        .fill(fill)
}

pub(super) fn style_segment_thumb(node: El, radius: f32, dark: bool) -> El {
    if dark {
        return style_control_outset(node, true, true).radius(radius);
    }
    tactile(node, false, radius, srgb(254, 253, 251), srgb(249, 248, 245), sheen(false, 0.0, 0.90))
        .box_shadow(shadow(0.0, 0.0, 0.5, srgba(0, 0, 0, 0.07), true))
}

/// Flat translucent slider track so it stays clean and warm/cool-neutral on tinted cards.
pub(super) fn style_slider_track(node: El, radius: f32, dark: bool) -> El {
    let fill = if dark { srgba(255, 255, 255, 0.12) } else { srgba(0, 0, 0, 0.085) };
    node.radius(radius).continuous_corners().fill(fill)
}

pub(super) fn switch_face(on: bool, dark: bool) -> El {
    let slot = rune::el()
        .size(38.0, 22.0)
        .radius(11.0)
        .fill(match (on, dark) {
            (true, true) => srgb(188, 194, 204),
            (true, false) => srgb(68, 73, 82),
            (false, true) => srgb(48, 52, 62),
            (false, false) => srgb(218, 217, 212),
        });
    let thumb = rune::el().absolute(if on { 19.0 } else { 3.0 }, 3.0).size(16.0, 16.0);
    let thumb = if on {
        let (top, bottom, glint) = if dark {
            (srgb(36, 39, 46), srgb(24, 26, 31), sheen(true, 0.14, 0.0))
        } else {
            (srgb(253, 252, 250), srgb(244, 243, 239), sheen(false, 0.0, 0.85))
        };
        tactile(thumb, dark, 8.0, top, bottom, glint)
    } else {
        style_slider_thumb(thumb, 8.0, dark)
    };
    slot.child(thumb).a11y_hidden()
}

/// Flat solid fill so the wrapped handle remains the sole tactile layer.
pub(super) fn style_slider_fill(node: El, accent: Color, radius: f32, _dark: bool) -> El {
    node.radius(radius).continuous_corners().fill(accent)
}

pub(super) fn style_slider_thumb(node: El, radius: f32, dark: bool) -> El {
    let (top, bottom) = if dark {
        (srgb(198, 202, 210), srgb(174, 179, 188))
    } else {
        (srgb(254, 253, 251), srgb(236, 234, 229))
    };
    tactile(node, dark, radius, top, bottom, sheen(dark, 0.28, 0.92))
        .box_shadow(shadow(0.0, 0.0, 0.5, srgba(0, 0, 0, if dark { 0.22 } else { 0.12 }), true))
}

pub(super) fn chrome(dark: bool) -> Color {
    if dark { srgb(22, 24, 29) } else { srgb(240, 239, 235) }
}

pub(super) fn control(dark: bool) -> Color {
    if dark { srgb(43, 47, 56) } else { srgb(235, 234, 229) }
}

pub(super) fn control_active(dark: bool) -> Color {
    if dark { srgb(58, 63, 74) } else { srgb(252, 251, 249) }
}

pub(super) fn hairline(dark: bool) -> Color {
    if dark { srgba(255, 255, 255, 0.065) } else { srgba(0, 0, 0, 0.06) }
}

pub(super) fn amber(dark: bool) -> Color {
    if dark { srgb(204, 164, 96) } else { srgb(128, 90, 28) }
}

pub(super) fn warning_dot(dark: bool) -> El {
    rune::el().size(5.0, 5.0).radius(2.5).fill(amber(dark)).a11y_hidden()
}

pub(super) fn slider_ink(light: bool, dark: bool) -> Color {
    match (light, dark) {
        (true, false) => srgb(134, 96, 32),
        (true, true) => brass(dark),
        (false, true) => srgb(162, 168, 180),
        (false, false) => srgb(90, 96, 106),
    }
}

pub(super) fn brass(dark: bool) -> Color {
    if dark { srgb(218, 182, 114) } else { srgb(128, 90, 28) }
}

pub(super) fn silver(dark: bool) -> Color {
    if dark { srgb(188, 194, 204) } else { srgb(72, 77, 86) }
}

pub(super) fn crimson(dark: bool) -> Color {
    if dark { srgb(226, 140, 134) } else { srgb(154, 58, 52) }
}

pub(super) fn sage(dark: bool) -> Color {
    if dark { srgb(122, 184, 146) } else { srgb(52, 118, 78) }
}

pub(super) fn sage_badge(dark: bool) -> Color {
    if dark { srgb(38, 56, 47) } else { srgb(212, 231, 219) }
}

pub(super) fn amber_badge(dark: bool) -> Color {
    if dark { srgb(62, 52, 37) } else { srgb(239, 227, 206) }
}

pub(super) fn crimson_badge(dark: bool) -> Color {
    if dark { srgb(62, 38, 38) } else { srgb(245, 220, 218) }
}

pub(super) fn cool_badge(dark: bool) -> Color {
    if dark { srgb(37, 60, 81) } else { srgb(212, 228, 243) }
}

pub(super) fn climate_ink(mode: Option<&str>, dark: bool, muted: Color) -> Color {
    match mode {
        None | Some("off") => muted,
        Some(mode) => climate_palette(mode, dark).ink,
    }
}

/// Crisp 20x20 stroke icons (round caps/joins, 1.8 stroke width) tuned for a home app.
pub(super) fn device_icon(kind: DeviceKind, name: &str) -> &'static Icon {
    let lower = name.to_ascii_lowercase();
    if lower.contains("window") {
        return &ICON_WINDOW;
    }
    if lower.contains("solar") {
        return &ICON_SUN;
    }
    match kind {
        DeviceKind::Light => &ICON_BULB,
        DeviceKind::Fan => &ICON_FAN,
        DeviceKind::Thermostat => &ICON_THERMOSTAT,
        DeviceKind::Lock => &ICON_LOCK,
        DeviceKind::GarageDoor => &ICON_DOOR,
        DeviceKind::Cover | DeviceKind::Blind => &ICON_WINDOW,
        DeviceKind::Camera => &ICON_CAMERA,
        DeviceKind::Outlet => &ICON_PLUG,
        DeviceKind::Switch | DeviceKind::Button => &ICON_POWER,
        DeviceKind::MediaPlayer => &ICON_SPEAKER,
        DeviceKind::Irrigation | DeviceKind::Valve => &ICON_DROPLET,
        DeviceKind::Alarm => &ICON_SHIELD,
        DeviceKind::Energy => &ICON_BOLT,
        DeviceKind::Sensor => &ICON_SENSOR,
        DeviceKind::Vacuum | DeviceKind::Printer | DeviceKind::Other => &ICON_POWER,
    }
}

pub(super) static ICON_HOME: Icon = Icon {
    name: "wrath-home",
    view: 20.0,
    body: r#"<path d="M3 9.2L10 3.5L17 9.2V16.2C17 16.9 16.4 17.5 15.7 17.5H4.3C3.6 17.5 3 16.9 3 16.2V9.2Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/><path d="M8 17.5V12.5H12V17.5" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_CLOCK: Icon = Icon {
    name: "wrath-clock",
    view: 20.0,
    body: r#"<circle cx="10" cy="10" r="7" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M10 6.2V10L12.6 11.6" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_BOLT: Icon = Icon {
    name: "wrath-bolt",
    view: 20.0,
    body: r#"<path d="M11.2 2.8L4.8 11H10L8.8 17.2L15.2 9H10L11.2 2.8Z" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_SEARCH: Icon = Icon {
    name: "wrath-search",
    view: 20.0,
    body: r#"<circle cx="9" cy="9" r="5.5" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M13.2 13.2L16.8 16.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_BULB: Icon = Icon {
    name: "wrath-bulb",
    view: 20.0,
    body: r#"<path d="M7.5 13.8C6 12.6 5.2 11 5.2 9.1C5.2 6.4 7.3 4.2 10 4.2C12.7 4.2 14.8 6.4 14.8 9.1C14.8 11 14 12.6 12.5 13.8L12.1 15H7.9L7.5 13.8Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/><path d="M8.3 17.2H11.7" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_FAN: Icon = Icon {
    name: "wrath-fan",
    view: 20.0,
    body: r#"<path d="M9.10 7.90C8.20 4.00 10.80 1.80 13.50 2.90C15.90 3.90 15.20 7.50 12.00 9.00Z" fill="currentColor"/><path d="M12.27 10.27C16.10 11.44 16.70 14.79 14.40 16.58C12.33 18.16 9.57 15.75 9.87 12.23Z" fill="currentColor"/><path d="M8.63 11.83C5.70 14.56 2.50 13.41 2.10 10.52C1.77 7.94 5.23 6.75 8.13 8.77Z" fill="currentColor"/><circle cx="10" cy="10" r="2.2" fill="currentColor"/>"#,
};

pub(super) static ICON_THERMOSTAT: Icon = Icon {
    name: "wrath-thermostat",
    view: 20.0,
    body: r#"<path d="M11.8 11.3V5.2C11.8 4.2 11 3.4 10 3.4C9 3.4 8.2 4.2 8.2 5.2V11.3C7.2 11.9 6.6 13 6.6 14.2C6.6 16.1 8.1 17.6 10 17.6C11.9 17.6 13.4 16.1 13.4 14.2C13.4 13 12.8 11.9 11.8 11.3Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/><circle cx="10" cy="14.2" r="1.4" fill="currentColor"/><path d="M10 10.2V13.2" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_LOCK: Icon = Icon {
    name: "wrath-lock",
    view: 20.0,
    body: r#"<rect x="4.8" y="9" width="10.4" height="7.8" rx="2" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M7.2 9V6.8C7.2 5.2 8.4 4 10 4C11.6 4 12.8 5.2 12.8 6.8V9" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" fill="none"/>"#,
};

pub(super) static ICON_DOOR: Icon = Icon {
    name: "wrath-door",
    view: 20.0,
    body: r#"<path d="M3.5 16.8V7.6L10 3.8L16.5 7.6V16.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M6.8 16.8V10.5H13.2V16.8M6.8 13.6H13.2" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_DOOR_OPEN: Icon = Icon {
    name: "wrath-door-open",
    view: 20.0,
    body: r#"<path d="M3.5 16.8V7.6L10 3.8L16.5 7.6V16.8" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M6.8 16.8V10.5H13.2V16.8" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_WINDOW: Icon = Icon {
    name: "wrath-window",
    view: 20.0,
    body: r#"<rect x="4.2" y="3.8" width="11.6" height="12.4" rx="1.8" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M4.2 10H15.8M10 3.8V16.2" stroke="currentColor" stroke-width="1.5"/>"#,
};

pub(super) static ICON_CAMERA: Icon = Icon {
    name: "wrath-camera",
    view: 20.0,
    body: r#"<rect x="3.2" y="6.2" width="10.2" height="7.6" rx="1.8" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M13.4 9L17 6.8V13.2L13.4 11" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_PLUG: Icon = Icon {
    name: "wrath-plug",
    view: 20.0,
    body: r#"<path d="M8 3.8V7M12 3.8V7M6 7H14V10.2C14 12.4 12.2 14.2 10 14.2C7.8 14.2 6 12.4 6 10.2V7Z" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M10 14.2V17" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_POWER: Icon = Icon {
    name: "wrath-power",
    view: 20.0,
    body: r#"<path d="M10 3.8V9.5M6.2 5.9C4.6 7.1 3.8 9.1 4.2 11.2C4.8 14.1 7.2 16.1 10 16.1C12.8 16.1 15.2 14.1 15.8 11.2C16.2 9.1 15.4 7.1 13.8 5.9" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" fill="none"/>"#,
};

pub(super) static ICON_SPEAKER: Icon = Icon {
    name: "wrath-speaker",
    view: 20.0,
    body: r#"<rect x="3.5" y="5" width="13" height="9" rx="2" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M7 16.8H13" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_DROPLET: Icon = Icon {
    name: "wrath-droplet",
    view: 20.0,
    body: r#"<path d="M10 3.5C10 3.5 5.2 8.7 5.2 12.1C5.2 14.8 7.3 16.8 10 16.8C12.7 16.8 14.8 14.8 14.8 12.1C14.8 8.7 10 3.5 10 3.5Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_SHIELD: Icon = Icon {
    name: "wrath-shield",
    view: 20.0,
    body: r#"<path d="M10 3.4L15.8 5.8V10.1C15.8 13.6 13.3 16.1 10 17.2C6.7 16.1 4.2 13.6 4.2 10.1V5.8L10 3.4Z" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" fill="none"/>"#,
};

pub(super) static ICON_SUN: Icon = Icon {
    name: "wrath-sun",
    view: 20.0,
    body: r#"<circle cx="10" cy="10" r="3.4" stroke="currentColor" stroke-width="1.7" fill="none"/><path d="M10 2.8V4.6M10 15.4V17.2M2.8 10H4.6M15.4 10H17.2M4.9 4.9L6.2 6.2M13.8 13.8L15.1 15.1M15.1 4.9L13.8 6.2M6.2 13.8L4.9 15.1" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/>"#,
};

pub(super) static ICON_SENSOR: Icon = Icon {
    name: "wrath-sensor",
    view: 20.0,
    body: r#"<circle cx="10" cy="10" r="2.2" fill="currentColor"/><path d="M6.4 13.6C4.4 11.6 4.4 8.4 6.4 6.4M13.6 6.4C15.6 8.4 15.6 11.6 13.6 13.6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" fill="none"/>"#,
};

#[cfg(test)]
mod contrast_tests {
    use super::*;

    fn ratio(fg: Color, bg: Color) -> f32 {
        let a = fg.luminance();
        let b = bg.luminance();
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    fn blend(fg: Color, bg: Color) -> Color {
        let a = fg.a.clamp(0.0, 1.0);
        Color {
            r: fg.r * a + bg.r * (1.0 - a),
            g: fg.g * a + bg.g * (1.0 - a),
            b: fg.b * a + bg.b * (1.0 - a),
            a: 1.0,
        }
    }

    #[test]
    fn core_text_and_accent_pairs_meet_wcag_aa() {
        for dark in [true, false] {
            let kit = crate::view::theme(dark);
            let canvas = if dark { srgb(24, 26, 31) } else { srgb(236, 235, 231) };
            let card = if dark { srgb(33, 36, 43) } else { srgb(247, 246, 243) };
            let light_on = if dark { srgb(56, 50, 41) } else { srgb(245, 239, 227) };
            let tray = blend(if dark { srgba(0, 0, 0, 0.24) } else { srgba(0, 0, 0, 0.065) }, card);
            let cool = climate_palette("cool", dark).surface.unwrap();
            let heat = climate_palette("heat", dark).surface.unwrap();
            let auto = climate_palette("auto", dark).surface.unwrap();
            for (name, bg) in [
                ("canvas", canvas),
                ("card", card),
                ("light_on", light_on),
                ("tray", tray),
                ("cool", cool),
                ("heat", heat),
                ("auto", auto),
            ] {
                let r_base = ratio(kit.c.text_base, bg);
                let r_muted = ratio(kit.c.text_muted, bg);
                assert!(r_base >= 4.5, "dark={dark} text_base on {name}: {r_base:.2}");
                assert!(r_muted >= 4.5, "dark={dark} text_muted on {name}: {r_muted:.2}");
            }
            for (name, fg, bg) in [
                ("brass/card", brass(dark), card),
                ("amber/light_on", amber(dark), light_on),
                ("cool/cool", climate_palette("cool", dark).ink, cool),
                ("heat/heat", climate_palette("heat", dark).ink, heat),
                ("auto/auto", climate_palette("auto", dark).ink, auto),
                ("sage/card", sage(dark), card),
                ("crimson/card", crimson(dark), card),
                ("crimson/light_on", crimson(dark), light_on),
                ("primary/brass_slider", primary_ink(dark), slider_ink(true, dark)),
                ("primary/silver_slider", primary_ink(dark), slider_ink(false, dark)),
            ] {
                let r = ratio(fg, bg);
                assert!(r >= 4.5, "dark={dark} {name}: {r:.2}");
            }
        }
    }
}
