//! Calm, semantic gauges for air quality, daily energy, humidity, and battery sensors.
//! All bars and segments stay flat tonal; only the expanded air-quality scale marker uses the
//! single tactile layer.

use rune::{Color, El, TextStyle, col, el, row, text};
use serde_json::Value;

use super::{
    Kit,
    controls_devices::{strip, ty_label, ty_value},
    scale::ticks,
    surface,
};
use crate::devices::model::{DeviceKind, DeviceView};
use crate::protocol::ThingRecord;
use crate::state::State;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AirTone {
    Good,
    Fair,
    Poor,
}

impl AirTone {
    pub(super) fn ink(self, dark: bool) -> Color {
        match self {
            Self::Good => surface::sage(dark),
            Self::Fair => surface::amber(dark),
            Self::Poor => surface::crimson(dark),
        }
    }

    fn badge(self, dark: bool) -> Color {
        match self {
            Self::Good => surface::sage_badge(dark),
            Self::Fair => surface::amber_badge(dark),
            Self::Poor => surface::crimson_badge(dark),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct AirQuality {
    /// 1 = Excellent, 2 = Good, 3 = Fair, 4 = Inferior, 5 = Poor.
    pub(super) level: u8,
    pub(super) label: &'static str,
    pub(super) tone: AirTone,
    pub(super) co2_ppm: Option<f64>,
}

impl AirQuality {
    pub(super) fn from_inputs(quality: Option<&str>, raw_level: Option<u64>, co2_ppm: Option<f64>) -> Option<Self> {
        let level = raw_level
            .and_then(|l| (1..=5).contains(&l).then_some(l as u8))
            .or_else(|| match quality?.trim().to_ascii_lowercase().as_str() {
                "excellent" => Some(1),
                "good" => Some(2),
                "fair" | "moderate" => Some(3),
                "inferior" | "unhealthy_sensitive" | "sensitive" => Some(4),
                "poor" | "bad" | "unhealthy" | "hazardous" => Some(5),
                _ => None,
            })
            .or_else(|| {
                let ppm = co2_ppm?;
                Some(if ppm < 600.0 {
                    1
                } else if ppm < 800.0 {
                    2
                } else if ppm < 1000.0 {
                    3
                } else if ppm < 1500.0 {
                    4
                } else {
                    5
                })
            })?;
        let (label, tone) = match level {
            1 => ("Excellent", AirTone::Good),
            2 => ("Good", AirTone::Good),
            3 => ("Fair", AirTone::Fair),
            4 => ("Inferior", AirTone::Poor),
            _ => ("Poor", AirTone::Poor),
        };
        Some(Self { level, label, tone, co2_ppm })
    }

    /// Filled bars out of 5 (5 = Excellent, 1 = Poor), matching familiar quality-bar intuition.
    pub(super) fn filled_bars(self) -> usize {
        usize::from(6u8.saturating_sub(self.level.clamp(1, 5)))
    }
}

pub(super) fn read_air_quality(s: &State, path: &str) -> Option<AirQuality> {
    let aq = s.latest_value(path, "air_quality@1");
    let quality = aq.and_then(|v| v.get("quality")).and_then(Value::as_str);
    let raw_level = aq.and_then(|v| v.get("level")).and_then(Value::as_u64);
    let co2_ppm = s.latest_value(path, "co2@1").and_then(|v| v.get("level")).and_then(Value::as_f64);
    AirQuality::from_inputs(quality, raw_level, co2_ppm)
}

#[derive(Clone, Debug)]
pub(super) struct EnergyDaily {
    pub(super) date: String,
    pub(super) complete: bool,
    pub(super) solar_kwh: Option<f64>,
    pub(super) consumption_kwh: Option<f64>,
    pub(super) self_consumed_kwh: Option<f64>,
    pub(super) grid_import_kwh: Option<f64>,
    pub(super) grid_export_kwh: Option<f64>,
    pub(super) battery_charge_kwh: Option<f64>,
    pub(super) battery_discharge_kwh: Option<f64>,
}

pub(super) fn read_energy_daily(s: &State, path: &str) -> Option<EnergyDaily> {
    let val = s.latest_value(path, "energy_daily@1")?;
    let num = |k: &str| val.get(k).and_then(Value::as_f64).filter(|n| n.is_finite());
    let ed = EnergyDaily {
        date: val.get("date").and_then(Value::as_str).unwrap_or("").to_owned(),
        complete: val.get("complete").and_then(Value::as_bool).unwrap_or(false),
        solar_kwh: num("solar_kwh"),
        consumption_kwh: num("consumption_kwh"),
        self_consumed_kwh: num("self_consumed_kwh"),
        grid_import_kwh: num("grid_import_kwh"),
        grid_export_kwh: num("grid_export_kwh"),
        battery_charge_kwh: num("battery_charge_kwh"),
        battery_discharge_kwh: num("battery_discharge_kwh"),
    };
    let has_any = [
        ed.solar_kwh,
        ed.consumption_kwh,
        ed.self_consumed_kwh,
        ed.grid_import_kwh,
        ed.grid_export_kwh,
        ed.battery_charge_kwh,
        ed.battery_discharge_kwh,
    ]
    .into_iter()
    .any(|v| v.is_some());
    has_any.then_some(ed)
}

pub(super) struct SensorVisual {
    pub(super) badge: Color,
    pub(super) ink: Color,
    pub(super) subtitle_color: Option<Color>,
    pub(super) metric: Option<String>,
    pub(super) subtitle: Option<String>,
    pub(super) meter: Option<El>,
    pub(super) inline_desktop: Option<El>,
}

fn track_bg(dark: bool) -> Color {
    if dark { surface::srgba(220, 228, 242, 0.10) } else { surface::srgba(0, 0, 0, 0.08) }
}

fn air_segments(k: &Kit, aq: AirQuality, height: f32, gap: f32) -> El {
    let filled = aq.filled_bars();
    let active = aq.tone.ink(k.dark);
    let empty = track_bg(k.dark);
    let radius = height / 2.0;
    row().w_full().h(height).gap(gap).a11y_hidden().children((0..5).map(|i| {
        el().flex_basis(0.0).grow(1.0).h(height).radius(radius).fill(if i < filled { active } else { empty })
    }))
}

fn single_bar(k: &Kit, frac: f32, color: Color, height: f32) -> El {
    let frac = frac.clamp(0.0, 1.0);
    let radius = height / 2.0;
    el().w_full()
        .h(height)
        .radius(radius)
        .fill(track_bg(k.dark))
        .a11y_hidden()
        .child(el().h_full().left_frac(0.0).right_frac(1.0 - frac).radius(radius).fill(color))
}

fn balance_bar(left: f64, right: f64, left_col: Color, right_col: Color, height: f32) -> El {
    let total = (left.max(0.0) + right.max(0.0)).max(0.001);
    let l_frac = (left.max(0.0) / total) as f32;
    let radius = height / 2.0;
    row()
        .w_full()
        .h(height)
        .gap(2.0)
        .a11y_hidden()
        .child(el().flex_basis(0.0).grow(l_frac.max(0.04)).h_full().radius(radius).fill(left_col))
        .child(el().flex_basis(0.0).grow((1.0 - l_frac).max(0.04)).h_full().radius(radius).fill(right_col))
}

pub(super) fn sensor_visual(s: &State, k: &Kit, thing: &ThingRecord, view: &DeviceView) -> Option<SensorVisual> {
    if !matches!(view.kind, DeviceKind::Sensor | DeviceKind::Other) {
        return None;
    }
    let path = thing.primary_path.as_str();
    let dark = k.dark;

    if let Some(aq) = read_air_quality(s, path) {
        let ink = aq.tone.ink(dark);
        let metric = aq.co2_ppm.map(|p| format!("{}", p.round() as i64));
        let mut inline = row().center_y().gap(8.0);
        inline = inline
            .child(el().w(48.0).child(air_segments(k, aq, 4.0, 2.0)))
            .child(text(aq.label).font(k.ty.text_xsmall_medium).color(ink).nowrap());
        if let Some(ppm) = aq.co2_ppm {
            inline = inline.child(
                text(format!("{} ppm", ppm.round() as i64))
                    .font(k.ty.text_xsmall.features("'tnum' 1"))
                    .color(k.c.text_muted)
                    .nowrap(),
            );
        }
        return Some(SensorVisual {
            badge: aq.tone.badge(dark),
            ink,
            subtitle_color: Some(ink),
            metric,
            subtitle: Some(aq.label.to_owned()),
            meter: Some(air_segments(k, aq, 4.0, 3.0)),
            inline_desktop: Some(inline.key(format!("readout-{path}"))),
        });
    }

    if let Some(ed) = read_energy_daily(s, path) {
        let amber = surface::amber(dark);
        let primary = ed.solar_kwh.or(ed.consumption_kwh).or(ed.grid_import_kwh)?;
        let is_solar = ed.solar_kwh.is_some();
        let subtitle = if is_solar {
            if ed.complete { "kWh generated" } else { "kWh today" }
        } else {
            "kWh used"
        };
        let meter = match (ed.solar_kwh, ed.consumption_kwh) {
            (Some(sol), Some(used)) if sol > 0.0 || used > 0.0 => {
                Some(balance_bar(sol, used, amber, k.c.icon_muted, 4.0))
            }
            (Some(sol), _) if sol > 0.0 => Some(single_bar(k, 1.0, amber, 4.0)),
            _ => None,
        };
        let mut inline = row().center_y().gap(8.0);
        if let (Some(sol), Some(used)) = (ed.solar_kwh, ed.consumption_kwh) {
            inline = inline.child(el().w(48.0).child(balance_bar(sol, used, amber, k.c.icon_muted, 4.0)));
        } else if is_solar {
            inline = inline.child(el().size(6.0, 6.0).radius(3.0).fill(amber).a11y_hidden());
        }
        inline = inline.child(
            text(format!("{primary:.1} kWh"))
                .font(k.ty.text_xsmall_medium.features("'tnum' 1"))
                .color(k.c.text_base)
                .nowrap(),
        );
        if let (Some(_), Some(used)) = (ed.solar_kwh, ed.consumption_kwh) {
            inline = inline.child(
                text(format!("{used:.1} used"))
                    .font(k.ty.text_xsmall.features("'tnum' 1"))
                    .color(k.c.text_muted)
                    .nowrap(),
            );
        }
        return Some(SensorVisual {
            badge: if is_solar { surface::amber_badge(dark) } else { surface::control(dark) },
            ink: if is_solar { amber } else { k.c.icon_base },
            subtitle_color: is_solar.then_some(amber),
            metric: Some(format!("{primary:.1}")),
            subtitle: Some(subtitle.to_owned()),
            meter,
            inline_desktop: Some(inline.key(format!("readout-{path}"))),
        });
    }

    // Standalone humidity sensor (skip weather forecasts and thermostats).
    if s.latest_value(path, "weather@1").is_none()
        && let Some(hum) = s.latest_value(path, "humidity@1").and_then(|v| v.get("percent")).and_then(Value::as_f64)
        && s.latest_value(path, "temperature@1").is_none()
    {
        let cool = surface::climate_ink(Some("cool"), dark, k.c.icon_base);
        return Some(SensorVisual {
            badge: surface::cool_badge(dark),
            ink: cool,
            subtitle_color: Some(cool),
            metric: Some(format!("{}%", hum.round() as i64)),
            subtitle: Some("Humidity".to_owned()),
            meter: Some(single_bar(k, (hum / 100.0) as f32, cool, 4.0)),
            inline_desktop: Some(
                row()
                    .key(format!("readout-{path}"))
                    .center_y()
                    .gap(8.0)
                    .child(el().w(44.0).child(single_bar(k, (hum / 100.0) as f32, cool, 4.0)))
                    .child(text(format!("{}%", hum.round() as i64)).font(k.ty.text_xsmall.features("'tnum' 1")).color(k.c.text_base)),
            ),
        });
    }

    None
}

/// Expanded air-quality panel: calm 5-band quality scale with a single tactile marker.
pub(super) fn air_quality_panel(k: &Kit, path: &str, aq: AirQuality, split: bool) -> El {
    let dark = k.dark;
    let ink = aq.tone.ink(dark);
    let bands = [
        surface::sage(dark),
        surface::sage(dark),
        surface::amber(dark),
        surface::crimson(dark),
        surface::crimson(dark),
    ];
    let active_idx = usize::from(aq.level.clamp(1, 5) - 1);
    let header = row()
        .w_full()
        .center_y()
        .justify_between()
        .child(text("Air quality").font(ty_label()).color(k.c.text_muted))
        .children(aq.co2_ppm.map(|ppm| {
            text(format!("CO₂ {} ppm", ppm.round() as i64)).font(ty_value()).color(k.c.text_base)
        }));
    let hero = text(aq.label).font(TextStyle::new(22.0, 600.0).lh(26.0)).color(ink);
    let scale = row().w_full().h(20.0).center_y().gap(4.0).children((0..5).map(|i| {
        let selected = i == active_idx;
        let bar = el()
            .w_full()
            .h(if selected { 8.0 } else { 6.0 })
            .radius(if selected { 4.0 } else { 3.0 })
            .fill(bands[i])
            .opacity(if selected { 1.0 } else { 0.24 });
        let mut slot = el().flex_basis(0.0).grow(1.0).h(20.0).center().child(bar);
        if selected {
            slot = slot.child(
                el().pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                    .center()
                    .a11y_hidden()
                    .child(surface::style_slider_thumb(el().size(14.0, 14.0), 7.0, dark)),
            );
        }
        slot
    }));
    let labels = ticks(k, ["Excellent".to_owned(), "Fair".to_owned(), "Poor".to_owned()]);
    let mut body = strip(format!("air-quality-{path}"), "Air quality")
        .gap(8.0)
        .child(header)
        .child(hero)
        .child(col().w_full().gap(2.0).child(scale).child(labels));
    if split {
        body = body.px(0.0).pb(0.0).justify_center();
    }
    body
}

/// Expanded daily energy panel: proportional horizontal flow bars (or a clean hero figure when
/// only a single metric such as `solar_kwh` is reported).
pub(super) fn energy_daily_panel(k: &Kit, path: &str, ed: &EnergyDaily, split: bool) -> El {
    let dark = k.dark;
    let amber = surface::amber(dark);
    let sage = surface::sage(dark);
    let cool = surface::climate_ink(Some("cool"), dark, k.c.icon_muted);
    let auto = surface::climate_ink(Some("auto"), dark, k.c.icon_muted);
    let items: Vec<(&str, f64, Color)> = [
        ("Solar generated", ed.solar_kwh, amber),
        ("Home used", ed.consumption_kwh, k.c.icon_muted),
        ("Self-consumed", ed.self_consumed_kwh, sage),
        ("Grid export", ed.grid_export_kwh, auto),
        ("Grid import", ed.grid_import_kwh, cool),
        ("Battery charged", ed.battery_charge_kwh, sage),
        ("Battery discharged", ed.battery_discharge_kwh, k.c.icon_base),
    ]
    .into_iter()
    .filter_map(|(label, val, color)| Some((label, val?, color)))
    .collect();

    let status = if ed.complete { "Final" } else { "In progress" };
    let title = if ed.date.is_empty() { "Daily energy" } else { ed.date.as_str() };
    let header = row()
        .w_full()
        .center_y()
        .justify_between()
        .child(text(title).font(ty_label()).color(k.c.text_muted))
        .child(text(status).font(ty_label()).color(k.c.text_muted));

    let mut body = strip(format!("energy-daily-{path}"), "Daily energy").gap(8.0).child(header);
    if let [(label, val, color)] = items.as_slice() {
        body = body
            .child(
                row()
                    .center_y()
                    .gap(8.0)
                    .child(text(format!("{val:.2} kWh")).font(TextStyle::new(22.0, 600.0).lh(26.0).features("'tnum' 1")).color(k.c.text_base)),
            )
            .child(
                row()
                    .center_y()
                    .gap(6.0)
                    .child(el().size(7.0, 7.0).radius(3.5).fill(*color).a11y_hidden())
                    .child(text(if *label == "Solar generated" { if ed.complete { "Daily total" } else { "Generated so far" } } else { *label }).font(ty_label()).color(k.c.text_muted)),
            );
    } else {
        let peak = items.iter().map(|(_, v, _)| v.abs()).fold(0.0_f64, f64::max).max(0.001);
        for (label, val, color) in &items {
            let line = row()
                .w_full()
                .center_y()
                .justify_between()
                .gap(8.0)
                .child(text(*label).font(ty_label()).color(k.c.text_muted))
                .child(text(format!("{val:.2} kWh")).font(ty_value()).color(k.c.text_base));
            body = body.child(col().w_full().gap(4.0).child(line).child(single_bar(k, (*val / peak) as f32, *color, 6.0)));
        }
        if let (Some(sol), Some(used)) = (ed.solar_kwh, ed.consumption_kwh)
            && used > 0.05
        {
            let pct = ((sol / used) * 100.0).round() as i64;
            body = body.child(
                text(format!("{pct}% solar offset"))
                    .font(ty_label().features("'tnum' 1"))
                    .color(if pct >= 100 { sage } else { k.c.text_muted }),
            );
        }
    }
    if split {
        body = body.px(0.0).pb(0.0).justify_center();
    }
    body
}