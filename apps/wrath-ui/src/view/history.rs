//! Reading history, with a local preview until the time scale is released.
use super::{
    Kit,
    controls_devices::{strip, ty_label, ty_value},
    scale::{Scale, ticks},
    surface,
};
use crate::devices::{
    format,
    history::{Chart, DEFAULT_WINDOW, HistoryWindow, WINDOWS, default_window},
    model::Detail,
};
use crate::protocol::ThingRecord;
use crate::state::{Msg, State, dispatch};
use rune::{Drag, El, Haptic, Key, KeyEvent, Phase, Tx, col, el, row, text};

fn range_slider(k: &Kit, path: &str, window: HistoryWindow) -> El {
    let scale = Scale::new(k);
    let narrow = k.narrow;
    let last = WINDOWS.len() - 1;
    let index = WINDOWS.iter().position(|w| *w == window).unwrap();
    let pos = index as f32 / last as f32;
    let drag_path = path.to_owned();
    let key_path = path.to_owned();
    let fill = surface::style_slider_fill(el(), k.c.icon_muted, surface::R_SEGMENT, k.dark);
    let rail = scale.rail().child(scale.band(k, 0.0, pos, fill)).child(scale.thumb(
        k,
        pos,
        k.c.icon_muted,
        el().a11y_hidden(),
    ));
    let slider = scale
        .track(k)
        .key(format!("history-range-{path}"))
        .role("slider")
        .label("Time range")
        .description(window.label)
        .focusable(true)
        .child(rail)
        .on_key(move |s: &mut State, ev: &KeyEvent, tx: &mut Tx| {
            let next = match ev.key {
                Key::Left | Key::Down => index.saturating_sub(1),
                Key::Right | Key::Up => (index + 1).min(last),
                _ => return false,
            };
            if next != index {
                dispatch(s, Msg::SelectHistory { path: key_path.clone(), window: WINDOWS[next] }, tx);
            }
            true
        })
        .on_drag(move |s: &mut State, d: &mut Drag, tx: &mut Tx| {
            if d.cancelled() || s.showing_stale_state() {
                s.devices.history_drag = None;
                return;
            }
            let claimed = scale.claimed(d, tx);
            if !claimed && (d.phase != Phase::Up || narrow) {
                return;
            }
            let next = (scale.position(d.x, d.w) * last as f32).round() as usize;
            if d.phase == Phase::Up {
                s.devices.history_drag = None;
                let fallback = s.things.iter().find(|t| t.primary_path == drag_path).map_or(DEFAULT_WINDOW, default_window);
                if s.statistics.get(&drag_path).map_or(fallback, |h| h.window) != WINDOWS[next] {
                    tx.haptic(Haptic::Selection);
                    dispatch(s, Msg::SelectHistory { path: drag_path.clone(), window: WINDOWS[next] }, tx);
                }
            } else if s.devices.history_drag.as_ref().is_none_or(|(_, i)| *i != next) {
                tx.haptic(Haptic::Selection);
                tx.instant();
                s.devices.history_drag = Some((drag_path.clone(), next));
            }
        });
    col()
        .w_full()
        .child(slider)
        .child(ticks(k, [WINDOWS[0].short.to_owned(), WINDOWS[last].short.to_owned()]))
}

pub(super) fn history_strip(s: &State, k: &Kit, thing: &ThingRecord, detail: &Detail, split: bool) -> El {
    let path = &thing.primary_path;
    let history = s.statistics.get(path).filter(|h| h.device_id == thing.thing_id.id);
    let chart = history.and_then(|h| h.chart.as_ref());
    let selected = history.map_or_else(|| default_window(thing), |h| h.window);
    let window =
        s.devices.history_drag.as_ref().filter(|(p, _)| p == path).map_or(selected, |(_, i)| WINDOWS[*i]);
    let metric = chart.map(|c| c.metric.as_str()).or_else(|| history.and_then(|h| h.metric));
    let label = match metric {
        Some("current_temp" | "current_celsius" | "celsius") => "Temperature".to_owned(),
        Some("kwh" | "energy_kwh") => "Energy".to_owned(),
        Some("solar_kwh") => "Solar generated".to_owned(),
        Some("consumption_kwh") => "Home used".to_owned(),
        Some("grid_export_kwh") => "Grid export".to_owned(),
        Some("grid_import_kwh") => "Grid import".to_owned(),
        Some("power_watts" | "watts") => "Power".to_owned(),
        Some("percent") => "Humidity".to_owned(),
        Some("lux") => "Illuminance".to_owned(),
        Some("level") if thing.schemas_emitted.iter().any(|schema| schema == "co2@1") => {
            "Carbon dioxide".to_owned()
        }
        Some("level") => "Battery".to_owned(),
        Some(metric) => crate::devices::model::humanize_word(metric),
        None if matches!(detail, Detail::Thermostat(_)) => "Temperature".to_owned(),
        None => "History".to_owned(),
    };
    let header = row()
        .w_full()
        .center_y()
        .justify_between()
        .child(text(label).font(ty_label()).color(k.c.text_muted))
        .child(text(window.label).font(ty_value()).color(k.c.text_base));
    let mut body = strip(format!("history-{path}"), "Reading history").gap(6.0).child(header);
    if split {
        body = body.px(0.0).pb(0.0);
    }
    let height = if k.narrow {
        52.0
    } else if split {
        84.0
    } else {
        72.0
    };
    let frame =
        surface::style_segment_track(el().w_full().h(height).center(), k.dark).radius(surface::R_INNER);
    if let Some(chart) = chart {
        let (bars, footer) = plot(k, chart, s.devices.unit, path, detail, height - 16.0);
        body = body.child(frame.px(8.0).child(bars)).child(footer);
    } else {
        let message =
            if history.is_some_and(|h| h.loading) { "Loading history…" } else { "No history available" };
        body = body.child(frame.child(text(message).font(ty_label()).color(k.c.text_muted)));
    }
    if let Some(h) = history.filter(|h| h.failed || h.loading && chart.is_some()) {
        let mut message = if h.failed {
            format!("Couldn't load {}.", selected.label.to_lowercase())
        } else {
            "Loading history…".to_owned()
        };
        if let Some(previous) = chart.filter(|c| c.window != selected) {
            message.push_str(&format!(" Showing {}.", previous.window.label.to_lowercase()));
        }
        let path = path.clone();
        body = body.child(
            row()
                .w_full()
                .center_y()
                .gap(8.0)
                .child(
                    text(message)
                        .key(format!("history-error-{path}"))
                        .role("status")
                        .font(ty_label())
                        .color(k.c.text_base)
                        .min_w(0.0)
                        .grow(1.0)
                        .wrap(),
                )
                .children(h.failed.then(|| {
                    super::controls::pill_action_button(
                        k,
                        k.dark,
                        format!("history-retry-{path}"),
                        "Retry",
                        None,
                        false,
                        false,
                        move |s, tx| {
                            dispatch(s, Msg::SelectHistory { path: path.clone(), window: selected }, tx)
                        },
                    )
                })),
        );
    }
    body.child(range_slider(k, path, window))
}

fn plot(
    k: &Kit,
    chart: &Chart,
    unit: format::TempUnit,
    path: &str,
    detail: &Detail,
    height: f32,
) -> (El, El) {
    let summary = chart_summary(chart, unit);
    let floor = if chart.total.is_some() { 0.0 } else { chart.low };
    let span = chart.high - floor;
    let gap = match chart.values.len() {
        0..=36 => 3.0,
        37..=60 => 2.0,
        _ => 1.0,
    };
    let mut bars = row()
        .key(format!("history-chart-{path}"))
        .role("img")
        .label(format!("{}, {}", chart.window.label, summary.join(", ")))
        .w_full()
        .h(height)
        .gap(gap);
    let cool = surface::climate_ink(Some("cool"), k.dark, k.c.text_muted);
    let heat = surface::climate_ink(Some("heat"), k.dark, k.c.text_muted);
    let legend = match detail {
        Detail::Thermostat(t) => match t.action.as_deref() {
            Some("Heating") => Some(("Heating", heat)),
            Some("Cooling") => Some(("Cooling", cool)),
            _ => None,
        },
        _ => None,
    };
    for value in &chart.values {
        let mut slot = col().h(height).flex_basis(0.0).grow(1.0).min_w(0.0).justify_end().a11y_hidden();
        if let Some(n) = value {
            let fraction = if span > 0.0 {
                ((n - floor) / span).clamp(0.0, 1.0) as f32
            } else if chart.total.is_some() {
                0.0
            } else {
                0.5
            };
            let color = if chart.metric == "solar_kwh" {
                surface::amber(k.dark)
            } else {
                match detail {
                    Detail::Thermostat(t) if t.range.is_some_and(|(h, _)| *n < h) => heat,
                    Detail::Thermostat(t) if t.range.is_some_and(|(_, c)| *n > c) => cool,
                    _ => k.c.icon_base,
                }
            };
            slot = slot.child(el().w_full().h(2.0 + (height - 2.0) * fraction).radius(2.0).fill(color));
        }
        bars = bars.child(slot);
    }
    let footer =
        row()
            .w_full()
            .center_y()
            .flex_wrap()
            .gap(12.0)
            .children(summary.into_iter().map(|item| {
                text(item).font(ty_label().features("'tnum' 1")).color(k.c.text_muted).a11y_hidden()
            }))
            .children(legend.map(|(label, color)| {
                row()
                    .grow(1.0)
                    .justify_end()
                    .center_y()
                    .gap(4.0)
                    .child(el().size(6.0, 6.0).radius(3.0).fill(color))
                    .child(text(label).font(ty_label()).color(color).nowrap())
            }));
    (bars, footer)
}

fn chart_summary(chart: &Chart, unit: format::TempUnit) -> Vec<String> {
    let number = |n| match chart.metric.as_str() {
        "celsius" | "current_celsius" | "current_temp" => format::temp(n, unit),
        "percent" => format::percent(n),
        "watts" | "power_watts" => format::power(n),
        "lux" => format::lux(n),
        "ppm" => format::ppm(n),
        "kwh" | "energy_kwh" | "solar_kwh" | "consumption_kwh" | "grid_export_kwh" | "grid_import_kwh" => {
            format!("{n:.2} kWh")
        }
        _ => format!("{n:.2}"),
    };
    let mut summary = vec![format!("Min {}", number(chart.low)), format!("Max {}", number(chart.high))];
    if let Some(total) = chart.total {
        summary.push(format!("Total {}", number(total)));
    }
    summary
}
