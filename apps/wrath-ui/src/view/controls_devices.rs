//! Controls for the device kinds beyond lights, switches, locks and doors: alarm panels,
//! thermostat modes and ranges, color, fans, media, vacuums, irrigation, printers, cameras.
//!
//! Every control here reads a [`DeviceView`] from the pure mapping in `crate::devices` and sends
//! [`DeviceMsg`]s; nothing here decides what a payload means.

use rune::{Align, Color, El, Icon, Key, KeyEvent, TextStyle, Tx, col, el, icon, row, text};
use super::{Kit, surface};
use rune_theme_opencode::icons;

use crate::devices::command::{ArmMode, DeviceAction};
use crate::devices::format;
use crate::devices::model::{
    AlarmDialect, AlarmState, Detail, DeviceKind, DeviceView, HelperView, MediaState, Presence,
    ThermoMode, Tone, helper_number_text,
};
use crate::devices::ui::{DeviceMsg, Setpoint};
use crate::protocol::ThingRecord;
use crate::state::{Msg, State, dispatch};
use crate::view::controls::{
    CoverBadgeTone, cover_status_badge_keyed, pill_action_button,
};

/// Numbers people read at a glance: tabular figures so digits never shift as they change.
pub(super) const fn ty_value() -> TextStyle {
    TextStyle::new(13.0, 500.0).lh(18.0).features("'tnum' 1")
}

pub(super) const fn ty_label() -> TextStyle {
    TextStyle::new(12.0, 500.0).lh(16.0)
}

pub(super) fn send(path: &str, action: DeviceAction) -> impl Fn(&mut State, &mut Tx) + 'static {
    let path = path.to_owned();
    move |s: &mut State, tx: &mut Tx| {
        dispatch(
            s,
            Msg::Device(DeviceMsg::Run {
                path: path.clone(),
                action: action.clone(),
            }),
            tx,
        )
    }
}

fn device_msg(msg: DeviceMsg) -> impl Fn(&mut State, &mut Tx) + 'static {
    move |s: &mut State, tx: &mut Tx| dispatch(s, Msg::Device(msg.clone()), tx)
}

/// Color for a fact's tone. Neutral facts stay muted.
pub(super) fn tone_color(k: &Kit, dark: bool, tone: Tone) -> Color {
    match tone {
        Tone::Neutral => k.c.text_muted,
        Tone::Warning => super::signal_warn(k, dark),
        Tone::Danger => super::signal_danger(k),
    }
}

/// Read-only value text for the control slot.
fn readout(k: &Kit, dark: bool, key: String, value: &str, tone: Tone) -> El {
    text(value)
        .key(key)
        .font(ty_value())
        .color(match tone {
            Tone::Neutral => k.c.text_base,
            other => tone_color(k, dark, other),
        })
        .min_w(0.0)
        .shrink()
        .truncate()
}

fn badge(k: &Kit, dark: bool, key: String, label: &str, tone: Tone) -> El {
    let tone = match tone {
        Tone::Neutral => CoverBadgeTone::Resting,
        Tone::Warning => CoverBadgeTone::Warning,
        Tone::Danger => CoverBadgeTone::Critical,
    };
    cover_status_badge_keyed(k, dark, key, label, tone)
}

fn button(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    primary: bool,
    disabled: bool,
    on_press: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    pill_action_button(k, dark, key, label, None, primary, disabled, on_press)
}

fn icon_button(
    k: &Kit,
    dark: bool,
    key: String,
    label: &str,
    glyph: &'static Icon,
    disabled: bool,
    on_press: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    let face = k.ctrl_h();
    let size = k.target_size(face);
    let mut b = el()
        .key(key)
        .role("button")
        .label(label)
        .disabled(disabled)
        .focusable(!disabled)
        .size(size, size)
        .radius(surface::R_CTRL).continuous_corners()
        .center()
        .hover(k.c.hover)
        .press(k.c.pressed)
        .child(surface::icon_face(face, dark).child(
            icon(glyph, 13.0).color(if disabled { k.c.icon_faint } else { k.c.icon_base }).a11y_hidden(),
        ));
    if !disabled {
        b = b.on_press(on_press);
    }
    b
}

/// A `−  value  +` stepper sharing the thermostat pill's geometry.
#[allow(clippy::too_many_arguments)]
fn stepper(
    k: &Kit,
    dark: bool,
    key: String,
    value: &str,
    noun: &str,
    width: f32,
    disabled: bool,
    on_dec: impl Fn(&mut State, &mut Tx) + 'static,
    on_inc: impl Fn(&mut State, &mut Tx) + 'static,
) -> El {
    let face = k.cap_h();
    let size = k.target_size(face);
    let cap = |suffix: &str, label: String, glyph: &'static Icon| {
        let mut c = el()
            .key(format!("{key}-{suffix}"))
            .role("button")
            .label(label)
            .disabled(disabled)
            .focusable(!disabled)
            .size(size, size)
            .radius(surface::R_CTRL).continuous_corners()
            .center()
            .hover(k.c.hover)
            .press(k.c.pressed)
            .child(surface::icon_face(face, dark).radius(k.cap_radius()).child(
                icon(glyph, 12.0).color(if disabled { k.c.icon_faint } else { k.c.icon_base }).a11y_hidden(),
            ));
        if disabled {
            c = c.a11y_hidden();
        }
        c
    };
    let mut dec = cap("dec", format!("Decrease {noun}"), &icons::MINUS);
    let mut inc = cap("inc", format!("Increase {noun}"), &icons::PLUS);
    if !disabled {
        dec = dec.on_press(on_dec);
        inc = inc.on_press(on_inc);
    }
    let tray = if k.narrow { row().w_full() } else { row().w(width) };
    k.segment_track(tray)
        .key(key)
        .role("group")
        .label(format!("{noun} {value}"))
        .child(dec.justify_start())
        .child(
            text(value)
                .grow(1.0)
                .font(ty_value())
                .color(if disabled { k.c.text_faint } else { k.c.text_base })
                .align(Align::Center)
                .nowrap(),
        )
        .child(inc.justify_end())
}

/// A row of mutually exclusive choices; the active one is filled.
pub(super) fn segmented(k: &Kit, key: String, label: &str, options: Vec<Segment>, stretch: bool) -> El {
    let group = if k.narrow { row().w_full().flex_wrap() } else if stretch { row().w_full() } else { row() };
    options.into_iter().fold(
        k.segment_track(group.key(key.clone()).role("radiogroup").label(label)),
        |r, seg| {
            let ink = if seg.active {
                k.c.text_base
            } else if seg.disabled {
                k.c.text_faint
            } else {
                k.c.text_muted
            };
            let font = if k.compact_phone {
                TextStyle::new(11.0, 500.0).lh(15.0)
            } else {
                k.ty.text_xsmall
            };
            let caption = text(&seg.label).font(font).color(ink).truncate().shrink().a11y_hidden();
            let mut item = k
                .segment(seg.active, if k.narrow { 0.0 } else { 12.0 }, caption)
                .key(format!("{key}-{}", seg.label.to_ascii_lowercase().replace(' ', "-")))
                .role("radio")
                .label(seg.label.clone())
                .checked(seg.active)
                .disabled(seg.disabled)
                .focusable(!seg.disabled);
            if k.narrow || stretch {
                // Reserve extra space for long source names in the smallest column.
                let weight = if k.compact_phone { seg.label.chars().count().max(8) as f32 } else { 1.0 };
                item = item.flex_basis(0.0).grow(weight).min_w(k.min_target());
            } else {
                item = item.min_w(46.0);
            }
            if !seg.disabled && !seg.active {
                item = item.on_press(seg.on_press);
            }
            r.child(item)
        },
    )
}

type PressHandler = Box<dyn Fn(&mut State, &mut Tx)>;

pub(super) struct Segment {
    pub(super) label: String,
    pub(super) active: bool,
    pub(super) disabled: bool,
    pub(super) on_press: PressHandler,
}

impl Segment {
    pub(super) fn new(label: impl Into<String>, active: bool, on_press: impl Fn(&mut State, &mut Tx) + 'static) -> Self {
        Self {
            label: label.into(),
            active,
            disabled: false,
            on_press: Box::new(on_press),
        }
    }
}

pub(super) const DETAIL_INSET: f32 = 78.0;

/// One labelled line inside a detail strip (`Mode  [Off Heat Cool Auto]`).
pub(super) fn labeled(k: &Kit, label: &str, control: El) -> El {
    row().w_full().center_y().gap(10.0)
        .child(text(label).w(DETAIL_INSET - 10.0).font(ty_label()).color(k.c.text_muted).truncate())
        .child(row().grow(1.0).min_w(0.0).center_y().child(control))
}

pub(super) fn strip(key: String, label: &str) -> El {
    col()
        .key(key)
        .role("group")
        .label(label)
        .w_full()
        .px(16.0)
        .pb(12.0)
        .gap(8.0)
}

/// `true` when a row has extra controls behind its disclosure.
pub(super) fn has_details(view: &DeviceView) -> bool {
    if !view.operable() {
        return false;
    }
    if view.can_identify {
        return true;
    }
    match &view.detail {
        Detail::Light(l) => l.supports_ct || l.supports_color,
        Detail::Thermostat(_) => true,
        Detail::Media(m) => m.muted.is_some() || m.volume.is_some() || !m.sources.is_empty(),
        Detail::Valve(_) => true,
        Detail::Printer(_) => true,
        _ => false,
    }
}

/// The control for a number, a choice, a counter or a timer that lives in the hub: the same
/// stepper, segmented choice and buttons the other kinds use.
fn helper_control(
    k: &Kit,
    dark: bool,
    path: &str,
    name: &str,
    helper: &HelperView,
    busy: bool,
    slot_w: f32,
) -> El {
    let no_value = || crate::protocol::NO_DATA.to_owned();
    match helper {
        HelperView::Number { value, unit, .. } => stepper(
            k,
            dark,
            format!("number-{path}"),
            &value.map_or_else(no_value, |v| helper_number_text(v, unit.as_deref())),
            name,
            128.0_f32.min(slot_w),
            busy || value.is_none(),
            send(path, DeviceAction::NumberStep { up: false }),
            send(path, DeviceAction::NumberStep { up: true }),
        ),
        HelperView::Choice { option, options } if !options.is_empty() && options.len() <= 4 => {
            let segments = options
                .iter()
                .map(|choice| {
                    let mut seg = Segment::new(
                        crate::devices::model::humanize_word(choice),
                        option.as_deref() == Some(choice.as_str()),
                        send(path, DeviceAction::ChooseOption(choice.clone())),
                    );
                    seg.disabled = busy;
                    seg
                })
                .collect();
            segmented(k, format!("choice-{path}"), name, segments, false)
        }
        HelperView::Choice { option, .. } => stepper(
            k,
            dark,
            format!("choice-{path}"),
            &option.as_deref().map_or_else(no_value, crate::devices::model::humanize_word),
            name,
            160.0_f32.min(slot_w),
            busy || option.is_none(),
            send(path, DeviceAction::ChooseStep { next: false }),
            send(path, DeviceAction::ChooseStep { next: true }),
        ),
        HelperView::Counter { value } => stepper(
            k,
            dark,
            format!("counter-{path}"),
            &value.map_or_else(no_value, |v| v.to_string()),
            name,
            128.0_f32.min(slot_w),
            busy || value.is_none(),
            send(path, DeviceAction::CountDown),
            send(path, DeviceAction::CountUp),
        ),
        HelperView::Timer { phase, .. } => {
            let mut r = row().key(format!("timer-actions-{path}")).center_y().gap(6.0);
            match phase.as_deref() {
                Some("active") => {
                    r = r
                        .child(button(k, dark, format!("timer-pause-{path}"), "Pause", false, busy, send(path, DeviceAction::TimerPause)))
                        .child(button(k, dark, format!("timer-cancel-{path}"), "Cancel", false, busy, send(path, DeviceAction::TimerCancel)));
                }
                Some("paused") => {
                    r = r
                        .child(button(k, dark, format!("timer-resume-{path}"), "Resume", false, busy, send(path, DeviceAction::TimerResume)))
                        .child(button(k, dark, format!("timer-cancel-{path}"), "Cancel", false, busy, send(path, DeviceAction::TimerCancel)));
                }
                _ => {
                    r = r.child(button(k, dark, format!("timer-start-{path}"), "Start", false, busy, send(path, DeviceAction::TimerStart)));
                }
            }
            r
        }
    }
}

/// The control-slot element for kinds this module owns, or `None` to use the original control.
pub(super) fn slot_control(
    s: &State,
    k: &Kit,
    dark: bool,
    thing: &ThingRecord,
    view: &DeviceView,
    name: &str,
    slot_w: f32,
) -> Option<El> {
    let path = thing.primary_path.as_str();
    let busy = s.devices.pending.contains_key(path);
    if !view.operable() {
        return Some(el().key(format!("slot-empty-{path}")).a11y_hidden());
    }
    let no_data = view.presence == Presence::NoData;
    match &view.detail {
        Detail::Switch { on: None } | Detail::Light(crate::devices::model::LightView { on: None, level: None, .. }) => {
            // Unknown power: offer both, assert neither.
            Some(
                row()
                    .key(format!("power-unknown-{path}"))
                    .gap(6.0)
                    .child(button(k, dark, format!("power-off-{path}"), "Off", false, busy, send(path, DeviceAction::TurnOff)))
                    .child(button(k, dark, format!("power-on-{path}"), "On", false, busy, send(path, DeviceAction::TurnOn))),
            )
        }
        Detail::Helper(helper) => Some(helper_control(k, dark, path, name, helper, busy, slot_w)),
        Detail::Lock(lock) if lock.locked.is_none() => Some(badge(
            k,
            dark,
            format!("lock-badge-{path}"),
            if lock.jammed { "Jammed" } else { "Unknown" },
            if lock.jammed { Tone::Warning } else { Tone::Neutral },
        )),
        Detail::Fan(fan) => {
            let speed = if fan.on == Some(false) { 0.0 } else { fan.speed.unwrap_or(0.0) };
            let level = |pct: f64| if pct <= 0.0 { 0 } else if pct <= 34.0 { 1 } else if pct <= 67.0 { 2 } else { 3 };
            let current = if fan.on.is_none() && fan.speed.is_none() { None } else { Some(level(speed)) };
            let opts = [("Off", 0.0), ("Low", 33.0), ("Med", 66.0), ("High", 100.0)]
                .into_iter()
                .enumerate()
                .map(|(i, (label, pct))| {
                    let mut seg = Segment::new(label, current == Some(i), send(path, DeviceAction::SetFanSpeed(pct)));
                    seg.disabled = busy;
                    seg
                })
                .collect();
            Some(segmented(k, format!("fan-speed-{path}"), &format!("{name} speed"), opts, false))
        }
        Detail::Thermostat(t) => {
            let unit = s.devices.unit;
            if no_data {
                return Some(el().key(format!("slot-empty-{path}")).a11y_hidden());
            }
            if t.mode == Some(ThermoMode::Off) {
                return Some(readout(k, dark, format!("thermo-readout-{path}"), "Off", Tone::Neutral));
            }
            if let Some((h, c)) = t.range {
                return Some(readout(
                    k,
                    dark,
                    format!("thermo-readout-{path}"),
                    &format!(
                        "{}–{}{}",
                        format::temp_number(h, unit),
                        format::temp_number(c, unit),
                        unit.suffix()
                    ),
                    Tone::Neutral,
                ));
            }
            let value = t
                .target_c
                .map(|c| format::temp(c, unit))
                .unwrap_or_else(|| crate::protocol::NO_DATA.to_owned());
            if s.devices.expanded.contains(path) {
                return Some(readout(k, dark, format!("thermo-readout-{path}"), &value, Tone::Neutral));
            }
            Some(stepper(
                k,
                dark,
                format!("thermo-target-{path}"),
                &value,
                &format!("{name} target temperature"),
                128.0_f32.min(slot_w),
                busy || t.target_c.is_none(),
                device_msg(DeviceMsg::StepThermostat { path: path.to_owned(), which: Setpoint::Target, steps: -1 }),
                device_msg(DeviceMsg::StepThermostat { path: path.to_owned(), which: Setpoint::Target, steps: 1 }),
            ))
        }
        Detail::Media(m) => {
            if !m.transport {
                let word = match m.state {
                    Some(MediaState::Off) => "Off",
                    Some(_) => "On",
                    None => crate::protocol::NO_DATA,
                };
                return Some(readout(k, dark, format!("media-readout-{path}"), word, Tone::Neutral));
            }
            let playing = m.state == Some(MediaState::Playing);
            let off = m.state == Some(MediaState::Off);
            let play = button(
                k, dark, format!("media-play-{path}"), if playing { "Pause" } else { "Play" },
                false, busy, send(path, if playing { DeviceAction::MediaPause } else { DeviceAction::MediaPlay }),
            );
            let playback = if k.narrow { row().w_full() } else { row().gap(6.0) };
            Some(
                playback
                    .key(format!("media-transport-{path}"))
                    .center_y()
                    .child(icon_button(k, dark, format!("media-prev-{path}"), "Previous track", &icons::CHEVRON_LEFT, busy || off, send(path, DeviceAction::MediaPrevious)).justify_start())
                    .child(if k.narrow { play.grow(1.0) } else { play.min_w(64.0) })
                    .child(icon_button(k, dark, format!("media-next-{path}"), "Next track", &icons::CHEVRON_RIGHT, busy || off, send(path, DeviceAction::MediaNext)).justify_end()),
            )
        }
        Detail::Vacuum(v) => {
            let state = v.state.as_deref();
            let mut r = row().key(format!("vacuum-actions-{path}")).center_y().gap(6.0);
            if state == Some("cleaning") {
                r = r.child(button(k, dark, format!("vacuum-pause-{path}"), "Pause", false, busy, send(path, DeviceAction::VacuumPause)));
            } else {
                r = r.child(button(k, dark, format!("vacuum-start-{path}"), if state == Some("paused") { "Resume" } else { "Start" }, false, busy || no_data, send(path, DeviceAction::VacuumStart)));
            }
            if !matches!(state, Some("docked" | "returning")) {
                r = r.child(button(k, dark, format!("vacuum-dock-{path}"), "Dock", false, busy || no_data, send(path, DeviceAction::VacuumDock)));
            }
            Some(r)
        }
        Detail::Valve(v) => {
            let confirming = s.devices.confirm.as_ref().is_some_and(|c| c.path == path);
            if v.open == Some(true) {
                return Some(button(k, dark, format!("valve-stop-{path}"), "Stop", false, busy || confirming, send(path, DeviceAction::ValveStop)));
            }
            let minutes = s.devices.valve_minutes(path);
            Some(button(
                k,
                dark,
                format!("valve-run-{path}"),
                &format!("Run {minutes} min"),
                false,
                busy || confirming,
                send(path, DeviceAction::ValveRun { minutes }),
            ))
        }
        Detail::Irrigation(i) => {
            if i.zones_running.unwrap_or(0) > 0 {
                return Some(button(k, dark, format!("irrigation-stop-{path}"), "Stop all", false, busy, send(path, DeviceAction::IrrigationStopAll)));
            }
            Some(el().key(format!("slot-empty-{path}")).a11y_hidden())
        }
        Detail::Alarm(a) => {
            // Armed, arming, pending or triggered: the one thing to do is disarm (two steps).
            // Disarmed: the arm modes sit in the strip beneath the row.
            let keypad_open = s.devices.keypad.as_ref().is_some_and(|kp| kp.path == path);
            // While its confirm is open, the answer is in the confirm, not another press here.
            let confirming = s.devices.confirm.as_ref().is_some_and(|c| c.path == path);
            match a.state {
                Some(state)
                    if state.is_armed_or_active()
                        && a.dialect != AlarmDialect::None
                        && !keypad_open =>
                {
                    Some(button(
                        k,
                        dark,
                        format!("alarm-disarm-{path}"),
                        "Disarm",
                        false,
                        busy || confirming,
                        send(path, DeviceAction::AlarmDisarm),
                    ))
                }
                _ => Some(el().key(format!("slot-empty-{path}")).a11y_hidden()),
            }
        }
        Detail::Printer(p) => {
            let state = p.state.as_deref();
            if matches!(state, Some("printing" | "paused" | "preparing")) {
                let paused = state == Some("paused");
                return Some(
                    row()
                        .key(format!("printer-actions-{path}"))
                        .gap(6.0)
                        .child(button(
                            k,
                            dark,
                            format!("printer-pause-{path}"),
                            if paused { "Resume" } else { "Pause" },
                            false,
                            busy,
                            send(path, if paused { DeviceAction::PrinterResume } else { DeviceAction::PrinterPause }),
                        ))
                        .child(button(
                            k,
                            dark,
                            format!("printer-cancel-{path}"),
                            "Cancel",
                            false,
                            busy || s.devices.confirm.as_ref().is_some_and(|c| c.path == path),
                            send(path, DeviceAction::PrinterCancel),
                        )),
                );
            }
            Some(el().key(format!("slot-empty-{path}")).a11y_hidden())
        }
        Detail::Camera(_) => Some(readout(
            k,
            dark,
            format!("camera-readout-{path}"),
            view.readout.as_deref().unwrap_or(""),
            Tone::Neutral,
        )),
        Detail::Sensor | Detail::None if matches!(view.kind, DeviceKind::Sensor | DeviceKind::Other) => {
            if let Some(inline) = super::gauges::sensor_visual(s, k, thing, view).and_then(|v| v.inline_desktop) {
                if k.narrow && s.devices.expanded.contains(path) {
                    return Some(el().key(format!("slot-empty-{path}")).a11y_hidden());
                }
                return Some(inline);
            }
            let tone = view.alert.as_ref().map_or(Tone::Neutral, |a| a.tone);
            Some(readout(
                k,
                dark,
                format!("readout-{path}"),
                view.readout.as_deref().unwrap_or(""),
                if tone == Tone::Danger { Tone::Danger } else { Tone::Neutral },
            ))
        }
        _ => None,
    }
}

pub(super) struct RowLayout {
    pub wide_row: bool,
    pub linked: Option<El>,
    pub level: Option<El>,
}

fn split_columns(k: &Kit, left: El, right: El) -> El {
    row().w_full().px(16.0).pb(12.0).gap(24.0)
        .child(left.px(0.0).pb(0.0).flex_basis(0.0).grow(1.0).min_w(0.0))
        .child(el().w(1.0).fill(surface::hairline(k.dark)))
        .child(right.flex_basis(0.0).grow(1.15).min_w(0.0))
}

/// Strips shown beneath a row: the alarm's actions, the critical confirm, the keypad, the
/// expanded details, and the last failure.
pub(super) fn strips(
    s: &State, k: &Kit, thing: &ThingRecord, view: &DeviceView, name: &str, layout: RowLayout,
) -> Vec<El> {
    let dark = k.dark;
    let RowLayout { wide_row, linked, level } = layout;
    let path = thing.primary_path.as_str();
    let mut out = Vec::new();
    let keypad_open = s.devices.keypad.as_ref().is_some_and(|kp| kp.path == path);

    if let Detail::Alarm(a) = &view.detail
        && view.operable()
        && a.dialect != AlarmDialect::None
        && !keypad_open
        && a.state == Some(AlarmState::Disarmed)
    {
        out.push(alarm_actions(s, k, dark, path, name));
    }
    if let Some(confirm) = s.devices.confirm.as_ref().filter(|c| c.path == path)
        && let Some((question, confirm_label)) = confirm.action.confirm_copy(name)
    {
        out.push(confirm_strip(k, dark, path, &question, confirm_label, confirm.action.clone()));
    }
    if keypad_open && let Some(kp) = s.devices.keypad.as_ref() {
        out.push(keypad(k, dark, path, name, &kp.action, kp.digits.len()));
    }
    if s.devices.expanded.contains(path) {
        let air_quality = super::gauges::read_air_quality(s, path);
        let energy_daily = super::gauges::read_energy_daily(s, path);
        let has_hist = !matches!(view.detail, Detail::Camera(_))
            && crate::devices::history::supports_history(view.kind, thing);
        let split_thermo = wide_row && view.kind == DeviceKind::Thermostat && has_details(view);
        let split_energy = wide_row && !split_thermo && energy_daily.is_some() && has_hist;
        let split_air = wide_row && !split_thermo && !split_energy && air_quality.is_some() && has_hist;
        let split = split_thermo || split_energy || split_air;
        let history = || super::history::history_strip(s, k, thing, &view.detail, split);
        if has_details(view) {
            let controls = details(s, k, path, name, view, wide_row, level);
            out.push(if split_thermo { split_columns(k, controls, history()) } else { controls });
        }
        if let Some(ed) = &energy_daily {
            let panel = super::gauges::energy_daily_panel(k, path, ed, split_energy);
            out.push(if split_energy { split_columns(k, panel, history()) } else { panel });
        }
        if let Some(aq) = air_quality {
            let panel = super::gauges::air_quality_panel(k, path, aq, split_air);
            out.push(if split_air { split_columns(k, panel, history()) } else { panel });
        }
        if matches!(view.detail, Detail::Camera(_)) {
            out.push(camera_strip(s, k, dark, thing));
        } else if !split && has_hist {
            out.push(history());
        }
        out.extend(linked);
        let editing_room_or_name = s.rooms.picker.as_ref().is_some_and(|p| p.path == path)
            || s.rooms.rename.as_ref().is_some_and(|r| r.path == path);
        let settings_open = !k.narrow || s.devices.settings_expanded.contains(path) || editing_room_or_name;
        if settings_open {
            out.push(super::rooms::device_strip(s, k, dark, thing, wide_row));
        }
        if k.narrow {
            let toggle_path = path.to_owned();
            out.push(
                row()
                    .w_full()
                    .px(16.0)
                    .pb(if matches!(view.kind, DeviceKind::GarageDoor | DeviceKind::Lock) { 4.0 } else { 10.0 })
                    .justify_end()
                    .child(
                        pill_action_button(
                            k,
                            dark,
                            format!("device-settings-toggle-{path}"),
                            if settings_open { "Done" } else { "Settings" },
                            if settings_open { None } else { Some(&icons::SETTINGS_GEAR) },
                            false,
                            false,
                            move |s: &mut State, tx| {
                                dispatch(s, Msg::Device(DeviceMsg::ToggleSettings(toggle_path.clone())), tx);
                            },
                        )
                        .label(if settings_open {
                            format!("Hide settings for {name}")
                        } else {
                            format!("Room and name settings for {name}")
                        }),
                    ),
            );
        }
    }
    if let Some(failure) = s.devices.failures.get(path) {
        out.push(failure_line(k, dark, path, failure));
    }
    out
}

fn camera_strip(s: &State, k: &Kit, dark: bool, thing: &ThingRecord) -> El {
    let path = thing.primary_path.clone();
    let snapshot = s.snapshots.get(&path).filter(|entry| entry.device_id == thing.thing_id.id);
    let image = snapshot.and_then(|entry| entry.image.as_ref());
    let loading = snapshot.is_some_and(|entry| entry.loading)
        || image.is_some_and(|image| !image.is_ready() && image.error().is_none());
    let body = strip(format!("camera-{path}"), "Camera snapshot");
    let frame = image.filter(|i| i.error().is_none() && i.size().is_some());
    let body = if let Some(image) = frame {
        body.child(el().key(format!("camera-frame-{path}"))
            .w_full().max_w(448.0).h(if k.narrow { 176.0 } else { 252.0 })
            .fill(surface::chrome(dark)).radius(surface::R_INNER).continuous_corners()
            .clip_rounded(surface::R_INNER)
            .role("img").label(format!("{} snapshot", s.device_name(&path)))
            .pixels_fit(image.pixels(), rune::SurfaceFit::Fit))
    } else { body };
    let label = match snapshot {
        _ if loading => "Loading snapshot…".to_owned(),
        Some(entry) if frame.is_some() => format!("Loaded at {}", s.clock_at_home_ms(entry.loaded_at_ms)),
        Some(_) => "Couldn't load the snapshot.".to_owned(),
        None if s.connection().is_demo() => "Snapshots aren't available in the demo.".to_owned(),
        None => "No snapshot available".to_owned(),
    };
    body.child(row().w_full().max_w(448.0).center_y().gap(8.0)
        .child(text(label).key(format!("camera-status-{path}")).role("status")
            .font(ty_label()).color(k.c.text_muted).min_w(0.0).grow(1.0).wrap())
        .child(button(k, dark, format!("camera-refresh-{path}"), "Refresh", false, loading || s.connection().is_demo(),
            move |s, tx| dispatch(s, Msg::RefreshCamera(path.clone()), tx))))
}

fn alarm_actions(s: &State, k: &Kit, dark: bool, path: &str, name: &str) -> El {
    let busy = s.devices.pending.contains_key(path);
    let mut r = row().w_full().center_y().gap(8.0).flex_wrap().justify_end();
    r = r.child(text("Arm").font(ty_label()).color(k.c.text_muted).grow(1.0));
    for mode in ArmMode::ALL {
        r = r.child(button(
            k,
            dark,
            format!("alarm-arm-{}-{path}", mode.label().to_ascii_lowercase()),
            mode.label(),
            false,
            busy,
            send(path, DeviceAction::AlarmArm(mode)),
        ));
    }
    strip(format!("alarm-actions-{path}"), &format!("{name} actions"))
        .child(el().w_full().h(1.0).fill(surface::hairline(dark)).a11y_hidden())
        .child(r)
}

/// The second step of a critical action, matching the lock and door confirm strips.
fn confirm_strip(k: &Kit, dark: bool, path: &str, question: &str, confirm_label: &str, action: DeviceAction) -> El {
    let p = path.to_owned();
    let layout = if k.narrow { col() } else { row().center_y().flex_wrap().justify_between() };
    surface::confirmation(layout, dark)
        .key(format!("device-confirm-{path}"))
        .role("group")
        .label(question)
        .px(16.0)
        .pb(12.0)
        .gap(8.0)
        .on_escape(device_msg(DeviceMsg::CancelConfirm))
        .child(
            text(question)
                .min_w(0.0).shrink()
                .font(k.ty.text_xsmall)
                .color(k.c.text_muted)
                .wrap(),
        )
        .child(
            row()
                .justify_end()
                .gap(8.0)
                .flex_wrap()
                .child(pill_action_button(
                    k,
                    dark,
                    format!("device-confirm-cancel-{path}"),
                    "Not now",
                    None,
                    false,
                    false,
                    device_msg(DeviceMsg::CancelConfirm),
                ))
                .child(pill_action_button(
                    k,
                    dark,
                    format!("device-confirm-yes-{path}"),
                    confirm_label,
                    Some(&icons::CHEVRON_RIGHT),
                    true,
                    false,
                    device_msg(DeviceMsg::Confirm { path: p, action }),
                )),
        )
}

/// The alarm keypad: masked code, digits, and the action it completes.
fn keypad(k: &Kit, dark: bool, path: &str, name: &str, action: &DeviceAction, entered: usize) -> El {
    let verb = match action {
        DeviceAction::AlarmDisarm => "Disarm".to_owned(),
        DeviceAction::AlarmArm(m) => format!("Arm {}", m.label().to_lowercase()),
        _ => "Continue".to_owned(),
    };
    let dots: String = if entered == 0 {
        format!("Enter your code to {}", verb.to_lowercase())
    } else {
        "•".repeat(entered)
    };
    let gap = 8.0;
    let key_width = if k.narrow { 76.0 } else { 68.0 };
    let width = key_width * 3.0 + gap * 2.0;
    let key_cell = |label: &str, msg: DeviceMsg, a11y: String| {
        k.outset(el(), false)
            .key(format!("keypad-{}-{path}", label.to_ascii_lowercase()))
            .role("button")
            .label(a11y)
            .focusable(false)
            .w(key_width)
            .radius(surface::R_CTRL).continuous_corners()
            .press_scale(0.97)
            .center()
            .hover(k.c.hover)
            .press(k.c.pressed)
            .on_press(device_msg(msg))
            .child(text(label.to_owned()).font(ty_value()).color(k.c.text_base).a11y_hidden())
    };
    let mut grid = col().gap(if k.narrow { 0.0 } else { gap });
    for line in [["1", "2", "3"], ["4", "5", "6"], ["7", "8", "9"]] {
        let mut r = row().gap(gap);
        for d in line {
            let c = d.chars().next().unwrap_or('0');
            r = r.child(key_cell(d, DeviceMsg::KeypadDigit(c), d.to_owned()));
        }
        grid = grid.child(r);
    }
    grid = grid.child(
        row()
            .gap(gap)
            .child(el().w(key_width).h(k.hit_h()).a11y_hidden())
            .child(key_cell("0", DeviceMsg::KeypadDigit('0'), "0".to_owned()))
            .child(key_cell("⌫", DeviceMsg::KeypadBackspace, "Delete last digit".to_owned())),
    );

    strip(format!("keypad-{path}"), &format!("Code for {name}"))
        .items_center()
        .focusable(true)
        .on_key(move |s: &mut State, ev: &KeyEvent, tx: &mut Tx| {
            let msg = match &ev.key {
                Key::Text(t) => t.chars().next().filter(char::is_ascii_digit).map(DeviceMsg::KeypadDigit),
                Key::Backspace => Some(DeviceMsg::KeypadBackspace),
                Key::Enter => Some(DeviceMsg::KeypadSubmit),
                Key::Escape => Some(DeviceMsg::KeypadCancel),
                _ => None,
            };
            match msg {
                Some(m) => {
                    dispatch(s, Msg::Device(m), tx);
                    true
                }
                None => false,
            }
        })
        .child(
            surface::style_segment_track(row(), dark)
                .w(width).h(k.ctrl_h()).center()
                .child(
                    text(dots)
                        .key(format!("keypad-code-{path}"))
                        .align(Align::Center)
                        .font(if entered == 0 { k.ty.text_xsmall } else { TextStyle::new(16.0, 600.0).lh(20.0).tracking(4.0) })
                        .color(if entered == 0 { k.c.text_muted } else { k.c.text_base }),
                ),
        )
        .child(grid)
        .child(
            row().w(width).gap(gap)
                .child(pill_action_button(
                    k,
                    dark,
                    format!("keypad-cancel-{path}"),
                    "Cancel",
                    None,
                    false,
                    false,
                    device_msg(DeviceMsg::KeypadCancel),
                ).flex_basis(0.0).grow(1.0))
                .child(pill_action_button(
                    k,
                    dark,
                    format!("keypad-submit-{path}"),
                    &verb,
                    None,
                    true,
                    entered < 4,
                    device_msg(DeviceMsg::KeypadSubmit),
                ).flex_basis(0.0).grow(1.0)),
        )
}

pub(super) fn failure_line(k: &Kit, dark: bool, path: &str, message: &str) -> El {
    surface::alert_card(row(), dark, false)
        .key(format!("device-failure-{path}"))
        .role("alert")
        .label(message.to_owned())
        .mx(16.0).mb(12.0)
        .pl(18.0).pr(8.0).py(6.0)
        .center_y()
        .gap(8.0)
        .child(
            text(message.to_owned())
                .grow(1.0)
                .min_w(0.0)
                .font(k.ty.text_xsmall)
                .color(tone_color(k, dark, Tone::Danger))
                .wrap(),
        )
        .child(
            k.icon_action(&icons::CLOSE_SMALL, "Dismiss message")
                .key(format!("device-failure-dismiss-{path}"))
                .on_press(device_msg(DeviceMsg::DismissFailure(path.to_owned()))),
        )
}

/// White temperatures offered on a tunable bulb.
const WHITES: [(&str, u32); 4] = [("Candle", 2200), ("Warm", 2700), ("Neutral", 4000), ("Daylight", 6500)];

/// Smooth continuous HSV circular color wheel built from a GPU conic hue disc and a radial
/// white center diffuser, with a draggable thumb indicator.
fn color_wheel_control(
    k: &Kit,
    dark: bool,
    path: &str,
    name: &str,
    current: Option<(f64, f64)>,
    busy: bool,
) -> El {
    let diameter: f32 = if k.narrow { 152.0 } else { 136.0 };
    let radius = diameter / 2.0;
    let thumb: f32 = 18.0;
    let (cur_hue, cur_sat) = current
        .filter(|(_, s)| *s >= 0.02)
        .unwrap_or((36.0, 0.0));
    let angle = (cur_hue as f32).to_radians();
    let track_r = (radius - thumb * 0.5 - 2.0).max(1.0);
    let dist = (cur_sat.clamp(0.0, 1.0) as f32) * track_r;
    let tx_pos = radius + dist * angle.sin() - thumb * 0.5;
    let ty_pos = radius - dist * angle.cos() - thumb * 0.5;
    let thumb_fill = if cur_sat >= 0.02 {
        super::surface::hsv_to_color(cur_hue, cur_sat)
    } else {
        super::surface::srgba(255, 252, 245, 1.0)
    };
    let path_drag = path.to_owned();
    let path_key = path.to_owned();
    let desc = if cur_sat >= 0.02 {
        format!("{}, {}% saturation", crate::devices::model::color_name(cur_hue, cur_sat), (cur_sat * 100.0).round() as u32)
    } else {
        "White".to_owned()
    };
    let wheel_stops: [(f32, rune::Color); 13] = std::array::from_fn(|i| {
        (i as f32 / 12.0, surface::hsv_to_color(i as f64 * 30.0, 0.88))
    });
    let mut disc = el()
        .key(format!("light-color-wheel-{path}"))
        .role("slider")
        .label(format!("{name} color"))
        .description(desc)
        .focusable(!busy)
        .size(diameter, diameter)
        .radius(radius)
        .conic_gradient([0.5, 0.5], 0.0, wheel_stops)
        .child(
            el().absolute(0.0, 0.0)
                .size(diameter, diameter)
                .radius(radius)
                .radial_gradient(
                    [0.5, 0.5],
                    radius,
                    [
                        (0.0, super::surface::srgba(255, 255, 255, 1.0)),
                        (0.18, super::surface::srgba(255, 255, 255, 0.78)),
                        (1.0, Color::TRANSPARENT),
                    ],
                )
                .a11y_hidden(),
        )
        .child(
            el().key(format!("light-color-thumb-{path}"))
                .absolute(tx_pos, ty_pos)
                .size(thumb, thumb)
                .radius(thumb / 2.0)
                .fill(thumb_fill)
                .border(2.0, if cur_sat < 0.28 { surface::srgba(28, 28, 30, 0.90) } else { surface::srgba(250, 249, 246, 0.98) })
                .box_shadow(rune::Shadow {
                    x: 0.0,
                    y: 2.0,
                    blur: 1.5,
                    spread: 0.0,
                    color: super::surface::srgba(0, 0, 0, 0.25),
                    inset: false,
                })
                .a11y_hidden(),
        );
    if !busy {
        disc = disc
            .on_drag(move |s: &mut State, d: &mut rune::Drag, tx: &mut Tx| {
                let cx = d.w.max(1.0) * 0.5;
                let cy = d.h.max(1.0) * 0.5;
                let dx = d.x - cx;
                let dy = d.y - cy;
                let max_r = (cx.min(cy) - thumb * 0.5 - 2.0).max(1.0);
                let hue = f64::from(dx.atan2(-dy).to_degrees()).rem_euclid(360.0);
                let sat = f64::from((dx * dx + dy * dy).sqrt() / max_r).clamp(0.0, 1.0);
                let key = (path_drag.clone(), "color@1".to_owned());
                match d.phase {
                    rune::Phase::Down => {
                        tx.instant();
                        let prior = s
                            .device_sends()
                            .confirmed_or(&key.0, &key.1, s.values.get(&key))
                            .cloned();
                        s.drag_origin.insert(key.clone(), prior);
                        s.values.insert(key, serde_json::json!({ "hue": hue, "saturation": sat }));
                    }
                    rune::Phase::Move => {
                        tx.instant();
                        s.values.insert(key, serde_json::json!({ "hue": hue, "saturation": sat }));
                    }
                    rune::Phase::Up => {
                        let prior = s.drag_origin.remove(&key);
                        if d.cancelled() {
                            if let Some(prev) = prior {
                                let restored = s
                                    .device_sends()
                                    .visible_or(&key.0, &key.1, prev.as_ref())
                                    .cloned();
                                match restored {
                                    Some(val) => { s.values.insert(key, val); }
                                    None => { s.values.remove(&key); }
                                }
                            }
                        } else {
                            dispatch(
                                s,
                                Msg::Device(DeviceMsg::Run {
                                    path: path_drag.clone(),
                                    action: DeviceAction::SetColor { hue, saturation: sat },
                                }),
                                tx,
                            );
                        }
                    }
                }
            })
            .on_key(move |s: &mut State, ev: &rune::KeyEvent, tx: &mut Tx| {
                let next = match ev.key {
                    rune::Key::Right => Some(((cur_hue + 15.0).rem_euclid(360.0), cur_sat.max(0.25))),
                    rune::Key::Left => Some(((cur_hue - 15.0).rem_euclid(360.0), cur_sat.max(0.25))),
                    rune::Key::Up => Some((cur_hue, (cur_sat + 0.1).min(1.0))),
                    rune::Key::Down => Some((cur_hue, (cur_sat - 0.1).max(0.0))),
                    _ => None,
                };
                if let Some((hue, saturation)) = next {
                    dispatch(
                        s,
                        Msg::Device(DeviceMsg::Run {
                            path: path_key.clone(),
                            action: DeviceAction::SetColor { hue, saturation },
                        }),
                        tx,
                    );
                    true
                } else {
                    false
                }
            });
    }
    if k.narrow { row().w_full() } else { row().w(230.0).shrink() }
        .key(format!("light-colors-{path}"))
        .py(4.0)
        .center()
        .child(
            surface::style_segment_track(el(), dark)
                .size(diameter + 12.0, diameter + 12.0)
                .radius(radius + 6.0)
                .border(1.0, surface::hairline(dark))
                .center()
                .child(disc.border(1.0, surface::hairline(dark))),
        )
        .label(format!("{name} color"))
}

fn details(s: &State, k: &Kit, path: &str, name: &str, view: &DeviceView, wide_row: bool, level: Option<El>) -> El {
    let dark = k.dark;
    let mut right = None;
    let busy = s.devices.pending.contains_key(path);
    let unit = s.devices.unit;
    let mut body = strip(format!("device-details-{path}"), &format!("More controls for {name}")).pb(8.0);
    match &view.detail {
        Detail::Light(l) => {
            if let Some(level) = level {
                body = body.child(labeled(k, "Level", level));
            }
            if l.supports_ct {
                let in_white = l.color.is_none_or(|(_, sat)| sat < 0.05);
                let opts = WHITES
                    .iter()
                    .map(|(label, kelvin)| {
                        let active = in_white && l.kelvin.is_some_and(|k| (i64::from(k) - i64::from(*kelvin)).abs() < 150);
                        Segment::new(*label, active, send(path, DeviceAction::SetColorTemp(*kelvin)))
                    })
                    .collect();
                body = body.child(labeled(k, "White", segmented(k, format!("light-white-{path}"), &format!("{name} white"), opts, wide_row)));
            }
            if l.supports_color {
                let wheel = color_wheel_control(k, dark, path, name, l.color, busy);
                if wide_row && (l.supports_ct || !body.children.is_empty()) {
                    body = body.justify_center().gap(12.0);
                    right = Some(row().center().gap(12.0)
                        .child(text("Color").font(ty_label()).color(k.c.text_muted)).child(wheel));
                } else {
                    body = body.child(if k.narrow { wheel } else { labeled(k, "Color", wheel) });
                }
            }
        }
        Detail::Thermostat(t) => {
            let modes = ThermoMode::ALL
                .iter()
                .map(|m| {
                    let mut seg = Segment::new(m.label(), t.mode == Some(*m), send(path, DeviceAction::SetThermostatMode(*m)));
                    seg.disabled = busy;
                    seg
                })
                .collect();
            body = body.child(labeled(k, "Mode", segmented(k, format!("thermo-mode-{path}"), &format!("{name} mode"), modes, wide_row)));
            body = body.child(super::thermostat::range(s, k, path, name, t));
            if let Some(running) = t.fan_timer_mode {
                const FAN_TIMERS: [(&str, u64); 6] = [
                    ("Off", 0),
                    ("15m", 900),
                    ("30m", 1800),
                    ("1h", 3600),
                    ("2h", 7200),
                    ("4h", 14400),
                ];
                let opts = FAN_TIMERS
                    .into_iter()
                    .map(|(label, secs)| {
                        let active = if secs == 0 {
                            !running
                        } else {
                            running && t.fan_timer_seconds == Some(secs)
                        };
                        let mut seg = Segment::new(label, active, send(path, DeviceAction::RunFan(secs)));
                        seg.disabled = busy;
                        seg
                    })
                    .collect();
                let fan_label = if running && t.fan_timer_seconds.is_none() { "Fan (on)" } else { "Fan" };
                let picker = segmented(k, format!("thermo-fan-{path}"), &format!("{name} fan timer"), opts, true);
                if k.narrow {
                    body = body.child(
                        col().w_full().gap(4.0)
                            .child(text(fan_label).font(ty_label()).color(k.c.text_muted))
                            .child(picker),
                    );
                } else {
                    body = body.child(labeled(k, fan_label, picker));
                }
            }
            if let Some(eco) = t.eco {
                body = body.child(labeled(k, "Eco", button(k, dark, format!("thermo-eco-{path}"),
                    if eco { "Turn off" } else { "Turn on" }, eco, busy, send(path, DeviceAction::SetEco(!eco)))));
            }
            if wide_row {
                body = body.justify_center().gap(16.0);
            }
        }
        Detail::Media(m) => {
            if let Some(muted) = m.muted {
                body = body.child(labeled(k, "Sound", button(k, dark, format!("media-mute-{path}"),
                    if muted { "Unmute" } else { "Mute" }, false, busy, send(path, DeviceAction::MediaSetMuted(!muted)))));
            }
            if let Some(v) = m.volume {
                let pct = (v * 100.0).round();
                let step = |d: f64| send(path, DeviceAction::MediaSetVolume(((pct + d) / 100.0).clamp(0.0, 1.0)));
                body = body.child(labeled(
                    k,
                    "Volume",
                    stepper(k, dark, format!("media-volume-{path}"), &format::percent(pct), &format!("{name} volume"), 128.0, busy, step(-5.0), step(5.0)),
                ));
            }
            if !m.sources.is_empty() {
                let opts = m
                    .sources
                    .iter()
                    .map(|src| {
                        Segment::new(
                            src.label.clone(),
                            src.active,
                            send(path, DeviceAction::MediaSelectSource { id: src.id.clone(), label: src.label.clone() }),
                        )
                    })
                    .collect();
                body = body.child(labeled(k, "Source", segmented(k, format!("media-source-{path}"), &format!("{name} source"), opts, false)));
            }
        }
        Detail::Valve(_) => {
            let minutes = s.devices.valve_minutes(path);
            body = body.child(labeled(
                k,
                "Run for",
                stepper(
                    k,
                    dark,
                    format!("valve-minutes-{path}"),
                    &format!("{minutes} min"),
                    &format!("{name} run length"),
                    128.0,
                    false,
                    device_msg(DeviceMsg::StepValveMinutes { path: path.to_owned(), delta: -1 }),
                    device_msg(DeviceMsg::StepValveMinutes { path: path.to_owned(), delta: 1 }),
                ),
            ));
        }
        Detail::Printer(p) => {
            let pair = |now: Option<f64>, target: Option<f64>| match (now, target) {
                (Some(n), Some(t)) if t > 0.0 => format!("{} of {}", format::temp(n, unit), format::temp(t, unit)),
                (Some(n), _) => format::temp(n, unit),
                (None, Some(t)) => format!("Set to {}", format::temp(t, unit)),
                (None, None) => "No data".to_owned(),
            };
            body = body
                .child(labeled(k, "Nozzle", text(pair(p.nozzle_c, p.nozzle_target_c)).font(ty_value()).color(k.c.text_base)))
                .child(labeled(k, "Bed", text(pair(p.bed_c, p.bed_target_c)).font(ty_value()).color(k.c.text_base)));
            if let (Some(l), Some(t)) = (p.layer, p.total_layers) {
                body = body.child(labeled(k, "Layer", text(format!("{l} of {t}")).font(ty_value()).color(k.c.text_base)));
            }
        }
        _ => {}
    }
    if view.can_identify {
        let identifying = s.devices.is_identifying(path);
        let identified = s.devices.is_identified(path);
        let label = if identifying { "Identifying…" } else { "Identify" };
        let mut ctl = row().center_y().gap(8.0).child(button(
            k,
            dark,
            format!("device-identify-{path}"),
            label,
            false,
            busy,
            send(path, DeviceAction::Identify),
        ));
        if identified && !identifying {
            ctl = ctl.child(
                text("Identified")
                    .key(format!("device-identified-{path}"))
                    .role("status")
                    .font(k.ty.text_xsmall)
                    .color(k.c.text_muted)
                    .nowrap(),
            );
        }
        body = body.child(labeled(k, "Locate", ctl));
    }
    match right {
        Some(right) => split_columns(k, body, right),
        None => body,
    }
}

/// The kinds whose disclosure label reads "More" rather than naming what is behind it.
pub(super) fn disclosure_label(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Light => "Color",
        DeviceKind::Thermostat => "Mode",
        DeviceKind::MediaPlayer => "Sound",
        DeviceKind::Valve => "Run length",
        DeviceKind::Printer => "Temperatures",
        _ => "More",
    }
}
