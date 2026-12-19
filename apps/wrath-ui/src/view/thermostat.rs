//! One stable scale for a thermostat's single target or paired setpoints.
use super::{
    Kit,
    controls_devices::ty_value,
    scale::{Scale, ticks},
    surface,
};
use crate::devices::{
    command::DeviceAction,
    format::{self, TempUnit},
    model::{ThermoMode, ThermostatView},
    ui::{DeviceMsg, Setpoint},
};
use crate::state::{Msg, State, THERMOSTAT_STEPPER, dispatch};
use rune::{Color, Drag, El, Haptic, Key, KeyEvent, Phase, Tx, col, el, row, text};

#[derive(Clone, Copy)]
struct Targets {
    heat: Option<f64>,
    cool: Option<f64>,
    range: Option<(f64, f64)>,
}

impl Targets {
    fn reported(t: &ThermostatView) -> Self {
        let (heat, cool) = match (t.mode, t.range) {
            (Some(ThermoMode::Off), _) => (None, None),
            (Some(ThermoMode::Heat), pair) => (t.target_c.or(pair.map(|p| p.0)), None),
            (Some(ThermoMode::Cool), pair) => (None, t.target_c.or(pair.map(|p| p.1))),
            (_, Some((heat, cool))) => (Some(heat), Some(cool)),
            _ => (t.target_c, None),
        };
        Self { heat, cool, range: t.range }
    }

    fn which(self, cool: bool) -> Setpoint {
        if self.range.is_none() {
            Setpoint::Target
        } else if cool {
            Setpoint::Cool
        } else {
            Setpoint::Heat
        }
    }

    fn value(self, which: Setpoint) -> Option<f64> {
        match which {
            Setpoint::Target => self.heat.or(self.cool),
            Setpoint::Heat => self.heat,
            Setpoint::Cool => self.cool,
        }
    }

    fn action(self, which: Setpoint, value: f64) -> Option<DeviceAction> {
        match (self.range, which) {
            (Some((_, cool)), Setpoint::Heat) => Some(DeviceAction::SetThermostatRange { heat: value, cool }),
            (Some((heat, _)), Setpoint::Cool) => Some(DeviceAction::SetThermostatRange { heat, cool: value }),
            (None, Setpoint::Target) => Some(DeviceAction::SetThermostatTarget(value)),
            _ => None,
        }
    }

    fn snap(self, which: Setpoint, c: f64, unit: TempUnit) -> Option<f64> {
        let step = unit.step_celsius();
        let mut next = THERMOSTAT_STEPPER.clamp(format::setpoint_celsius(c, unit));
        if let Some((heat, cool)) = self.range {
            // Round away from the other handle, including after wire precision rounding.
            let (bound, sign) = match which {
                Setpoint::Heat => (cool - step, -1.0),
                Setpoint::Cool => (heat + step, 1.0),
                Setpoint::Target => return None,
            };
            if (next - bound) * sign < -1e-6 {
                next = format::setpoint_celsius(bound, unit);
                if (next - bound) * sign < -1e-6 {
                    next = format::setpoint_celsius(bound + sign * step, unit);
                }
            }
        }
        (THERMOSTAT_STEPPER.clamp(next) == next).then_some(next)
    }
}

#[derive(Clone, Copy)]
struct Domain {
    lo: f64,
    hi: f64,
}

impl Domain {
    fn position(self, c: f64) -> f32 {
        ((c - self.lo) / (self.hi - self.lo)) as f32
    }

    fn degrees(self, pos: f32) -> f64 {
        self.lo + f64::from(pos) * (self.hi - self.lo)
    }
}

pub(super) fn range(s: &State, k: &Kit, path: &str, name: &str, t: &ThermostatView) -> El {
    let unit = s.devices.unit;
    let scale = Scale::new(k);
    let targets = Targets::reported(t);
    let mut domain =
        Domain { lo: 10.0_f64.min(THERMOSTAT_STEPPER.min), hi: 32.0_f64.max(THERMOSTAT_STEPPER.max) };
    for c in [t.current_c, targets.heat, targets.cool].into_iter().flatten() {
        domain.lo = domain.lo.min(c.floor());
        domain.hi = domain.hi.max(c.ceil());
    }
    let busy = s.devices.pending.contains_key(path);
    let heat = surface::climate_ink(Some("heat"), k.dark, k.c.text_muted);
    let cool = surface::climate_ink(Some("cool"), k.dark, k.c.text_muted);
    let preview = |side| {
        let which = targets.which(side);
        s.devices.thermo_drag.as_ref().filter(|(p, w, _)| p == path && *w == which).map(|(_, _, c)| *c)
    };
    let left = targets.heat.map(|c| preview(false).unwrap_or(c));
    let right = targets.cool.map(|c| preview(true).unwrap_or(c));
    let pair = left.is_some() && right.is_some();
    let caption = |label: &str, color: Color| text(label).font(ty_value()).color(color).nowrap();
    let readouts = row()
        .w_full()
        .h(20.0)
        .justify_between()
        .center_y()
        .child(if let Some(c) = left {
            let label = if pair {
                "Heat"
            } else if t.mode == Some(ThermoMode::Heat) {
                "Heat to"
            } else {
                "Target"
            };
            caption(&format!("{label} {}", format::temp(c, unit)), heat)
        } else if right.is_some() {
            el()
        } else {
            caption(if t.mode == Some(ThermoMode::Off) { "Off" } else { "No target" }, k.c.text_muted)
        })
        .child(if let Some(c) = right {
            let label = if pair { "Cool" } else { "Cool to" };
            caption(&format!("{label} {}", format::temp(c, unit)), cool)
        } else {
            el()
        });
    let mut rail = scale.rail();
    let active = left.is_some() || right.is_some();
    if active {
        let (start, end, band) = match (left, right) {
            (Some(h), Some(c)) => (
                domain.position(h),
                domain.position(c),
                el().radius(surface::R_SEGMENT)
                    .continuous_corners()
                    .linear_gradient(std::f32::consts::FRAC_PI_2, surface::oklch_ramp(heat, cool)),
            ),
            (Some(h), None) => {
                (0.0, domain.position(h), surface::style_slider_fill(el(), heat, surface::R_SEGMENT, k.dark))
            }
            (None, Some(c)) => {
                (domain.position(c), 1.0, surface::style_slider_fill(el(), cool, surface::R_SEGMENT, k.dark))
            }
            _ => unreachable!(),
        };
        rail = rail.child(scale.band(k, start, end, band.key(format!("thermo-fill-{path}"))));
    }
    if let Some(current) = t.current_c {
        let ink = if k.dark { surface::srgba(230, 234, 240, 0.42) } else { surface::srgba(30, 34, 42, 0.30) };
        rail = rail.child(
            el().left_frac(domain.position(current))
                .w(0.0)
                .h_full()
                .center()
                .child(el().w(2.0).h(k.ctrl_h() - 12.0).radius(1.0).fill(ink)),
        );
    }
    for (value, side, label, ink) in [(left, false, "heat", heat), (right, true, "cool", cool)] {
        let Some(c) = value else { continue };
        let which = targets.which(side);
        let path = path.to_owned();
        let handle = el()
            .key(format!("thermo-{label}-{path}"))
            .role("slider")
            .label(format!("{name} {label} setpoint"))
            .description(format::temp(c, unit))
            .focusable(!busy)
            .disabled(busy)
            .on_key(move |s: &mut State, ev: &KeyEvent, tx: &mut Tx| {
                let steps = match ev.key {
                    Key::Left | Key::Down => -1,
                    Key::Right | Key::Up => 1,
                    _ => return false,
                };
                dispatch(s, Msg::Device(DeviceMsg::StepThermostat { path: path.clone(), which, steps }), tx);
                true
            });
        rail = rail.child(scale.thumb(k, domain.position(c), pair.then_some(ink), handle));
    }
    let mut track = scale.track(k).key(format!("thermo-track-{path}")).child(rail);
    if !active || busy {
        track = track.opacity(if active { 0.7 } else { 0.48 });
    } else {
        let path = path.to_owned();
        // The focusable grips would intercept a drag on their parent. Cover both with
        // one pointer surface so even a grab directly on a grip uses the full scale.
        let hit = el().absolute(0.0, 0.0).w_full().h_full().a11y_hidden();
        let hit = if k.narrow { hit.touch_drag_axis(true).drag_threshold(8.0) } else { hit };
        track = track.child(hit.on_drag(move |s: &mut State, d: &mut Drag, tx: &mut Tx| {
            if d.cancelled() || s.showing_stale_state() || s.devices.pending.contains_key(&path) {
                s.devices.thermo_drag = None;
                return;
            }
            let claimed = scale.claimed(d, tx);
            if d.phase == Phase::Down {
                // Latch the nearer handle. A press between adjacent grips waits for direction.
                d.data = match (targets.heat, targets.cool) {
                    (Some(h), Some(c)) => {
                        let distance = (scale.position(d.x, d.w) - domain.position((h + c) / 2.0)) * d.w;
                        if distance.abs() < 1.5 { 0.0 } else { distance.signum() }
                    }
                    (_, Some(_)) => 1.0,
                    _ => -1.0,
                };
                let side = if d.data > 0.0 { "cool" } else { "heat" };
                tx.focus(format!("thermo-{side}-{path}"), false);
                return;
            }
            if d.phase == Phase::Up {
                s.devices.thermo_drag = None;
            }
            if !claimed {
                return;
            }
            if d.data == 0.0 {
                d.data = d.dx.signum();
            }
            let which = targets.which(d.data > 0.0);
            let c = domain.degrees(scale.position(d.x, d.w));
            let Some(next) = targets.snap(which, c, unit) else { return };
            if d.phase == Phase::Up {
                if targets.value(which) != Some(next)
                    && let Some(action) = targets.action(which, next)
                {
                    tx.haptic(Haptic::Selection);
                    dispatch(s, Msg::Device(DeviceMsg::Run { path: path.clone(), action }), tx);
                }
            } else if s.devices.thermo_drag.as_ref().is_none_or(|(_, _, c)| *c != next) {
                tx.haptic(Haptic::Selection);
                tx.instant();
                s.devices.thermo_drag = Some((path.clone(), which, next));
            }
        }));
    }
    let labels = [0.0, 0.5, 1.0].map(|p| format!("{:.0}°", unit.from_celsius(domain.degrees(p))));
    col()
        .key(format!("thermo-range-{path}"))
        .role("group")
        .label(format!("{name} temperature"))
        .w_full()
        .child(readouts)
        .child(track)
        .child(ticks(k, labels))
}
