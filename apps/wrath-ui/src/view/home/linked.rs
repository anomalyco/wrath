//! Room-local light groups. Ownership follows complete path segments, never display names.
use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::devices::ui::DeviceMsg;

#[derive(Default)]
pub(super) struct Groups<'a> {
    members: BTreeMap<&'a str, Vec<&'a ThingRecord>>,
    folded: BTreeSet<&'a str>,
}

impl<'a> Groups<'a> {
    pub(super) fn new(s: &State, lights: &[(&'a ThingRecord, bool)]) -> Self {
        let mut groups = Self::default();
        if !s.thing_search.text.trim().is_empty() || s.maintenance_only {
            return groups;
        }
        let paths: BTreeSet<_> = lights.iter().map(|(t, _)| t.primary_path.as_str()).collect();
        for &(thing, alert) in lights {
            let path = thing.primary_path.as_str();
            // Use the outermost light ancestor so a nested lamp is listed exactly once.
            let Some(parent) = path.match_indices('/').map(|(i, _)| &path[..i])
                .find(|prefix| paths.contains(prefix)) else { continue };
            groups.members.entry(parent).or_default().push(thing);
            if s.devices.expanded.contains(parent)
                || !(alert || needs_attention(s, path) || s.devices.expanded.contains(path))
            {
                groups.folded.insert(path);
            }
        }
        groups
    }

    pub(super) fn members(&self, path: &str) -> &[&'a ThingRecord] {
        self.members.get(path).map_or(&[], Vec::as_slice)
    }

    pub(super) fn folded(&self, path: &str) -> bool {
        self.folded.contains(path)
    }
}

pub(super) fn needs_attention(s: &State, path: &str) -> bool {
    s.devices.failures.contains_key(path)
        || s.devices.confirm.as_ref().is_some_and(|c| c.path == path)
        || s.lock_confirm.as_ref().is_some_and(|c| c.path == path)
        || s.cover_confirm.as_ref().is_some_and(|c| c.path == path)
}

pub(super) fn count(s: &State, members: &[&ThingRecord]) -> String {
    let n = members.len();
    let on = members.iter().filter(|t| s.is_active_light(t)).count();
    if on > 0 && on < n {
        format!("{on}/{n} on")
    } else if n == 1 {
        "1 light".to_owned()
    } else {
        format!("{n} lights")
    }
}

pub(super) fn badge(k: &Kit, label: &str) -> El {
    let layers = el().size(13.0, 12.0)
        .child(el().absolute(0.0, 0.0).size(11.0, 8.0).radius(2.5).border(1.2, k.c.text_muted))
        .child(el().absolute(2.0, 3.0).size(11.0, 8.0).radius(2.5)
            .fill(surface::control(k.dark)).border(1.2, k.c.text_muted));
    row().center_y().gap(5.0).px(7.0).h(24.0).radius(8.0)
        .fill(surface::control(k.dark)).a11y_hidden()
        .child(layers)
        .child(text(label).font(k.ty.text_xsmall_medium).color(k.c.text_base).nowrap())
}

pub(super) fn peek(dark: bool) -> El {
    el().pin(Some(8.0), None, Some(8.0), Some(-4.0)).h(34.0)
        .radius(surface::R_PAGE).continuous_corners().a11y_hidden()
        .fill(if dark { surface::control(dark) } else { surface::srgb(212, 209, 199) })
}

pub(super) fn toggle(badge: El, path: &str, name: &str, active: bool) -> El {
    let target = path.to_owned();
    el().key(format!("device-badge-btn-{path}"))
        .role("switch").checked(active).label(format!("{name} power")).focusable(true)
        .size(44.0, 44.0).mr(-12.0).center_y().justify_start()
        .press_scale(0.96)
        .on_press(move |s: &mut State, tx: &mut Tx| {
            if !s.showing_stale_state() {
                tx.haptic(rune::Haptic::Impact(rune::ImpactStrength::Light));
                dispatch(s, Msg::ToggleSwitch { path: target.clone(), on: !active }, tx);
            }
        })
        .child(badge)
}

pub(super) fn section(s: &State, k: &Kit, room: &str, members: &[&ThingRecord]) -> El {
    let mut stack = col().w_full().pl(14.0).gap(4.0)
        .child(el().pin(Some(16.0), Some(5.0), None, Some(10.0)).w(2.0).radius(1.0)
            .fill(surface::control_active(k.dark)).a11y_hidden());
    for member in members {
        let path = &member.primary_path;
        let name = display_name_in_room(s, member, room, members);
        let view = crate::devices::view_for(s, member);
        if s.devices.expanded.contains(path) || needs_attention(s, path) || view.alert.is_some() || !view.operable() {
            stack = stack.child(device_row(s, k, k.dark, member, false, Some(&name), None));
            continue;
        }
        let active = s.is_active_light(member);
        let level = device_level(s, member, DeviceKind::Light, active, "").unwrap_or(if active { 1.0 } else { 0.0 });
        let palette = surface::device_palette(DeviceKind::Light, active, level, None, k.dark);
        let badge = surface::badge(palette, k.dark)
            .child(icon(&surface::ICON_BULB, 17.0).color(palette.ink).a11y_hidden());
        let badge = if accepts_schema(member, "switch") && !s.showing_stale_state() {
            toggle(badge, path, &name, active)
        } else {
            badge
        };
        let dimmer = accepts_schema(member, "brightness") && !s.showing_stale_state();
        let status = if !active { "Off".to_owned() } else if dimmer {
            format!("{}%", (level * 100.0).round())
        } else { "On".to_owned() };
        let target = path.clone();
        let details = row().key(format!("device-more-{path}"))
            .role("button").label(format!("{name}, {status}. Details")).focusable(true)
            .grow(1.0).min_w(0.0).h(44.0).center_y().gap(8.0)
            .on_press(move |s: &mut State, tx: &mut Tx| {
                dispatch(s, Msg::Device(DeviceMsg::ToggleExpanded(target.clone())), tx);
            })
            .child(text(&name).font(ty_device_title()).color(k.c.text_base).truncate().grow(1.0).min_w(0.0))
            .child(text(status).font(k.ty.text_xsmall_medium.features("'tnum' 1")).color(k.c.text_muted))
            .child(icon(&icons::CHEVRON_RIGHT, 13.0).color(k.c.text_muted).a11y_hidden());
        stack = stack.child(col().key(format!("linked-light-{path}")).w_full().px(16.0)
            .child(row().w_full().center_y().gap(12.0).child(badge).child(details))
            .children(dimmer.then(|| tile_inline_slider(path, &name, DeviceKind::Light, active,
                s.devices.active_slider.as_deref() == Some(path), level, k.dark))));
    }
    col().w_full().pb(4.0).gap(4.0)
        .child(text("Linked lights").pl(16.0).font(ty_section_title()).color(k.c.text_muted))
        .child(stack)
}
