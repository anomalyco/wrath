//! Headless snapshot scenes for every device control on Home.
//!
//! Each scene starts from the demo home and drives it only through the same messages a press
//! sends, so a scene shows what a person would actually see.

use rune::ColorScheme;
use serde_json::json;

use crate::devices::command::{ArmMode, DeviceAction};
use crate::devices::demo::paths;
use crate::devices::format::TempUnit;
use crate::devices::ui::DeviceMsg;
use crate::state::{HomeLayout, Msg, Section, State, update};

/// Scene name, colour scheme, window size and setup, for `lib.rs` and the snapshot runner.
pub type DeviceScene = (&'static str, bool, (u32, u32), fn(&mut State));

fn dev(s: &mut State, msg: DeviceMsg) {
    let _ = update(s, Msg::Device(msg));
}

fn home(s: &mut State, dark: bool, layout: HomeLayout, room: Option<&str>) {
    // Every scene starts from the demo home (what "Explore a demo home" opens), never from
    // whatever the machine running the snap has saved.
    *s = State::default();
    s.color_scheme = if dark { ColorScheme::Dark } else { ColorScheme::Light };
    s.section = Section::Home;
    s.home_layout = layout;
    s.selected_room = room.and_then(|r| s.room_key_for(r));
    // The approval banner has its own scenes; keep device scenes about devices.
    s.approvals.clear();
}

fn expand(s: &mut State, path: &str) {
    dev(s, DeviceMsg::ToggleExpanded(path.to_owned()));
}

const GARAGE: &str = "/home/garage/main-door";
const OBSTRUCTED: &str = "devices-narrow-obstructed-dark";

const GROUP: &str = "/home/hue/rooms/bedroom";

fn linked_lights(s: &mut State, expanded: bool) {
    home(s, true, HomeLayout::Grid, None);
    let template = s.things.iter().find(|t| t.primary_path == paths::FLOOR_LAMP).unwrap().clone();
    let layout = &mut s.rooms.layout.home;
    layout.rooms.push(wrath_routines::rooms::LayoutRoom { id: "suite".into(), name: "Suite".into() });
    for (i, (suffix, name, level)) in [
        ("", "Bedroom", 0.6),
        ("/left", "Reading lamp", 0.75),
        ("/right", "Bedside lamp", 0.0),
    ].into_iter().enumerate() {
        let mut thing = template.clone();
        let path = format!("{GROUP}{suffix}");
        thing.primary_path.clone_from(&path);
        thing.thing_id.id = format!("0196a100-0000-7000-8000-00000003{i:04x}");
        layout.device_rooms.insert(path.clone(), Some("suite".into()));
        layout.device_names.insert(path.clone(), name.into());
        s.values.insert((path.clone(), "switch@1".into()), json!({"on": level > 0.0}));
        s.values.insert((path.clone(), "brightness@1".into()), json!({"level": level}));
        s.values.insert((path, "color_temp@1".into()), json!({"kelvin": 2700}));
        s.things.push(thing);
    }
    s.refresh_room_index();
    s.selected_room = s.room_key_for("Suite");
    if expanded {
        expand(s, GROUP);
    }
}

fn climate_tiles(s: &mut State, dark: bool) {
    home(s, dark, HomeLayout::Grid, None);
    let template = s.things.iter().find(|t| t.primary_path == paths::UPSTAIRS).unwrap().clone();
    let layout = &mut s.rooms.layout.home;
    layout.rooms.push(wrath_routines::rooms::LayoutRoom { id: "climate".into(), name: "Climate".into() });
    for (i, (name, mode, action)) in [
        ("Downstairs", "auto", "cooling"),
        ("Upstairs", "auto", "heating"),
        ("Studio", "auto", "idle"),
        ("Guest room", "off", "idle"),
    ].into_iter().enumerate() {
        let mut thing = template.clone();
        let path = format!("/home/climate/zone-{i}");
        thing.primary_path.clone_from(&path);
        thing.thing_id.id = format!("0196a100-0000-7000-8000-00000002{i:04x}");
        layout.device_rooms.insert(path.clone(), Some("climate".into()));
        layout.device_names.insert(path.clone(), name.into());
        s.values.insert((path, "thermostat@1".into()), json!({
            "mode": mode, "hvac_action": action, "current_celsius": 22.0,
            "heat_celsius": 19.0, "cool_celsius": 24.0, "online": true
        }));
        s.things.push(thing);
    }
    s.refresh_room_index();
    s.selected_room = s.room_key_for("Climate");
}

fn grid_with_sun(s: &mut State, dark: bool) {
    home(s, dark, HomeLayout::Grid, None);
    s.values.insert(("/astronomy/sun".into(), "sun@1".into()), json!({
        "next_rising": "2026-12-04T06:30:00Z", "next_setting": "2026-12-04T16:00:00Z"
    }));
}

fn arm_away(s: &mut State) {
    dev(
        s,
        DeviceMsg::Run {
            path: paths::ALARM.to_owned(),
            action: DeviceAction::AlarmArm(ArmMode::Away),
        },
    );
}

fn triggered(s: &mut State) {
    arm_away(s);
    s.values.insert(
        (paths::ALARM.to_owned(), "security_system@1".to_owned()),
        json!({ "state": "triggered", "target_state": "armed_away", "mode": "triggered",
                "alarm_type": "intrusion", "sequence": 14 }),
    );
    s.values.insert(
        (paths::SINK_LEAK.to_owned(), "leak@1".to_owned()),
        json!({ "detected": true }),
    );
}

fn den(s: &mut State, dark: bool) {
    home(s, dark, HomeLayout::List, Some("Den"));
    expand(s, paths::FLOOR_LAMP);
    expand(s, paths::TV);
}

fn bedroom(s: &mut State, dark: bool) {
    home(s, dark, HomeLayout::List, Some("Bedroom"));
    expand(s, paths::UPSTAIRS);
}

fn thermostat_scene(s: &mut State, dark: bool, mode: &str, history: bool) {
    bedroom(s, dark);
    s.devices.unit = TempUnit::Fahrenheit;
    let payload = s.values.get_mut(&(paths::UPSTAIRS.into(), "thermostat@1".into())).unwrap();
    payload["mode"] = json!(mode);
    payload["target_celsius"] = json!(if mode == "cool" { 23.3 } else { 20.0 });
    payload["eco"] = json!(false);
    payload["fan_timer_mode"] = json!("off");
    if history {
        payload["hvac_action"] = json!("cooling");
        let samples = [
            21.6, 21.2, 20.7, 20.3, 20.1, 19.9, 19.6, 19.4, 19.6, 20.1, 20.6, 21.3,
            21.8, 22.4, 23.0, 23.7, 24.3, 24.7, 24.5, 24.2, 23.9, 23.1, 22.5, 22.0,
        ];
        let record = s.statistics.get_mut(paths::UPSTAIRS).unwrap();
        record.chart = Some(super::history::Chart {
            window: record.window,
            metric: "current_celsius".into(),
            values: samples.into_iter().map(Some).collect(),
            low: 19.4,
            high: 24.7,
            total: None,
        });
    }
}

const SOLAR: &str = "/home/energy/solar";

fn air_history_scene(s: &mut State, dark: bool) {
    home(s, dark, HomeLayout::List, Some("Bedroom"));
    expand(s, paths::AIR);
    let samples = [
        520.0, 510.0, 495.0, 505.0, 540.0, 590.0, 680.0, 760.0, 840.0, 910.0, 980.0, 890.0,
        790.0, 720.0, 660.0, 640.0, 620.0, 650.0, 710.0, 760.0, 820.0, 740.0, 680.0, 640.0,
    ];
    let record = s.statistics.get_mut(paths::AIR).unwrap();
    record.chart = Some(super::history::Chart {
        window: record.window,
        metric: "level".into(),
        values: samples.into_iter().map(Some).collect(),
        low: 495.0,
        high: 980.0,
        total: None,
    });
}

fn solar_history_scene(s: &mut State, dark: bool, expanded: bool, full_flows: bool) {
    home(s, dark, HomeLayout::Grid, None);
    let template = s.things.iter().find(|t| t.primary_path == paths::AIR).unwrap().clone();
    let layout = &mut s.rooms.layout.home;
    layout.rooms.push(wrath_routines::rooms::LayoutRoom { id: "energy".into(), name: "Energy".into() });
    let mut thing = template;
    thing.primary_path = SOLAR.into();
    thing.thing_id.id = "0196a100-0000-7000-8000-000000040001".into();
    thing.schemas_emitted = vec!["energy_daily@1".into()];
    thing.schemas_accepted.clear();
    layout.device_rooms.insert(SOLAR.into(), Some("energy".into()));
    layout.device_names.insert(SOLAR.into(), "Rooftop Solar".into());
    let payload = if full_flows {
        json!({
            "date": "2026-12-19",
            "solar_kwh": 27.4,
            "consumption_kwh": 24.1,
            "self_consumed_kwh": 19.2,
            "grid_export_kwh": 8.2,
            "grid_import_kwh": 4.9,
            "complete": false
        })
    } else {
        json!({
            "date": "2026-12-19",
            "solar_kwh": 8.8,
            "complete": false
        })
    };
    s.values.insert((SOLAR.into(), "energy_daily@1".into()), payload);
    s.things.push(thing);
    s.refresh_room_index();
    s.selected_room = s.room_key_for("Energy");
    if expanded {
        expand(s, SOLAR);
        let samples = [
            24.2, 26.8, 18.4, 29.1, 30.5, 22.0, 11.3, 19.8, 25.6, 28.4, 27.1, 21.5, 26.9, 27.4,
        ];
        let total: f64 = samples.iter().sum();
        let record = s.statistics.get_mut(SOLAR).unwrap();
        record.chart = Some(super::history::Chart {
            window: record.window,
            metric: "solar_kwh".into(),
            values: samples.into_iter().map(Some).collect(),
            low: 11.3,
            high: 30.5,
            total: Some(total),
        });
    }
}

fn hallway_keypad(s: &mut State, dark: bool) {
    home(s, dark, HomeLayout::List, Some("Hallway"));
    arm_away(s);
    let disarm = DeviceAction::AlarmDisarm;
    dev(s, DeviceMsg::Run { path: paths::ALARM.to_owned(), action: disarm.clone() });
    dev(s, DeviceMsg::Confirm { path: paths::ALARM.to_owned(), action: disarm });
    dev(s, DeviceMsg::KeypadDigit('2'));
    dev(s, DeviceMsg::KeypadDigit('5'));
}

/// Every device scene. Widths are window points; the runner renders at 2x.
pub const SCENES: &[DeviceScene] = &[
    ("devices-grid-dark", true, (1280, 800), |s| home(s, true, HomeLayout::Grid, None)),
    ("devices-grid-light", false, (1280, 800), |s| home(s, false, HomeLayout::Grid, None)),
    ("devices-list-dark", true, (1280, 800), |s| home(s, true, HomeLayout::List, None)),
    ("devices-hallway-alarm-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Hallway"))
    }),
    ("devices-hallway-armed-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Hallway"));
        arm_away(s);
    }),
    ("devices-hallway-disarm-confirm-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Hallway"));
        arm_away(s);
        dev(s, DeviceMsg::Run { path: paths::ALARM.to_owned(), action: DeviceAction::AlarmDisarm });
    }),
    ("devices-hallway-keypad-dark", true, (1280, 800), |s| hallway_keypad(s, true)),
    ("devices-triggered-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::Grid, None);
        triggered(s);
    }),
    ("devices-triggered-light", false, (1280, 800), |s| {
        home(s, false, HomeLayout::Grid, None);
        triggered(s);
    }),
    ("devices-den-dark", true, (1280, 800), |s| den(s, true)),
    ("devices-den-light", false, (1280, 800), |s| den(s, false)),
    ("devices-bedroom-dark", true, (1280, 800), |s| bedroom(s, true)),
    ("devices-bedroom-fahrenheit-light", false, (1280, 800), |s| {
        bedroom(s, false);
        let _ = update(s, Msg::SetTempUnit(TempUnit::Fahrenheit));
    }),
    ("devices-thermo-history-light", false, (1280, 800), |s| thermostat_scene(s, false, "auto", true)),
    ("devices-thermo-history-dark", true, (1280, 800), |s| thermostat_scene(s, true, "auto", true)),
    ("devices-air-history-light", false, (1280, 800), |s| air_history_scene(s, false)),
    ("devices-air-history-dark", true, (1280, 800), |s| air_history_scene(s, true)),
    ("devices-solar-history-light", false, (1280, 800), |s| solar_history_scene(s, false, true, true)),
    ("devices-solar-history-dark", true, (1280, 800), |s| solar_history_scene(s, true, true, true)),
    ("devices-narrow-solar-dark", true, (390, 844), |s| solar_history_scene(s, true, false, true)),
    ("devices-narrow-solar-open-dark", true, (390, 844), |s| solar_history_scene(s, true, true, false)),
    ("devices-thermo-auto-dark", true, (1280, 800), |s| thermostat_scene(s, true, "auto", false)),
    ("devices-thermo-heat-dark", true, (1280, 800), |s| thermostat_scene(s, true, "heat", false)),
    ("devices-thermo-cool-dark", true, (1280, 800), |s| thermostat_scene(s, true, "cool", false)),
    ("devices-thermo-off-dark", true, (1280, 800), |s| thermostat_scene(s, true, "off", false)),
    ("devices-grid-expanded-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::Grid, None);
        expand(s, paths::UPSTAIRS);
    }),
    ("devices-living-thermostat-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Living"));
        expand(s, "/home/living/thermostat");
    }),
    ("devices-garden-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Garden"));
        expand(s, paths::FRONT_LAWN);
    }),
    ("devices-laundry-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Laundry"))
    }),
    ("devices-workshop-cancel-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Workshop"));
        expand(s, paths::PRINTER);
        dev(s, DeviceMsg::Run { path: paths::PRINTER.to_owned(), action: DeviceAction::PrinterCancel });
    }),
    ("devices-porch-cameras-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Porch"))
    }),
    ("devices-pending-and-failure-dark", true, (1280, 800), |s| {
        home(s, true, HomeLayout::List, Some("Den"));
        s.devices.mark_pending(paths::SPEAKER, DeviceAction::MediaPause);
        s.devices.failures.insert(
            paths::VACUUM.to_owned(),
            "Robot Vacuum didn't answer in time. Check that it's on and connected.".to_owned(),
        );
    }),
    ("devices-narrow-grid-dark", true, (420, 800), |s| grid_with_sun(s, true)),
    ("devices-narrow-grid-light", false, (390, 844), |s| grid_with_sun(s, false)),
    ("devices-narrow-climate-dark", true, (390, 844), |s| climate_tiles(s, true)),
    ("devices-narrow-climate-light", false, (390, 844), |s| climate_tiles(s, false)),
    ("devices-narrow-linked-dark", true, (390, 844), |s| linked_lights(s, false)),
    ("devices-narrow-linked-open-dark", true, (390, 844), |s| linked_lights(s, true)),
    ("devices-narrow-garage-confirm-dark", true, (390, 844), |s| {
        home(s, true, HomeLayout::List, Some("Garage"));
        s.values.insert((GARAGE.into(), "cover@1".into()), json!({"state": "closed", "position": 0.0}));
        expand(s, GARAGE);
        let _ = update(s, Msg::ArmCoverConfirm { path: GARAGE.into(), position: 1.0 });
    }),
    ("devices-narrow-list-light", false, (420, 800), |s| home(s, false, HomeLayout::List, None)),
    (OBSTRUCTED, true, (390, 844), |s| {
        home(s, true, HomeLayout::List, Some("Garage"));
        s.values.insert(
            (GARAGE.to_owned(), "cover@1".to_owned()),
            json!({ "state": "closing", "position": 0.5, "obstruction": true }),
        );
    }),
    ("devices-narrow-keypad-dark", true, (420, 800), |s| hallway_keypad(s, true)),
    ("devices-narrow-den-light", false, (420, 800), |s| den(s, false)),
    ("devices-narrow-bedroom-dark", true, (420, 800), |s| bedroom(s, true)),
    ("devices-narrow-triggered-light", false, (420, 800), |s| {
        home(s, false, HomeLayout::List, None);
        triggered(s);
    }),
];

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use rune::{Env, Runtime};

    #[test]
    fn linked_lights_share_one_phone_tile_until_expanded_or_searched() {
        let mut s = State::default();
        linked_lights(&mut s, false);
        let mut rt = Runtime::new(s, crate::view::view, (390.0, 844.0), Env::new(true, 2.0));
        rt.frame(0.0);
        let children = [format!("{GROUP}/left"), format!("{GROUP}/right")];
        assert!(rt.find(&format!("device-row-{GROUP}")).is_some());
        assert!(!rt.elements().iter().any(|e| matches!(e.text.as_deref(), Some("1/2 on" | "2 lights" | "1 light"))));
        for path in &children {
            assert!(rt.find(&format!("device-row-{path}")).is_none());
        }
        let (x, y) = rt.find(&format!("device-more-{GROUP}")).unwrap();
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(1.0 / 60.0);
        for path in &children {
            assert!(rt.find(&format!("linked-light-{path}")).is_some());
            assert!(rt.find(&format!("tile-slider-{path}")).is_some());
        }
        expand(&mut rt.state, &children[0]);
        expand(&mut rt.state, GROUP);
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        assert!(rt.find(&format!("dimmer-{}", children[0])).is_some());
        expand(&mut rt.state, &children[0]);
        rt.state.thing_search = rune::TextEdit::new("lamp");
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        for path in &children {
            assert!(rt.find(&format!("device-row-{path}")).is_some());
        }

        // A group with a single underlying light presents as one plain light until Settings is opened.
        let mut s = State::default();
        linked_lights(&mut s, false);
        s.things.retain(|t| t.primary_path != children[1]);
        let mut rt = Runtime::new(s, crate::view::view, (390.0, 844.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find(&format!("device-row-{GROUP}")).is_some());
        assert!(rt.find(&format!("device-row-{}", children[0])).is_none());
        assert!(!rt.elements().iter().any(|e| e.text.as_deref() == Some("1 light")));
        expand(&mut rt.state, GROUP);
        rt.invalidate();
        rt.frame(1.0 / 60.0);
        assert!(rt.find(&format!("linked-light-{}", children[0])).is_none());
        rt.state.devices.settings_expanded.insert(GROUP.to_owned());
        rt.invalidate();
        rt.frame(2.0 / 60.0);
        assert!(rt.find(&format!("linked-light-{}", children[0])).is_some());
    }

    #[test]
    fn solar_daily_uses_daily_windows_and_totals_and_air_quality_renders_scale() {
        let mut s = State::default();
        solar_history_scene(&mut s, true, true, true);
        let hist = &s.statistics[SOLAR];
        assert_eq!(hist.window, crate::devices::history::DAILY_DEFAULT_WINDOW);
        let parsed = hist.chart(serde_json::from_value(json!({
            "path": SOLAR,
            "device_id": hist.device_id,
            "bucket": "1d",
            "from": "2026-12-06T00:00:00Z",
            "series": [{"schema_name": "energy_daily@1", "metric": "solar_kwh", "buckets": [
                {"start": "2026-12-16T00:00:00Z", "mean": 9.0, "min": 9.0, "max": 9.0},
                {"start": "2026-12-17T00:00:00Z", "mean": 8.0, "min": 8.0, "max": 8.0}
            ]}]
        })).unwrap()).unwrap();
        assert_eq!(parsed.total, Some(17.0));
        let mut rt = Runtime::new(s, crate::view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        assert!(rt.find(&format!("energy-daily-{SOLAR}")).is_some());
        assert!(rt.find(&format!("history-chart-{SOLAR}")).is_some());
        assert!(rt.elements().iter().any(|e| e.text.as_deref() == Some("7d")));
        assert!(rt.elements().iter().any(|e| e.text.as_deref() == Some("90d")));

        let mut s = State::default();
        air_history_scene(&mut s, false);
        let mut rt = Runtime::new(s, crate::view::view, (1280.0, 800.0), Env::new(false, 2.0));
        rt.frame(0.0);
        assert!(rt.find(&format!("air-quality-{}", paths::AIR)).is_some());
        assert!(rt.find(&format!("history-chart-{}", paths::AIR)).is_some());
    }

    #[test]
    fn phone_sliders_ignore_taps_and_scrolls_and_scrub_from_the_current_level() {
        use rune::TouchPhase::{Cancelled, Ended, Moved, Started};
        for (prefix, threshold) in [("tile-slider", 10.0), ("dimmer", 8.0)] {
            for (dx, dy, end) in [(2.0, 0.0, Ended), (threshold - 0.5, 0.0, Ended),
                (4.0, -55.0, Ended), (30.0, 1.0, Cancelled), (30.0, 1.0, Ended)] {
                let mut s = State::default();
                home(&mut s, true, HomeLayout::Grid, Some("Den"));
                let path = paths::FLOOR_LAMP;
                if prefix == "dimmer" {
                    expand(&mut s, path);
                }
                expand(&mut s, paths::TV);
                let mut rt = Runtime::new(s, crate::view::view, (390.0, 600.0), Env::new(true, 2.0));
                rt.frame(0.0);
                let key = format!("{prefix}-{path}");
                let [left, top, width, height] = rt.presented(&key).unwrap().0;
                let (x, y) = (left + 20.0, top + height / 2.0);
                rt.touch(1, Started, x, y, 0.0);
                rt.touch(1, Moved, x + dx, y + dy, 0.01);
                rt.frame(1.0 / 60.0);
                if dx < threshold {
                    assert!(rt.state.pending_sets.is_empty());
                } else {
                    assert!(rt.state.latest_value(path, "brightness@1").unwrap()["level"].as_f64().unwrap() > 0.6);
                }
                rt.touch(1, end, x + dx, y + dy, 0.02);
                rt.frame(1.0 / 60.0);
                assert!(rt.state.devices.active_slider.is_none());
                assert!(rt.state.drag_origin.is_empty());
                if dx < threshold {
                    assert!(rt.state.pending_sets.is_empty());
                }
                assert_eq!(rt.state.latest_value(path, "switch@1").unwrap()["on"], true);
                let level = rt.state.latest_value(path, "brightness@1").unwrap()["level"].as_f64().unwrap();
                let expected = if dx >= threshold && end == Ended { 0.6 + dx / width } else { 0.6 };
                assert!((level - f64::from(expected)).abs() <= 0.0051, "{key}: {dx}, {dy}, {end:?}: {level}");
                if dy < 0.0 {
                    assert!(rt.presented(&key).unwrap().0[1] < top, "list must pan over {key}");
                }
            }
        }
    }

    #[test]
    fn phone_confirmation_buttons_share_the_width_and_keep_full_hit_targets() {
        for (scene, kind, path) in [
            ("devices-narrow-garage-confirm-dark", "cover", GARAGE),
            ("home-lock-confirm-dark", "lock", "/home/entry/front-lock"),
        ] {
            let (_, setup) = crate::all_scenes().iter().find(|(name, _)| *name == scene).unwrap();
            for width in [360.0, 390.0, 430.0] {
                let mut state = State::default();
                setup(&mut state);
                let mut rt = Runtime::new(state, crate::view::view, (width, 844.0), Env::new(true, 2.0));
                rt.frame(0.0);
                let rect = |key: &str| rt.presented(&format!("{key}-{path}")).unwrap().0;
                let cancel = rect(&format!("{kind}-confirm-cancel"));
                let yes = rect(&format!("{kind}-confirm-yes"));
                assert_eq!(cancel[1], yes[1]);
                assert_eq!(cancel[3], 44.0);
                assert_eq!(yes[3], 44.0);
                assert!((cancel[2] - yes[2]).abs() <= 0.5);
                assert!((yes[0] - cancel[0] - cancel[2] - 8.0).abs() <= 0.5);
                if kind == "cover" {
                    assert!(rect("device-row")[3] <= 200.0);
                    assert!(rect("cover-btn")[1] < rect("device-subtitle")[1]);
                }
            }
        }
    }

    #[test]
    fn phone_header_clears_sun_times_and_stays_fixed_during_scroll() {
        let mut s = State::default();
        grid_with_sun(&mut s, true);
        let mut rt = Runtime::new(s, crate::view::view, (390.0, 844.0), Env::new(true, 2.0));
        rt.set_safe_area([58.0, 0.0, 34.0, 0.0]);
        rt.frame(0.0);
        let header = rt.presented("workspace-header").unwrap().0;
        let start = rt.presented("home-overview").unwrap().0;
        assert!(start[1] >= header[1] + header[3] + 8.0);
        assert!(rt.presented("hdr-title").unwrap().0[1] >= 58.0);
        rt.update(|_, tx| tx.scroll_to_instant("home-body", 0.0, 42.0));
        rt.frame(1.0 / 60.0);
        assert_eq!(rt.presented("workspace-header").unwrap().0, header);
        assert!(rt.presented("home-overview").unwrap().0[1] < header[1] + header[3]);
    }

    #[test]
    fn home_grid_gives_labels_the_space_beside_compact_or_missing_controls() {
        let mut s = State::default();
        home(&mut s, true, HomeLayout::Grid, None);
        let mut rt = Runtime::new(s, crate::view::view, (1080.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        rt.frame(1.0 / 60.0);
        let elements = rt.elements();
        let keyed = |key: &str| {
            elements.iter().find(|e| e.key.as_deref() == Some(key)).unwrap_or_else(|| panic!("missing {key}"))
        };
        for path in [paths::UPSTAIRS, paths::PATIO_LIGHTS] {
            let name = rt.state.device_name(path);
            let title = elements.iter().find(|e| e.text.as_deref() == Some(&name)).expect("device name");
            let subtitle = keyed(&format!("device-subtitle-{path}"));
            assert!(!title.text_cut, "{name} was truncated");
            assert!(!subtitle.text_cut, "{name}: {:?} was truncated", subtitle.text);
        }
        let range = keyed(&format!("thermo-readout-{}", paths::UPSTAIRS));
        assert!(range.rect[2] > 0.0 && !range.text_cut);
        assert_eq!(keyed(&format!("dimmer-{}", paths::FLOOR_LAMP)).rect[2], 184.0);
    }

    /// Renders every device scene at its own size and checks that no control spills out of
    /// the window, and no control in a row's slot spills out of that slot (it would be clipped).
    #[test]
    fn every_device_scene_keeps_its_controls_inside_the_window_and_their_slot() {
        for (name, dark, (w, h), setup) in SCENES {
            let mut s = State::default();
            setup(&mut s);
            let (w, h) = (*w as f32, *h as f32);
            let mut rt = Runtime::new(s, crate::view::view, (w, h), Env::new(*dark, 2.0));
            rt.frame(0.0);
            rt.frame(1.0 / 60.0);
            let elements = rt.elements();
            let rect_of = |key: &str| {
                elements
                    .iter()
                    .find(|e| e.key.as_deref() == Some(key))
                    .map(|e| e.rect)
            };
            if *name == OBSTRUCTED {
                let rect = |key: &str| rect_of(&format!("{key}-{GARAGE}")).expect("garage control");
                let slot = rect("device-slot");
                let subtitle = rect("device-subtitle");
                assert!(slot[1] >= subtitle[1] + subtitle[3], "controls must sit below the status");
                let mut right = slot[0];
                for key in ["cover-control-badge", "cover-btn-open", "cover-btn-close"] {
                    let [x, y, width, height] = rect(key);
                    assert!(width >= 60.0 && y + height <= h, "{key} must be visible");
                    assert!(
                        x >= right - 0.5 && x + width <= slot[0] + slot[2] + 0.5,
                        "{key} overlaps or clips: x={x}, width={width}, slot={slot:?}"
                    );
                    right = x + width;
                }
            }
            for e in &elements {
                let Some(key) = e.key.as_deref() else { continue };
                if !matches!(e.role, "button" | "radio" | "slider" | "group" | "radiogroup") {
                    continue;
                }
                let Some(at) = key.find("/home/") else { continue };
                let path = &key[at..];
                let [x, y, ew, eh] = e.rect;
                if ew <= 0.0 || y > h {
                    continue;
                }
                assert!(
                    x >= -0.5 && x + ew <= w + 0.5,
                    "{name}: {key} leaves the window: {:?}",
                    e.rect
                );
                // Row containers and the disclosure sit outside the slot by design.
                if key.starts_with("device-") {
                    continue;
                }
                let (Some(main), Some(slot)) = (
                    rect_of(&format!("device-row-main-{path}")),
                    rect_of(&format!("device-slot-{path}")),
                ) else {
                    continue;
                };
                let in_main_row = y >= main[1] - 0.5 && y + eh <= main[1] + main[3] + 0.5;
                if in_main_row {
                    assert!(
                        x >= slot[0] - 0.5 && x + ew <= slot[0] + slot[2] + 0.5,
                        "{name}: {key} is clipped by its control slot: {:?} in {slot:?}",
                        e.rect
                    );
                }
            }
        }
    }

    #[test]
    fn pressing_arm_away_then_disarm_goes_through_confirm_and_keypad() {
        let mut s = State::default();
        home(&mut s, true, HomeLayout::List, Some("Hallway"));
        let mut rt = Runtime::new(s, crate::view::view, (1280.0, 800.0), Env::new(true, 2.0));
        rt.frame(0.0);
        // A freshly shown control can need a second press in the headless runtime; every
        // control pressed here is idempotent or gone after the first press. Digits go through
        // the same message their keys send.
        let press = |rt: &mut Runtime<State>, key: &str| {
            for attempt in 0..2 {
                rt.invalidate();
                rt.frame(1.0 / 60.0);
                let Some((x, y)) = rt.find(key) else {
                    assert!(attempt > 0, "{key} should render");
                    break;
                };
                rt.pointer_down(x, y);
                rt.pointer_up(x, y);
                rt.frame(1.0 / 60.0);
            }
        };
        press(&mut rt, "alarm-arm-away-/home/hallway/alarm");
        assert_eq!(
            rt.state.latest_value(paths::ALARM, "security_system@1").unwrap()["mode"],
            json!("armed_away")
        );
        press(&mut rt, "alarm-disarm-/home/hallway/alarm");
        assert!(rt.state.devices.confirm.is_some(), "disarm must ask first");
        assert_eq!(
            rt.state.latest_value(paths::ALARM, "security_system@1").unwrap()["mode"],
            json!("armed_away")
        );
        press(&mut rt, "device-confirm-yes-/home/hallway/alarm");
        assert!(rt.state.devices.keypad.is_some(), "the panel asks for a code");
        for d in ['4', '3', '2', '1'] {
            let _ = update(&mut rt.state, Msg::Device(DeviceMsg::KeypadDigit(d)));
        }
        press(&mut rt, "keypad-submit-/home/hallway/alarm");
        assert_eq!(
            rt.state.latest_value(paths::ALARM, "security_system@1").unwrap()["mode"],
            json!("disarmed")
        );
    }

    #[test]
    fn every_scene_sets_up_without_panicking_and_names_are_unique() {
        let mut names = std::collections::BTreeSet::new();
        for (name, dark, _, setup) in SCENES {
            assert!(names.insert(*name), "duplicate scene {name}");
            let mut s = State::default();
            setup(&mut s);
            assert_eq!(s.color_scheme == ColorScheme::Dark, *dark, "{name}");
        }
    }
}
