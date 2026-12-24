use crate::*;
use serde_json::json;

#[test]
fn scalars_reject_non_finite_and_out_of_range_values_even_through_serde() {
    macro_rules! domain {
        ($ty:ty, $min:expr, $max:expr) => {{
            for n in [$min, $max] {
                assert_eq!(<$ty>::try_new(n).unwrap().as_f64(), n);
            }
            for n in [
                f64::NAN,
                f64::NEG_INFINITY,
                f64::INFINITY,
                $min - 0.01,
                $max + 0.01,
            ] {
                assert!(<$ty>::try_new(n).is_none());
                assert!(serde_json::from_value::<$ty>(json!(n)).is_err());
            }
        }};
    }
    domain!(UnitFloat, 0., 1.);
    domain!(HueDegrees, 0., 360.);
    domain!(Celsius, -100., 150.);
    domain!(ThermostatSetpointC, 5., 35.);
    domain!(HumidityPercent, 0., 100.);
    assert_eq!(UnitFloat::clamped(f64::NAN).as_f64(), 0.);
    assert_eq!(UnitFloat::clamped(f64::INFINITY).as_f64(), 1.);
    assert_eq!(UnitFloat::clamped(-1.).as_f64(), 0.);
    assert_eq!(UnitFloat::from_percent(f64::NAN).as_f64(), 0.);
    for pct in 0..=100 {
        assert_eq!(UnitFloat::from_percent(f64::from(pct)).to_percent_u8(), pct);
    }
    assert_ne!(Observed::default(), Observed::Observed(false));
}

#[test]
fn color_temperature_preserves_the_source_unit() {
    for k in 1_000..=20_000 {
        let kelvin = Kelvin::try_new(k).unwrap();
        assert_eq!(Kelvin::from_mireds(kelvin.to_mireds()), kelvin);
    }
    for m in 50..=1_000 {
        let mireds = Mireds::try_new(m).unwrap();
        assert_eq!(Kelvin::from_mireds(mireds).to_mireds().as_u16(), m);
        assert_eq!(Mireds::try_hap(m).is_some(), (140..=500).contains(&m));
    }
    for raw in [0, 49, 1001, u16::MAX] {
        assert!(Mireds::try_new(raw).is_none());
        assert!(serde_json::from_value::<Mireds>(json!(raw)).is_err());
    }
    for raw in [0, 999, 20_001, u16::MAX] {
        assert!(Kelvin::try_new(raw).is_none());
        assert!(serde_json::from_value::<Kelvin>(json!(raw)).is_err());
    }
    assert!(ColorTempCommand::from_value(&json!({"kelvin":4000,"mireds":500})).is_none());
    assert_eq!(
        ColorTempCommand::from(Mireds::try_hap(250).unwrap()).to_value(),
        json!({"kelvin":4000,"mireds":250})
    );
}

#[test]
fn aliases_are_input_only_and_invalid_combinations_do_not_become_writes() {
    let legacy = json!({"heat_celsius":18., "cool_celsius":25.});
    let canonical = json!({"heat_setpoint_celsius":18., "cool_setpoint_celsius":25.});
    assert_eq!(
        ThermostatCommand::from_value(&legacy).unwrap().to_value(),
        canonical
    );
    assert_eq!(
        ThermostatCommand::from_value(&json!({"mode":"HEAT_COOL"})),
        Some(ThermostatCommand::SetMode(ThermostatMode::Auto))
    );
    for bad in [
        json!({"heat_celsius":18., "heat_setpoint_celsius":18.001}),
        json!({"target_celsius":18., "cool_celsius":25.}),
        json!({"target_celsius":18., "mode":"heat"}),
        json!({"target_celsius":36.}),
        json!({"mode":"unknown"}),
        json!({"display_units":"kelvin"}),
        json!({"fan_timer_seconds":-1}),
    ] {
        assert_eq!(ThermostatCommand::from_value(&bad), None);
    }
    assert!(BrightnessCommand::from_value(&json!({"level":50})).is_none());
    assert!(ColorCommand::from_value(&json!({"hue":0,"saturation":50})).is_none());
    assert!(CoverCommand::from_value(&json!({"position":50})).is_none());
    assert!(FanCommand::from_value(&json!({"speed":101})).is_none());
    assert!(SecurityTarget::from_value(&json!({"target_state":"triggered"})).is_none());
    assert_eq!(
        SecurityState::parse("triggered"),
        Some(SecurityState::Alarm)
    );
    assert_eq!(
        CoverState::parse("closed_timeout"),
        Some(CoverState::ClosedTimeout)
    );
    assert_eq!(
        CoverState::parse("open_timeout"),
        Some(CoverState::OpenTimeout)
    );
}
