//! One numeric reading per expanded row. Missing buckets stay gaps in the chart.
use super::model::DeviceKind;
use crate::protocol::ThingRecord;
use crate::state::{Effect, State};
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
pub struct Statistics {
    pub path: String,
    pub device_id: String,
    pub bucket: String,
    pub from: String,
    pub series: Vec<Series>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Series {
    pub metric: String,
    pub schema_name: String,
    pub buckets: Vec<Bucket>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Bucket {
    pub start: String,
    pub mean: f64,
    pub min: f64,
    pub max: f64,
    pub delta: Option<f64>,
}

pub struct History {
    pub generation: u64,
    pub window: HistoryWindow,
    pub metric: Option<&'static str>,
    pub device_id: String,
    pub loading: bool,
    pub failed: bool,
    pub chart: Option<Chart>,
}

pub struct Snapshot {
    pub generation: u64,
    pub device_id: String,
    pub loading: bool,
    /// When the app received the image, independent of the camera's capture time.
    pub loaded_at_ms: u64,
    /// Retains the cache's Pixels while the worker decodes and until this row closes.
    pub image: Option<rune::Image>,
}

pub struct Chart {
    pub window: HistoryWindow,
    pub metric: String,
    pub values: Vec<Option<f64>>,
    pub low: f64,
    pub high: f64,
    pub total: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryWindow {
    pub bucket: &'static str,
    pub count: usize,
    pub short: &'static str,
    pub label: &'static str,
}

impl HistoryWindow {
    const fn new(bucket: &'static str, count: usize, short: &'static str, label: &'static str) -> Self {
        Self { bucket, count, short, label }
    }

    pub fn step_ms(self) -> u64 {
        match self.bucket {
            "5m" => 300_000,
            "1h" => 3_600_000,
            "1d" => 86_400_000,
            _ => unreachable!(),
        }
    }
}

pub const WINDOWS: &[HistoryWindow] = &[
    HistoryWindow::new("5m", 12, "1h", "Last hour"),
    HistoryWindow::new("5m", 36, "3h", "Last 3 hours"),
    HistoryWindow::new("5m", 72, "6h", "Last 6 hours"),
    HistoryWindow::new("5m", 144, "12h", "Last 12 hours"),
    HistoryWindow::new("1h", 24, "24h", "Last 24 hours"),
    HistoryWindow::new("1h", 48, "2d", "Last 2 days"),
    HistoryWindow::new("1h", 72, "3d", "Last 3 days"),
    HistoryWindow::new("1h", 168, "7d", "Last 7 days"),
    HistoryWindow::new("1d", 14, "14d", "Last 14 days"),
    HistoryWindow::new("1d", 30, "30d", "Last 30 days"),
    HistoryWindow::new("1d", 90, "90d", "Last 90 days"),
];
pub const DEFAULT_WINDOW: HistoryWindow = WINDOWS[4];

const READINGS: &[(&str, &str)] = &[
    ("thermostat@1", "current_celsius"),
    ("thermostat@1", "current_temp"),
    ("energy_daily@1", "solar_kwh"),
    ("energy_daily@1", "consumption_kwh"),
    ("energy_daily@1", "grid_export_kwh"),
    ("energy_daily@1", "grid_import_kwh"),
    ("energy_daily@1", "self_consumed_kwh"),
    ("energy_daily@1", "battery_charge_kwh"),
    ("energy_daily@1", "battery_discharge_kwh"),
    ("energy.summary@1", "grid_import_kwh"),
    ("energy@1", "kwh"),
    ("energy.kwh@1", "kwh"),
    ("energy@1", "energy_kwh"),
    ("power@1", "watts"),
    ("energy@1", "power_watts"),
    ("temperature@1", "celsius"),
    ("humidity@1", "percent"),
    ("illuminance@1", "lux"),
    ("co2@1", "level"),
    ("battery@1", "level"),
];

/// Daily-bucket stops for devices that only emit `energy_daily@1` rollups (no empty hourly stops).
pub const DAILY_WINDOWS: &[HistoryWindow] = &[
    HistoryWindow::new("1d", 7, "7d", "Last 7 days"),
    HistoryWindow::new("1d", 14, "14d", "Last 14 days"),
    HistoryWindow::new("1d", 30, "30d", "Last 30 days"),
    HistoryWindow::new("1d", 60, "60d", "Last 60 days"),
    HistoryWindow::new("1d", 90, "90d", "Last 90 days"),
];

/// Daily-bucket default (14 days) for devices that only emit `energy_daily@1` rollups.
pub const DAILY_DEFAULT_WINDOW: HistoryWindow = DAILY_WINDOWS[1];

pub fn is_daily_only(thing: &ThingRecord) -> bool {
    let has_daily = thing.schemas_emitted.iter().any(|s| s == "energy_daily@1");
    let has_live = thing
        .schemas_emitted
        .iter()
        .any(|s| matches!(s.as_str(), "power@1" | "energy@1" | "energy.kwh@1"));
    has_daily && !has_live
}

/// Curated segmented-control stops for standard devices across 5m, 1h, and 1d buckets.
pub const PICKER_WINDOWS: &[HistoryWindow] = &[
    WINDOWS[0],  // 1h (5m)
    WINDOWS[2],  // 6h (5m)
    WINDOWS[4],  // 24h (1h)
    WINDOWS[7],  // 7d (1h)
    WINDOWS[9],  // 30d (1d)
    WINDOWS[10], // 90d (1d)
];

pub fn windows_for(thing: &ThingRecord) -> &'static [HistoryWindow] {
    if is_daily_only(thing) { DAILY_WINDOWS } else { PICKER_WINDOWS }
}

/// Returns a daily-bucket window for devices that only emit daily rollups (`energy_daily@1`),
/// else `DEFAULT_WINDOW` (24 hours).
pub fn default_window(thing: &ThingRecord) -> HistoryWindow {
    if is_daily_only(thing) { DAILY_DEFAULT_WINDOW } else { DEFAULT_WINDOW }
}

pub fn is_summable(metric: &str) -> bool {
    matches!(
        metric,
        "kwh"
            | "energy_kwh"
            | "solar_kwh"
            | "consumption_kwh"
            | "self_consumed_kwh"
            | "grid_import_kwh"
            | "grid_export_kwh"
            | "battery_charge_kwh"
            | "battery_discharge_kwh"
    )
}

pub fn is_zero_based(metric: &str) -> bool {
    is_summable(metric) || matches!(metric, "watts" | "power_watts" | "lux" | "percent")
}

pub fn supports_history(kind: DeviceKind, thing: &ThingRecord) -> bool {
    matches!(kind, DeviceKind::Thermostat | DeviceKind::Sensor)
        || thing.schemas_emitted.iter().any(|s| {
            matches!(
                s.as_str(),
                "power@1" | "energy@1" | "energy.kwh@1" | "energy.summary@1" | "energy_daily@1"
            )
        })
}

pub fn load(s: &mut State, path: String, window: HistoryWindow) -> Vec<Effect> {
    if !s.devices.expanded.contains(&path) {
        return Vec::new();
    }
    let Some(thing) = s.things.iter().find(|t| t.primary_path == path) else {
        return Vec::new();
    };
    let kind = super::view_for(s, thing).kind;
    let device_id = thing.thing_id.id.clone();
    s.detail_generation += 1;
    let generation = s.detail_generation;
    if kind == DeviceKind::Camera {
        if s.connection().is_demo() {
            return Vec::new();
        }
        s.snapshots.insert(
            path.clone(),
            Snapshot {
                generation,
                device_id: device_id.clone(),
                loading: true,
                loaded_at_ms: 0,
                image: None,
            },
        );
        return vec![Effect::LoadCameraSnapshot { path, device_id, generation }];
    }
    if !supports_history(kind, thing) {
        return Vec::new();
    }
    let metric = metric_for(window, |schema| s.latest_value(&path, schema));
    let demo = s.connection().is_demo();
    // Keep the last chart through a refresh, even when switching time ranges.
    let chart = s
        .statistics
        .remove(&path)
        .filter(|h| h.device_id == device_id && h.metric == metric)
        .and_then(|h| h.chart);
    s.statistics.insert(
        path.clone(),
        History {
            generation,
            window,
            metric,
            device_id,
            loading: !demo,
            failed: false,
            chart: chart.filter(|c| !demo || c.window == window),
        },
    );
    if demo {
        return Vec::new();
    }
    vec![Effect::LoadStatistics { path, window, metric, generation }]
}

/// The first reading the device reports that the window's bucket can chart. Daily rollups only
/// have `1d` buckets, so a hybrid device charts its live meter on finer windows.
fn metric_for<'a>(
    window: HistoryWindow,
    latest: impl Fn(&str) -> Option<&'a serde_json::Value>,
) -> Option<&'static str> {
    READINGS
        .iter()
        .filter(|&&(schema, _)| schema != "energy_daily@1" || window.bucket == "1d")
        .find_map(|&(schema, field)| latest(schema)?.get(field)?.as_f64().map(|_| field))
}

impl State {
    pub(crate) fn finish_history(&mut self, generation: u64, reply: Result<Statistics, String>) {
        let path = match &reply {
            Ok(result) => &result.path,
            Err(path) => path,
        };
        let Some(history) = self.statistics.get_mut(path).filter(|h| h.generation == generation) else {
            return;
        };
        history.loading = false;
        history.failed = reply.is_err();
        if let Ok(result) = reply {
            history.chart = history.chart(result);
        }
    }
}

impl History {
    pub fn chart(&self, result: Statistics) -> Option<Chart> {
        if self.device_id != result.device_id || self.window.bucket != result.bucket {
            return None;
        }
        let series = result
            .series
            .into_iter()
            .filter(|s| !s.buckets.is_empty() && self.metric.is_none_or(|m| m == s.metric))
            .min_by_key(|s| {
                READINGS
                    .iter()
                    .position(|&(schema, field)| schema == s.schema_name && field == s.metric)
                    .unwrap_or(usize::MAX)
            })?;
        let (step, count) = (self.window.step_ms(), self.window.count);
        let start = crate::approval_words::timestamp_ms(&result.from)?.div_ceil(step);
        let mut values = vec![None; count];
        let mut low = f64::INFINITY;
        let mut high = f64::NEG_INFINITY;
        let counter = series.buckets.iter().any(|b| b.delta.is_some());
        for b in series.buckets {
            let Some(time) = crate::approval_words::timestamp_ms(&b.start) else {
                continue;
            };
            let Some(index) = (time / step).checked_sub(start) else {
                continue;
            };
            if index >= count as u64 {
                continue;
            }
            let value = if counter {
                let Some(delta) = b.delta else { continue };
                delta
            } else {
                b.mean
            };
            values[index as usize] = Some(value);
            low = low.min(if counter { value } else { b.min });
            high = high.max(if counter { value } else { b.max });
        }
        if !low.is_finite() || !high.is_finite() {
            return None;
        }
        let total = (counter || is_summable(&series.metric)).then(|| values.iter().flatten().sum());
        Some(Chart { window: self.window, metric: series.metric, values, low, high, total })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn hybrid_energy_devices_pick_a_metric_the_bucket_can_chart() {
        let daily = json!({"date": "2026-12-18", "solar_kwh": 27.2});
        let power = json!({"watts": 840.0});
        let latest = |schema: &str| match schema {
            "energy_daily@1" => Some(&daily),
            "power@1" => Some(&power),
            _ => None,
        };
        assert_eq!(metric_for(DEFAULT_WINDOW, latest), Some("watts"));
        assert_eq!(metric_for(WINDOWS[0], latest), Some("watts"));
        assert_eq!(metric_for(WINDOWS[9], latest), Some("solar_kwh"));

        let battery = json!({"date": "2026-12-18", "battery_discharge_kwh": 2.5});
        let only_battery = |schema: &str| (schema == "energy_daily@1").then_some(&battery);
        assert_eq!(metric_for(DAILY_DEFAULT_WINDOW, only_battery), Some("battery_discharge_kwh"));
        assert_eq!(metric_for(DEFAULT_WINDOW, only_battery), None);
    }
}
