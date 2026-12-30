//! Setup checks for the everyday integrations, and the stills of generic cameras.
//! Each script checks the same rules again before it uses them.
use super::{digest, problem, Checked, Derived, DriverSettings, FormProblem, Map, Program, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::Arc;
use wrath_adapter_vault::{
    EgressBroker, EgressBrokerConfig, EgressRequest, OAuthBroker, SystemDnsResolver,
};
use wrath_plugin_host::manifest::Transport;

pub(super) const CAMERA: &str = "generic-camera";
pub(super) const CAMERA_OWNER: &str = "/adapters/generic-camera";
const DEFAULT_STILL: &str = "/snapshot.jpg";

pub(super) fn check(
    d: &Derived,
    checked: &Checked,
    saved: &Map<String, Value>,
    sealed: &BTreeSet<String>,
) -> Result<(), FormProblem> {
    let values = &checked.values;
    let number = |key: &str, low: f64, high: f64, message: &str| {
        let ok = values
            .get(key)
            .and_then(Value::as_f64)
            .is_some_and(|n| (low..=high).contains(&n));
        if ok {
            Ok(())
        } else {
            problem(key, message)
        }
    };
    let whole = |key: &str, low: u64, high: u64, message: &str| {
        let Some(value) = values.get(key) else {
            return Ok(());
        };
        let ok = value
            .as_f64()
            .is_some_and(|n| n.fract() == 0.0 && (low as f64..=high as f64).contains(&n));
        if ok {
            Ok(())
        } else {
            problem(key, message)
        }
    };
    let interval = |low: u64, high: u64| {
        whole(
            "poll_interval_secs",
            low,
            high,
            &format!("Choose a whole number of seconds from {low} to {high}."),
        )
    };
    match d.id.as_str() {
        "wake-on-lan" => {
            whole("port", 1024, 65535, "Choose a UDP port from 1024 to 65535.")?;
            check_wake_devices(values)
        }
        "forecast-solar" => {
            number("latitude", -90.0, 90.0, "Enter a latitude from -90 to 90.")?;
            number(
                "longitude",
                -180.0,
                180.0,
                "Enter a longitude from -180 to 180.",
            )?;
            number(
                "declination",
                0.0,
                90.0,
                "Enter a tilt from 0 to 90 degrees.",
            )?;
            number(
                "azimuth",
                -180.0,
                180.0,
                "Enter a direction from -180 to 180 degrees.",
            )?;
            let message = "Enter the panels' peak power in kW, above 0 and up to 10000.";
            number("kwp", 0.0, 10000.0, message)?;
            if values.get("kwp").and_then(Value::as_f64) == Some(0.0) {
                return problem("kwp", message);
            }
            interval(900, 86400)
        }
        "electricity-maps" => {
            if !values
                .get("zone")
                .and_then(Value::as_str)
                .is_some_and(valid_zone)
            {
                return problem(
                    "zone",
                    "Enter a zone code such as DK-DK2: 2 to 32 letters, digits, - or _.",
                );
            }
            interval(300, 86400)
        }
        CAMERA => {
            interval(10, 3600)?;
            check_cameras(checked, saved, sealed)
        }
        _ => Ok(()),
    }
}

fn rows(values: &Map<String, Value>) -> impl Iterator<Item = &Value> {
    values
        .get("devices")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn valid_zone(zone: &str) -> bool {
    (2..=32).contains(&zone.len())
        && zone
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

/// Twelve lowercase hex digits of one network card's address.
fn parse_mac(raw: &str) -> Option<String> {
    let separator = [':', '-'].into_iter().find(|s| raw.contains(*s));
    let pairs: Vec<&str> = match separator {
        Some(s) => raw.split(s).collect(),
        None if raw.len() == 12 && raw.is_ascii() => {
            (0..6).map(|i| &raw[i * 2..i * 2 + 2]).collect()
        }
        None => return None,
    };
    let shaped = pairs.len() == 6
        && pairs
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    let mac = pairs.concat().to_ascii_lowercase();
    (shaped && mac != "000000000000" && mac != "ffffffffffff").then_some(mac)
}

fn check_wake_devices(values: &Map<String, Value>) -> Result<(), FormProblem> {
    let (mut macs, mut names) = (BTreeSet::new(), BTreeSet::new());
    for row in rows(values) {
        let Some(mac) = row["mac"].as_str().and_then(parse_mac) else {
            return problem(
                "devices",
                "Enter each device's own MAC address, such as 00:1A:2B:3C:4D:5E.",
            );
        };
        if !macs.insert(mac) {
            return problem("devices", "Each device needs a different MAC address.");
        }
        let Some(name) = row["name"].as_str().and_then(crate::catalog::slug) else {
            return problem("devices", "Choose a shorter device name.");
        };
        if !names.insert(name) {
            return problem("devices", "Choose a different device name.");
        }
    }
    Ok(())
}

fn plain(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"._~-".contains(&c)
}

fn reserved(c: u8) -> bool {
    b"!$'()*+,;=:@/".contains(&c)
}

/// One to five ASCII digits: a channel, a count or a size in pixels.
fn short_number(value: &str) -> bool {
    (1..=5).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}

/// `profile_1` or `profile101`.
fn named_profile(value: &str) -> bool {
    value
        .strip_prefix("profile")
        .is_some_and(|n| short_number(n.strip_prefix('_').unwrap_or(n)))
}

/// The only query settings a snapshot path may carry, each with the values it takes.
fn supported_pair(pair: &str) -> bool {
    let pair = pair.to_ascii_lowercase();
    let Some((key, value)) = pair.split_once('=') else {
        return named_profile(&pair) || pair == "snapshot";
    };
    match key {
        "channel"
        | "chn"
        | "-chn"
        | "ch"
        | "cam"
        | "camera"
        | "subtype"
        | "type"
        | "profileid"
        | "width"
        | "height"
        | "videoresolutionwidth"
        | "videoresolutionheight"
        | "compression"
        | "rotation" => short_number(value),
        "resolution" | "res" | "size" | "quality" | "stream" | "snaptype" => {
            short_number(value)
                || value
                    .split_once('x')
                    .is_some_and(|(w, h)| short_number(w) && short_number(h))
                || matches!(
                    value,
                    "main"
                        | "sub"
                        | "low"
                        | "medium"
                        | "high"
                        | "normal"
                        | "standard"
                        | "max"
                        | "half"
                        | "full"
                )
        }
        "cmd" | "command" | "action" | "msubmenu" => matches!(
            value,
            "snap"
                | "snapshot"
                | "getsnapshot"
                | "snappicture"
                | "snappicture2"
                | "snap_cgi"
                | "jpg"
                | "jpeg"
        ),
        "profile" | "streamprofile" => short_number(value) || named_profile(value),
        _ => false,
    }
}

/// A path on the camera and its query pairs. The location is shown to everyone
/// who sees the camera, so its query holds only known settings and no sign-in details.
fn still_location(raw: &str) -> Option<(&str, Vec<&str>)> {
    if raw.len() > 256 || raw.contains("..") {
        return None;
    }
    let (path, query) = match raw.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (raw, None),
    };
    let rest = path.strip_prefix('/')?;
    if path.len() > 128
        || path.contains("//")
        || path.split('/').any(|part| part == ".")
        || !rest.bytes().all(|c| plain(c) || reserved(c) || c == b'&')
    {
        return None;
    }
    let pairs: Vec<&str> = query.map(|q| q.split('&').collect()).unwrap_or_default();
    let valid = pairs.len() <= 8 && pairs.iter().all(|pair| supported_pair(pair));
    valid.then_some((path, pairs))
}

/// The id the script gives this camera.
fn camera_slug(name: &str) -> String {
    let name = name.trim();
    let slug: String = name
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .chars()
        .take(48)
        .collect();
    let slug = slug.trim_end_matches('-');
    if name.is_ascii() && !slug.is_empty() {
        return slug.to_owned();
    }
    format!(
        "camera-{}",
        &format!("{:x}", Sha256::digest(name.as_bytes()))[..12]
    )
}

/// Where and how a camera's password is used.
fn route(row: &Value) -> (Option<&str>, u64, bool, &str) {
    let tls = row["tls"] == true;
    (
        row["host"].as_str(),
        row["port"].as_u64().unwrap_or(if tls { 443 } else { 80 }),
        tls,
        row["auth"].as_str().unwrap_or("digest"),
    )
}

fn check_cameras(
    checked: &Checked,
    saved: &Map<String, Value>,
    sealed: &BTreeSet<String>,
) -> Result<(), FormProblem> {
    let mut slugs = BTreeSet::new();
    for (i, row) in rows(&checked.values).enumerate() {
        let slot = digest::key(row, "password").unwrap_or_default();
        if !slugs.insert(camera_slug(row["name"].as_str().unwrap_or_default())) {
            return problem("devices", "Choose a different device name.");
        }
        if row
            .get("port")
            .is_some_and(|n| !matches!(n.as_u64(), Some(80 | 443 | 1024..=65535)))
        {
            return problem("devices", "Choose port 80, 443 or one from 1024 to 65535.");
        }
        if row["still_path"]
            .as_str()
            .is_some_and(|raw| still_location(raw).is_none())
        {
            return problem(
                "devices",
                "Enter a snapshot path on the camera, such as /snapshot.jpg?channel=1. After the ?, only common camera settings are allowed. Enter sign-in details in their own fields.",
            );
        }
        let entered = checked.secrets.contains_key(&slot);
        if !entered && !sealed.contains(&slot) {
            continue;
        }
        let user = row["username"].as_str().unwrap_or_default();
        if user.is_empty()
            || user.len() > 128
            || user.contains([':', '"', '\\'])
            || user.chars().any(char::is_control)
        {
            return problem(
                &format!("devices.{i}.username"),
                "Enter the user name that goes with this password.",
            );
        }
        let moved = !entered
            && rows(saved)
                .find(|old| digest::key(old, "password").as_ref() == Some(&slot))
                .is_some_and(|old| route(old) != route(row));
        if moved {
            return problem(
                &format!("devices.{i}.password"),
                "Enter the password again after changing the address, connection or sign-in method.",
            );
        }
    }
    Ok(())
}

/// The configured location, when the fact names exactly this camera and location.
fn still_request<'a>(row: &'a Value, fact: &wrath_core::Event) -> Option<&'a str> {
    let slug = camera_slug(row["name"].as_str()?);
    let f = &fact.payload;
    if f["kind"] != "jpeg"
        || fact.emitter.as_str() != CAMERA_OWNER
        || f["camera"].as_str() != Some(slug.as_str())
        || fact.path.as_str() != format!("/{CAMERA}/cameras/{slug}")
    {
        return None;
    }
    let target = row["still_path"].as_str().unwrap_or(DEFAULT_STILL);
    let (path, query) = still_location(target)?;
    let listed = match &f["query"] {
        Value::Null => Vec::new(),
        Value::Array(items) => items
            .iter()
            .map(Value::as_str)
            .collect::<Option<Vec<_>>>()?,
        _ => return None,
    };
    (f["path"].as_str() == Some(path) && listed == query).then_some(target)
}

pub(super) async fn snapshot(
    plugins: &super::Plugins,
    section: &DriverSettings,
    vault: Option<&Arc<super::VaultStore>>,
    fact: &wrath_core::Event,
) -> Option<Vec<u8>> {
    let plugin = plugins.get(CAMERA).filter(|p| p.bundled)?;
    let Program::Script(script) = &plugin.program else {
        return None;
    };
    let settings = plugin.validate(section).ok()?;
    let (row, target) =
        rows(&settings.values).find_map(|row| Some((row, still_request(row, fact)?)))?;
    let key = digest::key(row, "password")?;
    let signed_in = settings.secrets.contains(&key);
    let store = digest::scoped_vault(script, &settings, vault, &key).ok()?;
    let plan = super::bundled::instance(script, row, signed_in).ok()?;
    let plan = plan.derived();
    let Transport::LanHttp { port } = plan.transport else {
        return None;
    };
    let scheme = if row["tls"] == true { "https" } else { "http" };
    let config = EgressBrokerConfig {
        max_redirects: 0,
        max_response_bytes: wrath_server::MAX_SNAPSHOT_BYTES,
        ..Default::default()
    };
    let broker = EgressBroker::with_components(
        store.clone(),
        Arc::new(OAuthBroker::disabled(store)),
        Arc::new(SystemDnsResolver),
        config,
    );
    let request = EgressRequest {
        method: "GET".into(),
        url: format!("{scheme}://{}:{port}{target}", row["host"].as_str()?),
        headers: Vec::new(),
        body: None,
        timeout_ms: Some(10_000),
    };
    let manifest = plan.adapter_manifest(env!("CARGO_PKG_VERSION"));
    let response = broker
        .execute_with(&manifest, request, &plan.egress_options())
        .await
        .ok()?;
    (200..300)
        .contains(&response.status)
        .then_some(response.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn form(id: &str, input: Value) -> Result<Checked, FormProblem> {
        let plugins = super::super::bundled::catalog(None);
        super::super::check_form(
            &plugins[id].derived,
            input.as_object().unwrap(),
            &Map::new(),
            &BTreeSet::new(),
        )
    }

    const JPEG: &[u8] = &[0xff, 0xd8, 0xff, 0xe0, 0xff, 0xd9];

    #[test]
    fn wake_forms_check_every_mac_and_the_port() {
        let one = |mac: &str| {
            form(
                "wake-on-lan",
                json!({"devices":[{"name":"Desk","mac":mac}]}),
            )
        };
        for good in ["00:1A:2B:3C:4D:5E", "00-1a-2b-3c-4d-5e", "001A2B3C4D5E"] {
            assert!(one(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "00:1A-2B:3C:4D:5E",
            "0:1A:2B:3C:4D:5E",
            "00:1A:2B:3C:4D",
            "00:1A:2B:3C:4D:5G",
            "001A.2B3C.4D5E",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "éééééé",
        ] {
            assert!(one(bad).is_err(), "{bad}");
        }
        let twice = json!({"devices":[{"name":"A","mac":"001a2b3c4d5e"},{"name":"B","mac":"00:1A:2B:3C:4D:5E"}]});
        assert!(form("wake-on-lan", twice).is_err());
        let port = |p: u64| {
            form(
                "wake-on-lan",
                json!({"devices":[{"name":"Desk","mac":"001a2b3c4d5e"}],"port":p}),
            )
        };
        assert!(port(9000).is_ok());
        assert!(port(9).is_err());
        assert!(form(
            "wake-on-lan",
            json!({"devices":[{"name":"Desk","mac":"001a2b3c4d5e","host":"8.8.8.8"}]})
        )
        .is_err());
    }

    #[test]
    fn cloud_forms_check_ranges_zones_and_intervals() {
        let roof =
            json!({"latitude":-33.87,"longitude":151.21,"declination":25,"azimuth":-150,"kwp":6.6});
        assert!(form("forecast-solar", roof.clone()).is_ok());
        for (key, bad) in [
            ("latitude", 90.1),
            ("longitude", -180.5),
            ("declination", 91.0),
            ("azimuth", 181.0),
            ("kwp", 0.0),
            ("kwp", 10001.0),
            ("poll_interval_secs", 899.0),
            ("poll_interval_secs", 1000.5),
        ] {
            let mut input = roof.clone();
            input[key] = json!(bad);
            assert_eq!(form("forecast-solar", input).unwrap_err().field, key);
        }
        let grid = |zone: &str| form("electricity-maps", json!({"zone":zone,"api_key":"sample"}));
        assert_eq!(grid("DK-DK2").unwrap().secrets["api_key"], "sample");
        for bad in [
            "D",
            "DK DK2",
            "DE&x=1",
            "DE/..",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456",
        ] {
            assert_eq!(grid(bad).unwrap_err().field, "zone", "{bad}");
        }
        assert!(form(
            "electricity-maps",
            json!({"zone":"DE","api_key":"sample","poll_interval_secs":299})
        )
        .is_err());
    }

    #[test]
    fn camera_forms_check_paths_and_sign_in() {
        let camera = |extra: Value| {
            let mut row = json!({"name":"Porch","host":"192.168.1.40"});
            row.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            form(CAMERA, json!({"devices":[row]}))
        };
        for good in [
            "/jpg/image.jpg",
            "/cgi-bin/snapshot.cgi?channel=1&subtype=0",
            "/axis-cgi/jpg/image.cgi?camera=1&resolution=640x480&compression=25",
            "/webcapture.jpg?command=snap&channel=1&stream=sub",
            "/cgi-bin/api.cgi?cmd=Snap&channel=0&snapType=main&width=1280&height=720",
            "/SnapshotJPEG?Resolution=320x240&Quality=Standard",
            "/cgi-bin/video.cgi?msubmenu=jpg&profile=Profile_1",
            "/onvif-http/snapshot?Profile_1",
            "/onvif-http/snapshot?Profile_101",
        ] {
            assert!(camera(json!({"still_path":good})).is_ok(), "{good}");
        }
        for bad in [
            "snap.jpg",
            "//evil/x",
            "http://evil/x",
            "/a/../b",
            "/a/%2e%2e/b",
            "/a\\b",
            "/a#b",
            "/a b",
            "/a\u{7}b",
            "/a?channel=../c",
            "/snap?",
            "/snap.cgi?user=a&pwd=b",
            "/snap.cgi?Token=x",
            "/a.cgi?session=abc123",
            "/a.cgi?access_key=abc123",
            "/a.cgi?signature=abc123",
            "/a.cgi?X-Amz-Signature=abc123",
            "/a.cgi?channel=1&sig=abc123",
            "/a.cgi?constructor=1",
            "/a.cgi?toString=1",
            "/a.cgi?abc123",
            "/a.cgi?12345",
            "/a.cgi?Profile_abc123",
            "/a.cgi?channel",
            "/a.cgi?channel=",
            "/a.cgi?channel=abc123",
            "/a.cgi?channel=123456",
            "/a.cgi?channel=1;session=abc",
            "/a.cgi?resolution=640x",
            "/a.cgi?resolution=640x480x2",
            "/a.cgi?cmd=reboot",
            "/a.cgi?profile=abc123",
        ] {
            assert!(camera(json!({"still_path":bad})).is_err(), "{bad}");
        }
        assert!(camera(json!({"port":22})).is_err());
        assert!(camera(json!({"password":"sample"})).is_err());
        assert!(camera(json!({"password":"sample","username":"a:b"})).is_err());
        let checked = camera(json!({"password":"sample","username":"viewer","tls":true})).unwrap();
        assert_eq!(checked.secrets["devices.porch.password"], "sample");

        let plugins = super::super::bundled::catalog(None);
        let sealed = checked.secrets.keys().cloned().collect();
        let plain = json!({"devices":[{"name":"Porch","host":"192.168.1.40","username":"viewer","tls":false}]});
        let moved = super::super::check_form(
            &plugins[CAMERA].derived,
            plain.as_object().unwrap(),
            &checked.values,
            &sealed,
        );
        assert!(moved.is_err(), "dropping HTTPS needs the password again");
    }

    #[test]
    fn camera_ids_match_the_script() {
        assert_eq!(camera_slug(" Front  Door 2 "), "front-door-2");
        assert_eq!(camera_slug("Küche"), "camera-a9ec872e6619");
        assert_eq!(camera_slug("!!!").len(), 19);
    }

    fn still(slug: &str, payload: Value) -> wrath_core::Event {
        wrath_core::Event::fact(
            wrath_core::ThingId::mint(),
            wrath_core::Path::new(format!("/{CAMERA}/cameras/{slug}")).unwrap(),
            wrath_core::SchemaName::parse("camera.snapshot@1").unwrap(),
            payload,
            wrath_core::PrincipalId::new(CAMERA_OWNER).unwrap(),
            wrath_core::Origin::Adapter,
        )
    }

    #[test]
    fn stills_use_only_the_configured_location() {
        let row = json!({"name":"Porch","host":"192.168.1.40","still_path":"/snap.cgi?channel=1"});
        let good = json!({"camera":"porch","kind":"jpeg","path":"/snap.cgi","query":["channel=1"]});
        assert_eq!(
            still_request(&row, &still("porch", good.clone())),
            Some("/snap.cgi?channel=1")
        );
        assert!(still_request(&row, &still("other", good.clone())).is_none());
        for (key, bad) in [
            ("path", json!("/admin")),
            ("query", json!(["channel=2"])),
            ("camera", json!("gate")),
        ] {
            let mut payload = good.clone();
            payload[key] = bad;
            assert!(
                still_request(&row, &still("porch", payload)).is_none(),
                "{key}"
            );
        }
        let leaky =
            json!({"name":"Porch","host":"192.168.1.40","still_path":"/snap.cgi?session=abc123"});
        let mut leaked = good.clone();
        leaked["query"] = json!(["session=abc123"]);
        assert!(still_request(&leaky, &still("porch", leaked)).is_none());
        let mut forged = still("porch", good);
        forged.emitter = wrath_core::PrincipalId::new("/adapters/other").unwrap();
        assert!(still_request(&row, &forged).is_none());
        let plain = json!({"name":"Porch","host":"192.168.1.40"});
        let fact = still(
            "porch",
            json!({"camera":"porch","kind":"jpeg","path":"/snapshot.jpg"}),
        );
        assert_eq!(still_request(&plain, &fact), Some("/snapshot.jpg"));
    }

    #[tokio::test]
    async fn a_running_camera_reports_a_location_the_hub_then_fetches() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use wrath_adapter_vault::{SecretEntry, SecretKind, SecretValue};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = vec![0; 2048];
                let n = stream.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..n]).into_owned();
                // "viewer:sample" in base64.
                let allowed = request.starts_with("GET /snap.cgi?channel=1 ")
                    && request.contains("dmlld2VyOnNhbXBsZQ==");
                let status = if allowed {
                    "200 OK"
                } else {
                    "401 Unauthorized"
                };
                let head = format!("HTTP/1.1 {status}\r\ncontent-type: image/jpeg\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", JPEG.len());
                let _ = stream.write_all(&[head.as_bytes(), JPEG].concat()).await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let network = super::super::PluginNetwork {
            lan_ranges: vec!["127.0.0.1/32".into()],
            bind: std::net::Ipv4Addr::LOCALHOST,
            broadcast: std::net::Ipv4Addr::LOCALHOST,
        };
        let plugins = super::super::Plugins::new(dir.path(), Some(network));
        let plugin = plugins.get(CAMERA).unwrap();
        let settings: DriverSettings = serde_json::from_value(json!({
            "devices":[{"name":"Back Yard","host":"127.0.0.1","port":port,"still_path":"/snap.cgi?channel=1",
                "auth":"basic","username":"viewer"}],
            "devices.back-yard.password":"secret://devices.back-yard.password"
        })).unwrap();
        let vault = Arc::new(super::super::VaultStore::in_memory());
        vault
            .put(SecretEntry::new(
                plugin.derived.principal(),
                "devices.back-yard.password",
                vec!["127.0.0.1".into()],
                SecretKind::StaticToken,
                SecretValue::from_utf8("sample"),
                None,
            ))
            .unwrap();
        let Program::Script(script) = &plugin.program else {
            panic!()
        };
        let checked = plugin.validate(&settings).unwrap();
        let adapter = digest::adapter(script, &checked, Some(&vault), None)
            .await
            .unwrap();
        let hub = wrath_adapter_sdk::TestHarness::new();
        super::super::schemas::register(hub.bus()).unwrap();
        hub.mount_adapter(adapter).await.unwrap();
        let schema = wrath_core::SchemaName::parse("camera.snapshot@1").unwrap();
        let fact = hub
            .next_fact_matching(
                "/generic-camera/cameras/back-yard",
                schema,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(fact.payload["requires_auth"], true);
        let sections = std::collections::BTreeMap::from([(CAMERA.to_owned(), settings)]);
        let bytes = super::super::local::snapshot(&plugins, &sections, Some(&vault), &fact).await;
        assert_eq!(bytes.as_deref(), Some(JPEG));
        hub.shutdown();
    }
}
