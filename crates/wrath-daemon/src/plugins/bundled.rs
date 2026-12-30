//! First-party integrations run from the sources shipped in this binary.
use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::Value;
use wrath_plugin_host::ScriptPackage;

use super::{Installed, Program};

struct Bundle {
    id: &'static str,
    source: &'static str,
}

macro_rules! bundle {
    ($id:literal) => {
        Bundle {
            id: $id,
            source: include_str!(concat!("../../../../integrations/", $id, "/index.js")),
        }
    };
}

const BUNDLES: &[Bundle] = &[
    bundle!("august-yale"),
    bundle!("bambu"),
    bundle!("calendar"),
    bundle!("came-connect"),
    bundle!("dlna"),
    bundle!("ecobee"),
    bundle!("electricity-maps"),
    bundle!("ev"),
    bundle!("forecast-solar"),
    bundle!("frigate"),
    bundle!("generic-camera"),
    bundle!("govee"),
    bundle!("govee-cloud"),
    bundle!("hvac"),
    bundle!("ipp"),
    bundle!("irrigation"),
    bundle!("kasa"),
    bundle!("lifx"),
    bundle!("media"),
    bundle!("meross"),
    bundle!("notify"),
    bundle!("nuki"),
    bundle!("rachio"),
    bundle!("ring"),
    bundle!("schlage"),
    bundle!("shelly"),
    bundle!("solar"),
    bundle!("somfy-tahoma"),
    bundle!("sonoff"),
    bundle!("sonos"),
    bundle!("sunrun"),
    bundle!("tesla"),
    bundle!("thread"),
    bundle!("tuya"),
    bundle!("tv"),
    bundle!("unifi"),
    bundle!("upnp"),
    bundle!("ups"),
    bundle!("vacuum"),
    bundle!("wake-on-lan"),
    bundle!("wiz"),
    bundle!("wled"),
    bundle!("yeelight"),
];

/// Whether `id` belongs to an integration shipped in this binary.
pub fn is_bundled(id: &str) -> bool {
    BUNDLES.iter().any(|bundle| bundle.id == id)
}

impl Bundle {
    fn load(&self, ranges: Option<&[&str]>) -> Result<Installed, String> {
        let fixed_replies = self.id == "govee" && ranges.is_none();
        let local;
        let ranges = if fixed_replies {
            local = [
                wrath_plugin_host::manifest::DEFAULT_LAN_CIDRS,
                &["127.0.0.1/32"],
            ]
            .concat();
            Some(local.as_slice())
        } else {
            ranges
        };
        let script = ScriptPackage::compile(self.source, ranges).map_err(|err| err.to_string())?;
        let derived = script.derived();
        if derived.id != self.id || crate::integrations::static_id(self.id).is_some() {
            return Err("the plugin id does not match its folder or is already in use".into());
        }
        let mut derived = derived.clone();
        if self.id == "notify" {
            derived.controls_devices = false;
        }
        // Loopback is reserved for the local reply socket, never a form target.
        if fixed_replies {
            derived.lan_cidrs.retain(|cidr| cidr != "127.0.0.1/32");
        }
        Ok(Installed {
            derived,
            program: Program::Script(Box::new(script)),
            bundled: true,
            source_digest: None,
        })
    }
}

pub(super) fn catalog(ranges: Option<&[&str]>) -> BTreeMap<&'static str, Arc<Installed>> {
    BUNDLES
        .iter()
        .filter_map(|bundle| match bundle.load(ranges) {
            Ok(plugin) => Some((bundle.id, Arc::new(plugin))),
            Err(reason) => {
                tracing::warn!(plugin = bundle.id, %reason, "Could not offer the bundled plugin");
                None
            }
        })
        .collect()
}

/// Select the transport before the host inspects the script's authority.
/// A TCP session has no UDP or broadcast permission.
pub(super) fn kasa_tcp(ranges: Option<&[&str]>) -> Result<ScriptPackage, String> {
    let mut params = Params::new();
    param(&mut params, "useTcp", true);
    let package = ScriptPackage::compile_with_params(bundle!("kasa").source, &params, ranges)
        .map_err(|err| err.to_string())?;
    if package.derived().id != "kasa" || package.derived().tcp.is_none() {
        return Err("Could not load the Kasa TCP transport.".into());
    }
    Ok(package)
}

pub(super) fn dns_name(host: &str) -> bool {
    wrath_plugin_host::script_spec::check_host(host).is_ok()
}

type Params = serde_json::Map<String, Value>;

fn param(params: &mut Params, key: &str, value: impl Into<Value>) {
    params.insert(key.to_owned(), value.into());
}

/// Compile the selected transport with only checked ports and exact DNS names.
/// Each choice reaches the script's `spec` function as a typed parameter;
/// the shipped source itself is never edited.
pub(super) fn instance(
    script: &ScriptPackage,
    device: &Value,
    authenticated: bool,
) -> Result<ScriptPackage, String> {
    let d = script.derived();
    let id = d.id.as_str();
    let mut params = Params::new();
    let (source, default) = match id {
        "tv" => (
            bundle!("tv").source,
            if device["brand"] == "roku" { 8060 } else { 80 },
        ),
        "calendar" | "media" => {
            let tls = authenticated || device["scheme"] == "https";
            param(&mut params, "tls", tls);
            let source = if id == "media" {
                bundle!("media").source
            } else {
                bundle!("calendar").source
            };
            (source, if tls { 443 } else { 80 })
        }
        "notify" => {
            let url = device["url"].as_str().and_then(|s| url::Url::parse(s).ok());
            let tls = url.as_ref().is_some_and(|u| u.scheme() == "https");
            let port = u64::from(url.and_then(|u| u.port_or_known_default()).unwrap_or(80));
            let auth = if device["kind"] == "webhook" {
                "hmacsha256"
            } else if authenticated {
                "bearer"
            } else {
                ""
            };
            param(&mut params, "includeDefaultChannel", true);
            param(&mut params, "tls", tls);
            param(&mut params, "auth", auth);
            (bundle!("notify").source, port)
        }
        "hvac" if device["kind"] == "venstar" => {
            param(&mut params, "useTcp", false);
            (bundle!("hvac").source, 80)
        }
        "hvac" => (bundle!("hvac").source, 6444),
        "tuya" => (bundle!("tuya").source, 6668),
        "vacuum" => (bundle!("vacuum").source, 80),
        "irrigation" => (bundle!("irrigation").source, 80),
        "thread" => (bundle!("thread").source, 8081),
        "upnp" => (bundle!("upnp").source, 5000),
        "ipp" => {
            param(&mut params, "tls", device["tls"] == true);
            (bundle!("ipp").source, 631)
        }
        "dlna" => (bundle!("dlna").source, 8200),
        "generic-camera" => {
            let tls = device["tls"] == true;
            param(&mut params, "tls", tls);
            if authenticated {
                param(&mut params, "auth", device["auth"].as_str().unwrap_or("digest"));
                param(&mut params, "user", device["username"].as_str().unwrap_or_default());
            } else {
                param(&mut params, "auth", "");
            }
            (bundle!("generic-camera").source, if tls { 443 } else { 80 })
        }
        "wake-on-lan" => (bundle!("wake-on-lan").source, 40000),
        "solar" => {
            let (transport, port) = match device["dialect"].as_str() {
                Some("sunspec") => ("sunspec", 502),
                Some("dsmr") => ("dsmr", 1502),
                Some("envoy") if device["scheme"] == "http" => ("http", 80),
                _ => ("https", 443),
            };
            param(&mut params, "transport", transport);
            (bundle!("solar").source, port)
        }
        _ => return Ok(script.clone()),
    };
    if !authenticated && matches!(id, "irrigation" | "solar" | "calendar" | "media" | "tv") {
        param(&mut params, "authenticated", false);
    }
    // A named server uses the host's HTTPS-only cloud transport. Only a
    // validated literal DNS name enters the manifest, never a URL or path.
    if matches!(id, "media" | "calendar") {
        if let Some(host) = device["host"].as_str().filter(|host| dns_name(host)) {
            if device["scheme"] != "https" {
                return Err("Named servers require HTTPS.".into());
            }
            let port = device["port"].as_u64().unwrap_or(443);
            let origin = format!("https://{host}:{port}");
            param(&mut params, "cloudOrigin", origin.as_str());
            let instance = ScriptPackage::compile_with_params(source, &params, None)
                .map_err(|e| e.to_string())?;
            if !matches!(&instance.derived().transport, wrath_plugin_host::manifest::Transport::CloudHttp { base_url, .. } if base_url == &origin)
            {
                return Err("Could not select the HTTPS server.".into());
            }
            return Ok(instance);
        }
    }
    let expected = device["port"].as_u64().unwrap_or(default);
    param(&mut params, "port", expected);
    let ranges = d.lan_cidrs.iter().map(String::as_str).collect::<Vec<_>>();
    let instance = ScriptPackage::compile_with_params(source, &params, Some(&ranges))
        .map_err(|e| e.to_string())?;
    use wrath_plugin_host::manifest::Transport::{LanHttp, Udp};
    if !matches!(instance.derived().transport, LanHttp { port } | Udp { port } if u64::from(port) == expected)
    {
        return Err("Could not select the configured device port.".into());
    }
    Ok(instance)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    #[test]
    fn every_device_variant_selects_its_plan_through_spec_params() {
        use serde_json::json;
        use wrath_plugin_host::manifest::Transport;
        let all = catalog(None);
        // (id, device, authenticated, port, tcp, has secret)
        for (id, device, authenticated, port, tcp, secret) in [
            ("tv", json!({"brand":"roku"}), true, 8060, false, true),
            ("tv", json!({"brand":"bravia"}), true, 80, false, true),
            ("tv", json!({"brand":"bravia","port":8081}), false, 8081, false, false),
            ("calendar", json!({"scheme":"https"}), true, 443, false, true),
            ("calendar", json!({"scheme":"http"}), false, 80, false, false),
            ("media", json!({"scheme":"https","port":8443}), true, 8443, false, true),
            ("media", json!({"scheme":"http"}), false, 80, false, false),
            (
                "notify",
                json!({"kind":"webhook","url":"https://10.0.0.5/hook"}),
                false,
                443,
                false,
                true,
            ),
            (
                "notify",
                json!({"kind":"ntfy","url":"http://10.0.0.5:8910"}),
                true,
                8910,
                false,
                true,
            ),
            (
                "notify",
                json!({"kind":"ntfy","url":"https://10.0.0.5"}),
                false,
                443,
                false,
                false,
            ),
            ("hvac", json!({"kind":"venstar"}), false, 80, false, false),
            ("hvac", json!({"kind":"venstar","port":8080}), false, 8080, false, false),
            ("hvac", json!({"kind":"midea"}), true, 6444, true, true),
            ("hvac", json!({"kind":"midea","port":6445}), true, 6445, true, true),
            ("tuya", json!({}), true, 6668, true, true),
            ("tuya", json!({"port":6669}), true, 6669, true, true),
            ("vacuum", json!({}), false, 80, false, false),
            ("thread", json!({}), false, 8081, false, false),
            ("thread", json!({"port": 8082}), false, 8082, false, false),
            ("upnp", json!({}), false, 5000, false, false),
            ("upnp", json!({"port": 49000}), false, 49000, false, false),
            ("ipp", json!({}), false, 631, false, false),
            ("ipp", json!({"port": 443, "tls": true}), false, 443, false, false),
            ("dlna", json!({}), false, 8200, false, false),
            ("dlna", json!({"port": 49152}), false, 49152, false, false),
            ("generic-camera", json!({}), false, 80, false, false),
            ("generic-camera", json!({"port": 8080, "username": "viewer"}), true, 8080, false, true),
            ("generic-camera", json!({"tls": true}), false, 443, false, false),
            ("generic-camera", json!({"tls": true, "auth": "basic", "username": "viewer"}), true, 443, false, true),
            ("irrigation", json!({}), true, 80, false, true),
            ("irrigation", json!({"port":8080}), false, 8080, false, false),
            ("solar", json!({"dialect":"envoy"}), true, 443, false, true),
            ("solar", json!({"dialect":"envoy"}), false, 443, false, false),
            ("solar", json!({"dialect":"envoy","scheme":"http"}), false, 80, false, false),
            ("solar", json!({"dialect":"sunspec","port":1503}), false, 1503, true, false),
            ("solar", json!({"dialect":"dsmr"}), false, 1502, true, false),
        ] {
            let Program::Script(base) = &all[id].program else {
                panic!()
            };
            let plan = instance(base, &device, authenticated).unwrap();
            let plan = plan.derived();
            assert_eq!(plan.id, id);
            assert_eq!(!plan.secret_fields.is_empty(), secret, "{id} {device}");
            if tcp {
                assert_eq!(plan.tcp.as_ref().unwrap().port, port, "{id} {device}");
            } else {
                assert!(plan.tcp.is_none(), "{id} {device}");
                assert!(
                    matches!(plan.transport, Transport::LanHttp { port: p } if p == port),
                    "{id} {device}"
                );
            }
            if id == "notify" {
                assert!(plan.fields.iter().any(|f| f.key == "default_channel"));
            }
        }
        // The shipped defaults are unchanged: no default channel, UDP Kasa, Midea HVAC.
        assert!(!all["notify"]
            .derived
            .fields
            .iter()
            .any(|f| f.key == "default_channel"));
        assert!(all["kasa"].derived.tcp.is_none());
        assert!(all["kasa"].derived.discovery.broadcast);
        assert_eq!(all["hvac"].derived.tcp.as_ref().unwrap().port, 6444);
        assert_eq!(all["tuya"].derived.tcp.as_ref().unwrap().port, 6668);
        assert!(matches!(
            all["solar"].derived.transport,
            Transport::LanHttp { port: 443 }
        ));
        for id in ["thread", "upnp", "ipp", "forecast-solar", "electricity-maps", "generic-camera"] {
            assert!(!all[id].derived.controls_devices, "{id} must be read-only");
        }
        let wake = &all["wake-on-lan"];
        assert!(wake.derived.controls_devices, "wake-on-lan takes commands");
        let Program::Script(base) = &wake.program else {
            panic!()
        };
        for (device, port) in [(json!({}), 40000), (json!({"port": 9000}), 9000)] {
            let plan = instance(base, &device, false).unwrap();
            assert_eq!(plan.derived().transport, Transport::Udp { port });
            assert!(plan.derived().discovery.broadcast);
        }
        assert!(all["dlna"].derived.controls_devices, "dlna controls media players");
    }

    #[test]
    fn device_transports_keep_only_the_requested_port_and_credentials() {
        use serde_json::json;
        use wrath_plugin_host::manifest::Transport;
        let all = catalog(None);
        for (id, device, port, tcp) in [
            ("tv", json!({"brand":"roku"}), 8060, false),
            ("tv", json!({"brand":"bravia"}), 80, false),
            ("calendar", json!({"scheme":"https"}), 443, false),
            ("media", json!({"scheme":"http","port":8081}), 8081, false),
            (
                "notify",
                json!({"kind":"ntfy","url":"http://192.168.1.21:8910"}),
                8910,
                false,
            ),
            ("irrigation", json!({"port":8080}), 8080, false),
            ("vacuum", json!({"port":8888}), 8888, false),
            ("solar", json!({"dialect":"envoy"}), 443, false),
            (
                "solar",
                json!({"dialect":"envoy","scheme":"http","port":8888}),
                8888,
                false,
            ),
            ("solar", json!({"dialect":"sunspec"}), 502, true),
            ("solar", json!({"dialect":"dsmr","port":1520}), 1520, true),
            ("hvac", json!({"kind":"venstar"}), 80, false),
        ] {
            let Program::Script(base) = &all[id].program else {
                panic!()
            };
            let script = instance(base, &device, false).unwrap();
            let plan = script.derived();
            assert!(plan.secret_fields.is_empty(), "{id}");
            if tcp {
                assert_eq!(plan.tcp.as_ref().unwrap().port, port);
            } else {
                assert!(plan.tcp.is_none());
                assert!(matches!(plan.transport,Transport::LanHttp{port: p} if p==port));
            }
        }
    }

    #[test]
    fn named_servers_use_only_the_selected_https_origin() {
        use serde_json::json;
        use wrath_plugin_host::manifest::Transport;
        let plugins = catalog(None);
        for id in ["calendar", "media"] {
            let Program::Script(base) = &plugins[id].program else {
                panic!()
            };
            let device = json!({"host":"server.example.org","scheme":"https","port":8443});
            let script = instance(base, &device, true).unwrap();
            assert!(
                matches!(&script.derived().transport, Transport::CloudHttp {base_url, ..} if base_url == "https://server.example.org:8443")
            );
            assert!(instance(
                base,
                &json!({"host":"server.example.org","scheme":"http"}),
                false
            )
            .is_err());
        }
        for host in [
            "*.example.org",
            "127.0.0.1",
            "example.org/extra",
            "example.org:8888",
            "name@example.org",
        ] {
            assert!(!dns_name(host));
        }
    }

    #[test]
    fn every_first_party_plugin_is_bundled() {
        let tcp = kasa_tcp(None).unwrap();
        assert!(!tcp.derived().discovery.broadcast);
        assert_eq!(tcp.derived().tcp.as_ref().unwrap().port, 9999);
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../integrations");
        let mut folders = Vec::new();
        for entry in fs::read_dir(root).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                folders.push(entry.file_name().into_string().unwrap());
            }
        }
        folders.sort();

        let offered: Vec<_> = catalog(None).into_keys().collect();
        assert_eq!(offered.len(), BUNDLES.len(), "invalid or duplicate bundle");
        assert_eq!(
            folders, offered,
            "add missing first-party plugins to BUNDLES"
        );
    }
}
