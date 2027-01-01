//! Exercise first-party scripts and legacy manifest plugins against mock APIs,
//! loopback devices and the real hub bus and policy checks.

mod hub;
mod support;

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use parking_lot::Mutex;
use serde_json::{json, Value};
use support::{kasa_decrypt, kasa_encrypt, FakeNuki, FakeShelly, FakeWiz};
use tokio::net::{TcpListener, UdpSocket};
use wrath_adapter_vault::egress::{digest_response, parse_digest_challenge, EgressOptions};
use wrath_adapter_vault::{EgressBroker, SecretEntry, SecretKind, SecretValue, VaultStore};
use wrath_core::{EgressRule, PrincipalId, SandboxCapability};
use wrath_plugin_host::codec::{CodecContext, CodecRequest, CodecRunner, Command, Device};
use wrath_plugin_host::engine::{PluginAdapter, Target};
use wrath_plugin_host::kv::MemoryKv;
use wrath_plugin_host::manifest::Derived;
use wrath_plugin_host::package::{load_plugin, LoadedPlugin};
use wrath_plugin_host::replies::{lint, replay, Replies};
use wrath_plugin_host::transport::{HostTransport, Reply, Transport, TransportError, Wire};
use wrath_plugin_host::udp::{UdpLanBroker, UdpLanPolicy};

const WAIT: Duration = Duration::from_secs(5);
const LOOPBACK: &[&str] = &["127.0.0.0/8", "192.168.0.0/16"];

fn integrations() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../integrations")
}

#[test]
fn first_party_specs_have_valid_authority_and_profiles() {
    use wrath_plugin_host::{load_integration, traits::validate_profile, LoadedIntegration};
    let mut errors = Vec::new();
    let mut count = 0;
    for entry in std::fs::read_dir(integrations()).unwrap() {
        let dir = entry.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        let id = dir.file_name().unwrap().to_str().unwrap();
        let package = match load_integration(&dir, None) {
            Ok(LoadedIntegration::Script(script)) => script,
            Ok(_) => panic!("{id}: expected index.js"),
            Err(e) => {
                errors.push(format!("{id}: {e}"));
                continue;
            }
        };
        let derived = package.derived();
        assert_eq!(id, derived.id);
        // A port must keep the installed device contract and vault bindings.
        if !matches!(
            id,
            "govee"
                | "wled"
                | "lifx"
                | "meross"
                | "sonoff"
                | "ups"
                | "hvac"
                | "irrigation"
                | "solar"
                | "tuya"
                | "vacuum"
                | "media"
                | "tv"
                | "calendar"
                | "notify"
                | "ev"
                | "bambu"
                | "frigate"
                | "sonos"
                | "unifi"
                | "sunrun"
                | "thread"
                | "upnp"
                | "ipp"
                | "dlna"
                | "wake-on-lan"
                | "forecast-solar"
                | "electricity-maps"
                | "generic-camera"
        ) {
            let legacy = load_plugin(&example(id), None).unwrap().derived;
            assert_eq!(derived.secret_fields, legacy.secret_fields, "{id}");
            if !matches!(id, "kasa" | "shelly") {
                assert_eq!(
                    derived.accepted_schemas(),
                    legacy.accepted_schemas(),
                    "{id}"
                );
                assert_eq!(derived.emitted_schemas(), legacy.emitted_schemas(), "{id}");
            }
            for name in legacy.accepted_schemas() {
                assert!(derived.accepted_schemas().contains(&name), "{id}: {name}");
            }
            for name in legacy.emitted_schemas() {
                assert!(derived.emitted_schemas().contains(&name), "{id}: {name}");
            }
            assert_eq!(derived.transport, legacy.transport, "{id}");
            assert_eq!(derived.http.cleartext, id == "nuki", "{id}");
            assert_eq!(derived.http.headers, legacy.http.headers, "{id}");
            assert_eq!(derived.http.query, legacy.http.query, "{id}");
            assert_eq!(derived.http.oauth, legacy.http.oauth, "{id}");
        }
        wrath_core::validate_sandbox_capabilities(&derived.capabilities).unwrap();
        derived.adapter_manifest("1").validate().unwrap();
        for profile in derived.profiles.values() {
            validate_profile(profile).unwrap();
        }
        count += 1;
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
    assert_eq!(count, 43);
}

fn script_source(id: &str) -> String {
    std::fs::read_to_string(integrations().join(id).join("index.js")).unwrap()
}

async fn mount_script(
    source: &str,
    broker: Arc<EgressBroker>,
    settings: Value,
) -> wrath_adapter_sdk::testing::TestHarness {
    mount_script_with(source, json!({}), broker, settings).await
}

/// Mount a script whose `spec` function receives the given host parameters.
async fn mount_script_with(
    source: &str,
    params: Value,
    broker: Arc<EgressBroker>,
    settings: Value,
) -> wrath_adapter_sdk::testing::TestHarness {
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let Value::Object(params) = params else {
        panic!("spec params must be an object")
    };
    let script =
        ScriptPackage::compile_with_params(source, &params, Some(&["127.0.0.1/32"])).unwrap();
    let adapter = ScriptAdapter::new(script, broker, Arc::new(MemoryKv::new()), settings)
        .with_udp_network(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST)
        .with_clock(hub::clock());
    let harness = hub::hub();
    for schema in [
        wrath_adapter_sdk::schemas::outlet_schema(),
        wrath_adapter_sdk::schemas::contact_schema(),
        wrath_adapter_sdk::schemas::valve_schema(),
        wrath_adapter_sdk::schemas::blind_schema(),
    ] {
        harness.register_schema(schema).unwrap();
    }
    for schema in wrath_plugin_host::traits::service_schemas()
        .into_iter()
        .chain([wrath_adapter_sdk::schemas::media_player_schema()])
    {
        harness.register_schema(schema).unwrap();
    }
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    harness
}

// Queue the remote API at the guest's fetch boundary. Leave the package, kit,
// command stream, schema checks, clock, KV and supervisor running as shipped.
// A different method, path or ordering cannot produce the expected fact.
async fn mock_api(
    id: &str,
    calls: &[impl serde::Serialize],
    settings: Value,
) -> wrath_adapter_sdk::testing::TestHarness {
    let steps = serde_json::to_string(calls).unwrap();
    let source = format!(
        r#"{}
        const steps = {steps};
        ctx.http.fetch = async (req) => {{
            const [expected, body, status = 200] = steps.shift();
            const actual = (req.method ?? "GET") + " " + req.path;
            if (expected !== actual) throw Error("unexpected API request");
            return {{ ok: status >= 200 && status < 300, status, json: () => body }};
        }};
        "#,
        script_source(id)
    );
    mount_script(&source, vault_broker(id, &[]), settings).await
}

async fn first_fact(
    harness: &wrath_adapter_sdk::testing::TestHarness,
    path: &str,
    schema: &str,
) -> Value {
    let result = harness
        .next_fact_matching(path, hub::schema(schema), WAIT)
        .await;
    result
        .unwrap_or_else(|e| {
            let id = path.split('/').nth(1).unwrap();
            let principal = PrincipalId::new(format!("/adapters/{id}")).unwrap();
            panic!(
                "{path} {schema}: {e}; {:?}",
                harness.supervisor().status(&principal)
            )
        })
        .payload
}

#[tokio::test]
async fn lan_vacuum_discovers_capabilities_and_sends_a_single_start() {
    let source = script_source("vacuum")
        + r#"
        let state = "docked", speed = "HIGH";
        ctx.http.fetch = async req => {
            const root = "/api/v2/robot/";
            const cap = root + "capabilities/";
            if (req.path === cap + "BasicControlCapability/start" && req.method === "POST" && state === "docked") {
                state = "cleaning";
                return {ok:true};
            }
            if (req.path === cap + "FanSpeedControlCapability/preset" && req.method === "PUT" && req.body.name === "low") {
                speed = "low";
                return {ok:true};
            }
            if (req.path === cap + "MapSegmentationCapability") return {ok:true, json:()=>({properties:{segments:[{id:2},"1","2","../"]}})};
            if (req.path === cap + "FanSpeedControlCapability") return {ok:true, json:()=>({properties:{availablePresets:["HIGH","low"]}})};
            if (req.path !== root + "state") throw Error("unexpected request");
            return {ok:true,json:()=>({attributes:[
                {__class:"StatusStateAttribute",value:state},
                {__class:"BatteryStateAttribute",level:18,flag:"charging"},
                {__class:"FanSpeedStateAttribute",value:speed},
            ]})};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("vacuum", &[]),
        json!({"devices":[{"name":"Bot","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/vacuum/bot-robot";
    let status = first_fact(&hub, path, "select@1").await;
    assert_eq!(status["segments"], json!(["1", "2"]));
    assert_eq!(status["fan_speed"], "high");
    assert_eq!(first_fact(&hub, path, "battery@1").await["low"], true);
    let reply = hub
        .request(path, hub::schema("select@1"), json!({"option":"start"}))
        .await
        .unwrap();
    assert_eq!(reply.payload["state"], "cleaning");
    let reply = hub
        .request(
            path,
            hub::schema("select@1"),
            json!({"option":"set_fan_speed","fan_speed":"low"}),
        )
        .await
        .unwrap();
    assert_eq!(reply.payload["fan_speed"], "low");
    hub.shutdown();
}

#[tokio::test]
async fn lan_irrigation_caps_the_run_and_confirms_the_zone() {
    let source = script_source("irrigation")
        + r#"
        let active = 0, delay = 0;
        ctx.http.fetch = async req => {
            if (req.path === "/cv?rd=720") { delay = 1; return {ok:true,json:()=>({result:1})}; }
            if (req.path === "/cm?sid=0&en=1&t=120" && !active) {
                active = 1;
                return {ok:true,json:()=>({result:1})};
            }
            const doc = {"/js":{sn:[active,0]}, "/jc":{rd:delay,devt:1000,ps:[[active*99,100,980],[0,0,0]]},
                "/jn":{snames:["Grass","Tree"],stn_dis:[2]}, "/jo":{mas:0,wl:60}}[req.path];
            return {ok:!!doc,json:()=>doc};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("irrigation", &[]),
        json!({"devices":[{"name":"Yard","host":"127.0.0.1","max_run_secs":120}]}),
    )
    .await;
    let path = "/irrigation/yard-zone0";
    assert_eq!(
        first_fact(&hub, path, "valve@1").await["zone_name"],
        "Grass"
    );
    assert_eq!(
        first_fact(&hub, "/irrigation/yard-zone1", "valve@1").await["disabled"],
        true
    );
    let member = hub::family_member(&hub, "/irrigation");
    let reply = hub
        .assert_ask_required(
            &member,
            path,
            hub::schema("valve@1"),
            json!({"active":true,"set_duration_secs":600}),
        )
        .await
        .approve()
        .await
        .unwrap();
    assert_eq!(reply.payload["active"], true);
    assert_eq!(reply.payload["set_duration_secs"], 120);
    let rain = hub
        .assert_ask_required(
            &member,
            "/irrigation/yard-rain-delay",
            hub::schema("valve@1"),
            json!({"active":true,"hours":999}),
        )
        .await
        .approve()
        .await
        .unwrap();
    assert_eq!(rain.payload["active"], true);
    let disabled = hub
        .assert_ask_required(
            &member,
            "/irrigation/yard-zone1",
            hub::schema("valve@1"),
            json!({"active":true}),
        )
        .await
        .approve()
        .await
        .unwrap();
    assert_eq!(disabled.payload["code"], "not_confirmed");
    hub.shutdown();
}

#[tokio::test]
async fn lan_hvac_converts_venstar_setpoints_and_preserves_schedule() {
    let source = script_source("hvac")
        + r#"
        let heat = 68;
        ctx.http.fetch = async req => {
            if (req.path === "/control" && req.method === "POST" && req.body.schedule === 1
                && req.body.heat_setpoint === 71.5 && req.body.cool_setpoint === 77) {
                heat = req.body.heat_setpoint;
                return {ok:true,json:()=>({success:true})};
            }
            if (req.path !== "/query/info") throw Error("unexpected request");
            return {ok:true,json:()=>({mode:1,heat_setpoint:heat,cool_setpoint:77,temp:68,humidity:55,schedule:1})};
        };
    "#;
    let hub = mount_script_with(
        &source,
        json!({"useTcp": false}),
        vault_broker("hvac", &[]),
        json!({"devices":[{"name":"Hall","host":"127.0.0.1","kind":"venstar"}]}),
    )
    .await;
    let path = "/hvac/hall-climate0";
    let state = first_fact(&hub, path, "thermostat@1").await;
    assert_eq!(state["target_celsius"], 20);
    assert_eq!(state["mold_risk"], "low");
    let answer = hub
        .request(
            path,
            hub::schema("thermostat@1"),
            json!({"target_celsius":22}),
        )
        .await
        .unwrap();
    assert_eq!(answer.payload["heat_setpoint_celsius"], 21.94);
    for request in [
        json!({"heat_celsius":22}),
        json!({"heat_setpoint_celsius":22,"cool_celsius":25}),
    ] {
        let reply = hub
            .request(path, hub::schema("thermostat@1"), request)
            .await
            .unwrap();
        assert_eq!(reply.payload["heat_setpoint_celsius"], 21.94);
    }
    hub.shutdown();
}

#[tokio::test]
async fn lan_hvac_version_two_checks_the_token_before_reporting_state() {
    use aes::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyInit};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 39];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(&request[..7], &[0x5a, 0x5a, 36, 0xaa, 0xac, 2, 0x40]);
        let aes = aes::Aes128::new_from_slice(&[0x23; 16]).unwrap();
        let mut plain = vec![0x12; 16];
        plain.push(0);
        assert_eq!(
            request[7..],
            aes.clone().encrypt_padded_vec_mut::<Pkcs7>(&plain)
        );
        plain.pop();
        plain.extend([3, 3, 2, 42, 0, 200, 127, 255, 55]);
        plain.push(plain[16..].iter().fold(0, |a, b| a ^ b));
        let mut reply = vec![0x5a, 0x5a, 36, 0xaa, 0xac, 2, 0xa0];
        reply.extend(aes.encrypt_padded_vec_mut::<Pkcs7>(&plain));
        stream.write_all(&reply).await.unwrap();
    });
    let source = script_source("hvac");
    let secret = format!("{}:{}", "12".repeat(16), "23".repeat(16));
    let hub = mount_script_with(
        &source,
        json!({ "port": port }),
        vault_broker("hvac", &[("key", &secret)]),
        json!({"devices":[{"name":"Room","host":"127.0.0.1","kind":"midea","midea_version":"2"}]}),
    )
    .await;
    let state = first_fact(&hub, "/hvac/room-climate0", "thermostat@1").await;
    assert_eq!(state["mode"], "heat");
    assert_eq!(state["eco"], true);
    assert!(state.get("outdoor_celsius").is_none());
    server.await.unwrap();
    hub.shutdown();
}

#[tokio::test]
async fn lan_tcp_cannot_use_a_secret_for_a_different_peer_or_read_unbounded_frames() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let source = format!(
        r#"
        export const spec = {{
            id:"session",name:"Session",category:"other",summary:"Test a scoped key.",
            capabilities:{{tcp:{{port:{port},raw:true,secret:"key"}}}},
            discovery:{{targetsField:"devices",every_secs:60}},
            profiles:{{meter:["power"]}},
            fields:[{{key:"key",kind:"secret",label:"Key"}},{{key:"devices",kind:"group",label:"Devices",items:[
                {{key:"name",kind:"text",label:"Name",required:true}},{{key:"host",kind:"host",label:"Address",required:true}}
            ]}}]
        }};
        export async function run(ctx) {{
            let denied=0;
            for (const op of ["encrypt","recv"]) {{
                await ctx.tcp.connect({{host:"127.0.0.1"}});
                try {{
                    if(op==="encrypt") await ctx.tcp.crypt({{op,data:new Uint8Array(16)}});
                    else await ctx.tcp.recv(65537);
                }} catch (failure) {{ denied++; }}
            }}
            await ctx.bus.mount({{id:"test",name:"Test",profile:"meter"}});
            await ctx.bus.emit("test","power",{{watts:denied}});
            await ctx.clock.sleep(30000);
        }}
    "#
    );
    let store = Arc::new(VaultStore::in_memory());
    store
        .put(SecretEntry::new(
            PrincipalId::new("/adapters/session").unwrap(),
            "key",
            vec!["192.168.1.2".into()],
            SecretKind::StaticToken,
            SecretValue::from_utf8("0123456789abcdef"),
            None,
        ))
        .unwrap();
    let hub = mount_script(
        &source,
        Arc::new(EgressBroker::new(store)),
        json!({"devices":[{"name":"Test","host":"127.0.0.1"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/session/test", "power@1").await["watts"],
        2
    );
    hub.shutdown();
}

#[tokio::test]
async fn lan_hvac_binary_query_and_status_include_the_xor_byte() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut query = [0; 8];
        stream.read_exact(&mut query).await.unwrap();
        assert_eq!(query, [0x5a, 0x5a, 5, 0xaa, 0xac, 3, 0x40, 0x45]);
        let mut reply = vec![
            0x5a, 0x5a, 14, 0xaa, 0xac, 3, 0xa0, 1, 1, 2, 46, 0, 210, 0xff, 0xf6, 60,
        ];
        reply.push(reply[3..].iter().fold(0, |a, b| a ^ b));
        stream.write_all(&reply).await.unwrap();
    });
    let source = script_source("hvac");
    let hub = mount_script_with(
        &source,
        json!({ "port": port }),
        vault_broker("hvac", &[]),
        json!({"devices":[{"name":"Room","host":"127.0.0.1","kind":"midea"}]}),
    )
    .await;
    let state = first_fact(&hub, "/hvac/room-climate0", "thermostat@1").await;
    assert_eq!(state["outdoor_celsius"], -1);
    assert_eq!(state["mode"], "cool");
    server.await.unwrap();
    hub.shutdown();
}

#[tokio::test]
async fn lan_solar_merges_envoy_readings_and_splits_grid_power() {
    let hub = mock_api("solar",&[
        json!(["GET /production.json",{"production":[{"wNow":2750,"whLifetime":4321}],"storage":{"wNow":130,"soc":75}}]),
        json!(["GET /ivp/meters/readings",[{"meterType":"net","activePower":-345,"whExported":8900}]])
    ],json!({"devices":[{"name":"Roof","host":"127.0.0.1","dialect":"envoy"}]})).await;
    assert_eq!(
        first_fact(&hub, "/solar/roof-production", "energy@1").await,
        json!({"kwh":4.321,"role":"solar","cumulative":true})
    );
    assert_eq!(
        first_fact(&hub, "/solar/roof-grid-export", "power@1").await["watts"],
        345
    );
    assert_eq!(
        first_fact(&hub, "/solar/roof-battery", "battery@1").await["charging"],
        true
    );
    hub.shutdown();
}

#[tokio::test]
async fn lan_solar_reads_only_the_integer_sunspec_model_and_its_scale_factors() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut data = vec![0u16; 37];
        data[12] = 1250;
        data[13] = 65535;
        data[23] = 3500;
        for (index, (start, registers)) in [
            (40000u16, vec![0x5375, 0x6e53]),
            (40002, vec![101, 50]),
            (40004, data),
            (40054, vec![65535, 0]),
        ]
        .into_iter()
        .enumerate()
        {
            let mut request = [0; 12];
            stream.read_exact(&mut request).await.unwrap();
            let n = registers.len() as u8;
            assert_eq!(
                request,
                [
                    0,
                    index as u8 + 1,
                    0,
                    0,
                    0,
                    6,
                    1,
                    3,
                    (start >> 8) as u8,
                    start as u8,
                    0,
                    n
                ]
            );
            let mut reply = vec![0, index as u8 + 1, 0, 0, 0, 3 + 2 * n, 1, 3, 2 * n];
            reply.extend(registers.into_iter().flat_map(u16::to_be_bytes));
            stream.write_all(&reply).await.unwrap();
        }
    });
    let source = script_source("solar");
    let sunspec = json!({"transport": "sunspec"});
    let package =
        wrath_plugin_host::ScriptPackage::compile_with_params(&source, sunspec.as_object().unwrap(), None)
            .unwrap();
    assert!(package.derived().accepted_schemas().is_empty());
    let hub = mount_script_with(
        &source,
        json!({"transport": "sunspec", "port": port}),
        vault_broker("solar", &[]),
        json!({"devices":[{"name":"Roof","host":"127.0.0.1","dialect":"sunspec"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/solar/roof-production", "power@1").await["watts"],
        125
    );
    server.await.unwrap();
    hub.shutdown();
}

/// Serves registers from `memory`, zero where it has none, to one connection after another.
async fn serve_registers(listener: TcpListener, memory: std::collections::BTreeMap<u16, u16>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 12];
        while stream.read_exact(&mut request).await.is_ok() {
            let start = u16::from_be_bytes([request[8], request[9]]);
            let count = request[11];
            let mut reply = vec![request[0], request[1], 0, 0, 0, 3 + 2 * count, 1, 3, 2 * count];
            for at in start..start + u16::from(count) {
                reply.extend(memory.get(&at).copied().unwrap_or(0).to_be_bytes());
            }
            if stream.write_all(&reply).await.is_err() {
                break;
            }
        }
    }
}

#[tokio::test]
async fn lan_solar_reads_a_solaredge_inverter_with_two_meters_and_a_battery() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut memory = std::collections::BTreeMap::from([(40000, 0x5375), (40001, 0x6e53)]);
    let mut next = 40002u16;
    let mut model = |id: u16, length: u16, registers: &[(u16, u16)]| {
        memory.extend([(next, id), (next + 1, length)]);
        memory.extend(registers.iter().map(|(at, value)| (next + 2 + at, *value)));
        next += 2 + length;
    };
    let common = |job: &str| {
        let mut text = [0u8; 80];
        text[..9].copy_from_slice(b"SolarEdge");
        text[64..64 + job.len()].copy_from_slice(job.as_bytes());
        (0u16..)
            .zip(text.chunks(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])))
            .collect::<Vec<_>>()
    };
    let signed = |n: i16| n as u16;
    model(1, 65, &common(""));
    model(101, 50, &[(12, 1900), (23, 6000)]);
    model(1, 65, &common("Production"));
    model(203, 105, &[(16, 1890), (37, 7000)]);
    model(1, 65, &common("Export+Import"));
    // Buying 302.1 W: SolarEdge says so with a negative number.
    model(203, 105, &[(16, signed(-3021)), (20, signed(-1)), (37, 3000), (45, 4000)]);
    model(713, 7, &[(0, 65535), (1, 65535), (2, 3456), (5, signed(-2)), (6, signed(-2))]);
    model(65535, 0, &[]);
    let server = tokio::spawn(serve_registers(listener, memory));
    let hub = mount_script_with(
        &script_source("solar"),
        json!({"transport": "sunspec", "port": port}),
        vault_broker("solar", &[]),
        json!({"devices":[{"name":"Roof","host":"127.0.0.1","dialect":"sunspec"}]}),
    )
    .await;
    for (channel, schema, expected) in [
        ("inverter", "power@1", json!({"watts": 1890})),
        ("inverter", "energy@1", json!({"kwh": 7, "cumulative": true})),
        ("grid-net", "power@1", json!({"watts": 302.1, "role": "grid_net"})),
        ("grid-import", "power@1", json!({"watts": 302.1, "role": "grid_import"})),
        ("grid-import", "energy@1", json!({"kwh": 4, "role": "grid_import", "cumulative": true})),
        ("grid-export", "power@1", json!({"watts": 0, "role": "grid_export"})),
        ("grid-export", "energy@1", json!({"kwh": 3, "role": "grid_export", "cumulative": true})),
        ("battery", "battery@1", json!({"level": 34.56, "percent": 34.56})),
    ] {
        let path = format!("/solar/roof-{channel}");
        assert_eq!(first_fact(&hub, &path, schema).await, expected, "{channel} {schema}");
    }
    server.abort();
    hub.shutdown();
}

#[tokio::test]
async fn lan_solar_reads_unsigned_soc_and_resets_identity_on_short_common_model() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut memory = std::collections::BTreeMap::from([(40000, 0x5375), (40001, 0x6e53)]);
    let mut next = 40002u16;
    let mut model = |id: u16, length: u16, registers: &[(u16, u16)]| {
        memory.extend([(next, id), (next + 1, length)]);
        memory.extend(registers.iter().map(|(at, value)| (next + 2 + at, *value)));
        next += 2 + length;
    };
    let common = |mn: &str, job: &str| {
        let mut text = [0u8; 80];
        text[..mn.len()].copy_from_slice(mn.as_bytes());
        text[64..64 + job.len()].copy_from_slice(job.as_bytes());
        (0u16..)
            .zip(text.chunks(2).map(|pair| u16::from_be_bytes([pair[0], pair[1]])))
            .collect::<Vec<_>>()
    };
    let signed = |n: i16| n as u16;
    model(1, 65, &common("SolarEdge Technologies", "Feed-In"));
    // Nighttime inverter standby draw floors to 0 W.
    model(101, 50, &[(12, signed(-5)), (23, 6000)]);
    // Export 200 W (positive on SolarEdge) becomes -200 W grid-net.
    model(203, 105, &[(16, 200), (37, 1000), (45, 500)]);
    // uint16 SoC >= 32768 (50000 * 10^-3 = 50%) must not turn negative under signed decoding.
    model(713, 7, &[(0, 65535), (1, 65535), (2, 50000), (5, signed(-2)), (6, signed(-3))]);
    model(65535, 0, &[]);
    let server = tokio::spawn(serve_registers(listener, memory));
    let hub = mount_script_with(
        &script_source("solar"),
        json!({"transport": "sunspec", "port": port}),
        vault_broker("solar", &[]),
        json!({"devices":[{"name":"East","host":"127.0.0.1","dialect":"sunspec"}]}),
    )
    .await;
    assert_eq!(first_fact(&hub, "/solar/east-inverter", "power@1").await, json!({"watts": 0}));
    assert_eq!(
        first_fact(&hub, "/solar/east-grid-net", "power@1").await,
        json!({"watts": -200, "role": "grid_net"})
    );
    assert_eq!(
        first_fact(&hub, "/solar/east-battery", "battery@1").await,
        json!({"level": 50, "percent": 50})
    );
    server.abort();
    hub.shutdown();

    // A short common model (< 40 regs) must clear prior SolarEdge identity so a later meter is not flipped.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut memory = std::collections::BTreeMap::from([(40000, 0x5375), (40001, 0x6e53)]);
    let mut next = 40002u16;
    let mut model = |id: u16, length: u16, registers: &[(u16, u16)]| {
        memory.extend([(next, id), (next + 1, length)]);
        memory.extend(registers.iter().map(|(at, value)| (next + 2 + at, *value)));
        next += 2 + length;
    };
    model(1, 65, &common("SolarEdge", "Production"));
    model(203, 105, &[(16, signed(-3)), (37, 2000)]);
    model(1, 16, &[]);
    // Without SolarEdge identity, positive 150 W stays positive grid-import (not flipped to export).
    model(203, 105, &[(16, 150), (37, 1000), (45, 500)]);
    model(65535, 0, &[]);
    let server = tokio::spawn(serve_registers(listener, memory));
    let hub = mount_script_with(
        &script_source("solar"),
        json!({"transport": "sunspec", "port": port}),
        vault_broker("solar", &[]),
        json!({"devices":[{"name":"West","host":"127.0.0.1","dialect":"sunspec"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/solar/west-production", "power@1").await,
        json!({"watts": 0, "role": "solar"})
    );
    assert_eq!(
        first_fact(&hub, "/solar/west-grid-net", "power@1").await,
        json!({"watts": 150, "role": "grid_net"})
    );
    server.abort();
    hub.shutdown();
}

#[tokio::test]
async fn lan_tuya_validates_encrypted_frames_and_maps_the_selected_data_point() {
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyInit};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = "0123456789abcdef";
    let server = tokio::spawn(async move {
        let aes = aes::Aes128::new_from_slice(key.as_bytes()).unwrap();
        for (cmd, on, rgb) in [
            (10u32, false, "ffffff"),
            (7, true, "ffffff"),
            (10, true, "ffffff"),
            (7, true, "002aff"),
            (10, true, "002aff"),
            (7, true, "eb0010"),
            (10, true, "eb0010"),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut header = [0; 16];
            stream.read_exact(&mut header).await.unwrap();
            assert_eq!(header[..4], 0x55aau32.to_be_bytes());
            assert_eq!(header[8..12], cmd.to_be_bytes());
            let size = u32::from_be_bytes(header[12..].try_into().unwrap()) as usize;
            assert!(size < 1024);
            let mut body = vec![0; size];
            stream.read_exact(&mut body).await.unwrap();
            let covered = [&header[..], &body[..size - 8]].concat();
            assert_eq!(
                body[size - 8..size - 4],
                crc32fast::hash(&covered).to_be_bytes()
            );
            let skip = if cmd == 7 { 15 } else { 0 };
            let clear = aes
                .clone()
                .decrypt_padded_vec_mut::<Pkcs7>(&body[skip..size - 8])
                .unwrap();
            let request: Value = serde_json::from_slice(&clear).unwrap();
            assert_eq!(request["devId"], "test");
            if cmd == 7 {
                let expected = if rgb == "ffffff" {
                    json!({"5":true})
                } else {
                    json!({"7":rgb})
                };
                assert_eq!(request["dps"], expected);
            }
            let payload = json!({"data":{"dps":{"5":on,"6":101,"7":rgb}}}).to_string();
            let encrypted = aes
                .clone()
                .encrypt_padded_vec_mut::<Pkcs7>(payload.as_bytes());
            header[12..].copy_from_slice(&(encrypted.len() as u32 + 12).to_be_bytes());
            let mut frame = [&header[..], &[0; 4], &encrypted].concat();
            frame.extend(crc32fast::hash(&frame).to_be_bytes());
            frame.extend(0xaa55u32.to_be_bytes());
            stream.write_all(&frame).await.unwrap();
        }
    });
    let source = script_source("tuya");
    let hub = mount_script_with(&source, json!({ "port": port }), vault_broker("tuya",&[("local_key",key)]),
        json!({"devices":[{"name":"Plug","host":"127.0.0.1","device_id":"test","dp_map":r#"{"bindings":[{"dp":6,"surface":"brightness"},{"dp":5,"surface":"switch"},{"dp":7,"surface":"color"}]}"#}]})).await;
    let path = "/tuya/plug-channel0";
    assert_eq!(first_fact(&hub, path, "switch@1").await["on"], false);
    let answer = hub
        .request(path, hub::schema("switch@1"), json!({"on":true}))
        .await
        .unwrap();
    assert_eq!(answer.payload["on"], true);
    for (payload, red) in [
        (json!({"r":0,"g":42,"b":255}), 0),
        (json!({"hex":"#EB0010"}), 235),
    ] {
        let answer = hub
            .request(path, hub::schema("color@1"), payload)
            .await
            .unwrap();
        assert_eq!(answer.payload["r"], red, "{answer:?}");
    }
    server.await.unwrap();
    hub.shutdown();
}

#[tokio::test]
async fn lan_tuya_negotiates_a_fresh_authenticated_session_before_querying() {
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyInit};
    use aes_gcm::{
        aead::{Aead, Payload},
        Aes128Gcm,
    };
    use hmac::{Hmac, Mac};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn mac(key: &[u8], value: &[u8]) -> Vec<u8> {
        let mut h = <Hmac<sha2::Sha256> as Mac>::new_from_slice(key).unwrap();
        h.update(value);
        h.finalize().into_bytes().to_vec()
    }
    for modern in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let local = "0123456789abcdef";
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut key = local.as_bytes().to_vec();
            let mut session = Vec::new();
            let peer = [72; 16];
            for cmd in [3u8, 5, 10] {
                let mut head = vec![0; if modern { 18 } else { 16 }];
                stream.read_exact(&mut head).await.unwrap();
                let len = head.len();
                assert_eq!(head[len - 5], cmd);
                let n = u32::from_be_bytes(head[len - 4..].try_into().unwrap()) as usize;
                assert!(n < 1024);
                let mut body = vec![0; n + if modern { 4 } else { 0 }];
                stream.read_exact(&mut body).await.unwrap();
                let aes = aes::Aes128::new_from_slice(&key).unwrap();
                let gcm = Aes128Gcm::new_from_slice(&key).unwrap();
                let clear = if modern {
                    assert_eq!(head[..6], [0, 0, 0x66, 0x99, 0, 0]);
                    assert_eq!(body[n..], [0, 0, 0x99, 0x66]);
                    gcm.decrypt(
                        (&body[..12]).into(),
                        Payload {
                            msg: &body[12..n],
                            aad: &head[4..],
                        },
                    )
                    .unwrap()
                } else {
                    let end = n - if cmd == 10 { 36 } else { 8 };
                    let signed = [&head[..], &body[..end]].concat();
                    if cmd == 10 {
                        assert_eq!(body[end..n - 4], mac(&key, &signed));
                    } else {
                        assert_eq!(body[end..n - 4], crc32fast::hash(&signed).to_be_bytes());
                    }
                    aes.clone()
                        .decrypt_padded_vec_mut::<Pkcs7>(&body[..end])
                        .unwrap()
                };
                let reply = match cmd {
                    3 => {
                        assert_eq!(clear.len(), 16);
                        let mixed = clear
                            .iter()
                            .zip(peer)
                            .map(|(a, b)| a ^ b)
                            .collect::<Vec<_>>();
                        session = if modern {
                            gcm.encrypt((&clear[..12]).into(), mixed.as_slice())
                                .unwrap()
                        } else {
                            aes.clone().encrypt_padded_vec_mut::<Pkcs7>(&mixed)
                        };
                        head[len - 5] = 4;
                        [&peer[..], &mac(&key, &clear)].concat()
                    }
                    5 => {
                        assert_eq!(clear, mac(&key, &peer));
                        key = session[..16].to_vec();
                        continue;
                    }
                    _ => {
                        assert!(serde_json::from_slice::<Value>(&clear).unwrap()["t"].is_number());
                        br#"{"dps":{"1":true,"2":500,"3":1234}}"#.to_vec()
                    }
                };
                if modern {
                    let iv = [cmd; 12];
                    head[len - 4..].copy_from_slice(&(reply.len() as u32 + 28).to_be_bytes());
                    let sealed = gcm
                        .encrypt(
                            (&iv).into(),
                            Payload {
                                msg: &reply,
                                aad: &head[4..],
                            },
                        )
                        .unwrap();
                    head.extend(iv);
                    head.extend(sealed);
                    head.extend(0x9966u32.to_be_bytes());
                } else {
                    let cipher = aes.encrypt_padded_vec_mut::<Pkcs7>(&reply);
                    let extra = if cmd == 10 { 40 } else { 12 };
                    head[len - 4..].copy_from_slice(&(cipher.len() as u32 + extra).to_be_bytes());
                    head.extend([0; 4]);
                    head.extend(cipher);
                    if cmd == 10 {
                        head.extend(mac(&key, &head));
                    } else {
                        head.extend(crc32fast::hash(&head).to_be_bytes());
                    }
                    head.extend(0xaa55u32.to_be_bytes());
                }
                stream.write_all(&head).await.unwrap();
            }
        });
        let source = script_source("tuya");
        let map = json!({"bindings":[{"dp":1,"surface":"switch"},{"dp":2,"surface":"brightness","scale":{"kind":"percent","min":0,"max":1000}},{"dp":3,"surface":"power","scale":{"kind":"scaled","divisor":10}}]});
        let version = if modern { "3.5" } else { "3.4" };
        let hub=mount_script_with(&source,json!({ "port": port }),vault_broker("tuya",&[("local_key",local)]),
            json!({"devices":[{"name":"Lamp","host":"127.0.0.1","device_id":"fixture","version":version,"dp_map":map.to_string()}]})).await;
        assert_eq!(
            first_fact(&hub, "/tuya/lamp-channel0", "brightness@1").await["level"],
            0.5
        );
        assert_eq!(
            first_fact(&hub, "/tuya/lamp-power0", "power@1").await["watts"],
            123.4
        );
        server.await.unwrap();
        hub.shutdown();
    }
}

fn signed_dsmr(body: &[u8]) -> Vec<u8> {
    let mut crc = 0u16;
    for byte in body {
        crc ^= u16::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xa001
            } else {
                crc >> 1
            };
        }
    }
    [body, format!("{crc:04X}\r\n").as_bytes()].concat()
}

#[tokio::test]
async fn lan_solar_reads_a_complete_meter_telegram_from_the_receive_only_broker() {
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let frame = signed_dsmr(b"/METER\r\n\r\n1-0:1.7.0(001.230*kW)\r\n1-0:1.8.1(002.345*kWh)\r\n!");
    let source = script_source("solar");
    let dsmr = json!({"transport": "dsmr"});
    let package = ScriptPackage::compile_with_params(&source, dsmr.as_object().unwrap(), None).unwrap();
    let settings = json!({"devices":[{"name":"Home","dialect":"dsmr","transport":"mqtt","topic":"meter/Raw"}]});
    let adapter = ScriptAdapter::new(
        package,
        vault_broker("solar", &[]),
        Arc::new(MemoryKv::new()),
        settings,
    )
    .with_clock(hub::clock())
    .with_tcp_input(move || {
        let frame = frame.clone();
        async move { Some(frame) }
    });
    let hub = hub::hub();
    hub.mount_adapter(Arc::new(adapter)).await.unwrap();
    assert_eq!(
        first_fact(&hub, "/solar/home-grid-import", "power@1").await["watts"],
        1230
    );
    assert_eq!(
        first_fact(&hub, "/solar/home-grid-import", "energy@1").await["kwh"],
        2.345
    );
    hub.shutdown();
}

#[tokio::test]
async fn lan_solar_reads_mqtt_telegrams_continuously_without_poll_lag() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let frames = Arc::new(vec![
        b"/METER\r\n1-0:1.7.0(9.999*kW)\r\n!0000\r\n".to_vec(),
        signed_dsmr(b"/METER\r\n1-0:1.7.0(001.000*kW)\r\n!"),
        signed_dsmr(b"/METER\r\n1-0:1.7.0(002.500*kW)\r\n1-0:2.7.0(000.400*kW)\r\n!"),
        signed_dsmr(b"/METER\r\n1-0:1.7.0(003.200*kW)\r\n!"),
    ]);
    let index = Arc::new(AtomicUsize::new(0));
    let source = script_source("solar");
    let dsmr = json!({"transport": "dsmr"});
    let package = ScriptPackage::compile_with_params(&source, dsmr.as_object().unwrap(), None).unwrap();
    let settings = json!({"devices":[{"name":"Home","dialect":"dsmr","transport":"mqtt","topic":"meter/Raw"}]});
    let adapter = ScriptAdapter::new(
        package,
        vault_broker("solar", &[]),
        Arc::new(MemoryKv::new()),
        settings,
    )
    .with_clock(hub::clock())
    .with_tcp_input(move || {
        let frames = frames.clone();
        let i = index.fetch_add(1, Ordering::Relaxed);
        async move {
            match frames.get(i) {
                Some(frame) => Some(frame.clone()),
                None => std::future::pending().await,
            }
        }
    });
    let hub = hub::hub();
    hub.mount_adapter(Arc::new(adapter)).await.unwrap();
    let (imports, export) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut imports = Vec::new();
        let mut export = None;
        while imports.len() < 3 || export.is_none() {
            let ev = hub
                .next_fact_matching("/solar/**", hub::schema("power@1"), WAIT)
                .await
                .expect("solar power fact");
            if ev.path.as_str() == "/solar/home-grid-import" {
                imports.push(ev.payload["watts"].as_f64().unwrap());
            } else if ev.path.as_str() == "/solar/home-grid-export" {
                export = ev.payload["watts"].as_f64();
            }
        }
        (imports, export)
    })
    .await
    .expect("timed out waiting for queued MQTT frames");
    assert_eq!(imports, vec![1000.0, 2500.0, 3200.0]);
    assert_eq!(export, Some(400.0));
    hub.shutdown();
}

#[tokio::test]
async fn lan_solar_mqtt_marks_down_after_bad_frames_and_recovers_per_channel() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let bad = b"/METER\r\n1-0:1.7.0(9.999*kW)\r\n!0000\r\n".to_vec();
    let frames = Arc::new(vec![
        signed_dsmr(b"/METER\r\n1-0:1.7.0(001.000*kW)\r\n1-0:2.7.0(000.200*kW)\r\n!"),
        bad.clone(),
        bad.clone(),
        bad.clone(),
        bad,
        signed_dsmr(b"/METER\r\n1-0:1.7.0(001.500*kW)\r\n!"),
        signed_dsmr(b"/METER\r\n1-0:2.7.0(000.300*kW)\r\n!"),
    ]);
    let index = Arc::new(AtomicUsize::new(0));
    let source = script_source("solar");
    let dsmr = json!({"transport": "dsmr"});
    let package = ScriptPackage::compile_with_params(&source, dsmr.as_object().unwrap(), None).unwrap();
    let settings = json!({"devices":[{"name":"Home","dialect":"dsmr","transport":"mqtt","topic":"meter/Raw"}]});
    let adapter = ScriptAdapter::new(
        package,
        vault_broker("solar", &[]),
        Arc::new(MemoryKv::new()),
        settings,
    )
    .with_clock(hub::clock())
    .with_tcp_input(move || {
        let frames = frames.clone();
        let i = index.fetch_add(1, Ordering::Relaxed);
        async move {
            match frames.get(i) {
                Some(frame) => Some(frame.clone()),
                None => std::future::pending().await,
            }
        }
    });
    let hub = hub::hub();
    hub.mount_adapter(Arc::new(adapter)).await.unwrap();
    let (import_states, export_states) =
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut import_states = Vec::new();
            let mut export_states = Vec::new();
            while import_states.len() < 3 || export_states.len() < 3 {
                let ev = hub
                    .next_fact_matching("/solar/**", hub::schema("availability@1"), WAIT)
                    .await
                    .expect("availability fact");
                let status = ev.payload["status"].as_str().unwrap().to_owned();
                if ev.path.as_str() == "/solar/home-grid-import" {
                    import_states.push(status);
                } else if ev.path.as_str() == "/solar/home-grid-export" {
                    export_states.push(status);
                }
            }
            (import_states, export_states)
        })
        .await
        .expect("timed out waiting for MQTT availability transitions");
    assert_eq!(import_states, vec!["up", "down", "up"]);
    assert_eq!(export_states, vec!["up", "down", "up"]);
    hub.shutdown();
}

#[tokio::test]
async fn lan_wled_segments_write_only_the_selected_segment() {
    let source = format!(
        r#"{}
        let bri = 51, pending;
        ctx.clock.sleep = async () => {{ bri = pending; }};
        ctx.http.fetch = async req => {{
            if (req.path !== "/json/state") throw Error("wrong path");
            if (req.method === "POST") {{
                if (JSON.stringify(req.body) !== '{{"seg":[{{"id":2,"bri":204}}]}}') throw Error("wrong patch");
                if (pending !== undefined) throw Error("repeated write");
                pending = req.body.seg[0].bri;
            }}
            return {{ok:true, json:() => ({{on:true, mainseg:2, seg:[
                {{id:1, on:false}}, {{id:2, bri, cct:255, col:[[51,85,255]]}}
            ]}})}};
        }};
    "#,
        script_source("wled")
    );
    let hub = mount_script(
        &source,
        vault_broker("wled", &[]),
        json!({"devices":[{"name":"Desk","host":"127.0.0.1"}]}),
    )
    .await;
    let color = first_fact(&hub, "/wled/desk-strip0", "color@1").await;
    assert_eq!(
        color,
        json!({"hue":230,"saturation":0.8,"r":51,"g":85,"b":255})
    );
    let path = "/wled/desk-seg2";
    assert_eq!(
        first_fact(&hub, path, "brightness@1").await,
        json!({"level":0.2})
    );
    let answer = hub
        .request(path, hub::schema("brightness@1"), json!({"level":0.8}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"level":0.8}));
    hub.shutdown();
}

#[tokio::test]
async fn lan_lifx_matches_the_mac_and_sequence_and_preserves_color_on_dim() {
    let mut brightness = 65535_u16;
    let mut zone_kelvin = 3500_u16;
    let port = serve_udp(move |b| {
        let kind = u16::from_le_bytes([b[32], b[33]]);
        assert_eq!(b.len(), usize::from(u16::from_le_bytes([b[0], b[1]])));
        assert_eq!(
            b[2..8],
            [
                0,
                if kind == 2 { 0x34 } else { 0x14 },
                0x4d,
                0x54,
                0x4f,
                0x54
            ]
        );
        let mut reply = b[..36].to_vec();
        let target = [1, 2, 3, 4, 5, 6];
        if kind != 2 {
            assert_eq!(b[8..14], target);
        }
        reply[8..14].copy_from_slice(&target);
        let response: u16 = match kind {
            2 => {
                reply.extend([1, 124, 221, 0, 0]);
                3
            }
            501 | 502 => {
                assert_eq!(b[36..38], [0, 0]);
                if kind == 501 {
                    assert_eq!(b[38..], [0, 0, 0, 0, 255, 255, 160, 15, 250, 0, 0, 0, 1]);
                    zone_kelvin = u16::from_le_bytes([b[44], b[45]]);
                }
                reply.extend([1, 0, 0, 0, 0, 0, 255, 255]);
                reply.extend(zone_kelvin.to_le_bytes());
                503
            }
            101 | 102 => {
                if kind == 102 {
                    assert_eq!(
                        b[36..],
                        [0, 0, 128, 255, 255, 0, 128, 172, 13, 250, 0, 0, 0]
                    );
                    brightness = u16::from_le_bytes([b[41], b[42]]);
                }
                reply.extend([0, 128, 255, 255]);
                reply.extend(brightness.to_le_bytes());
                reply.extend([172, 13, 0, 0, 255, 255]);
                107
            }
            117 => {
                assert_eq!(b[36..], [0, 0, 250, 0, 0, 0]);
                reply.extend([0, 0]);
                118
            }
            _ => panic!("unexpected type {kind}"),
        };
        reply[0] = reply.len() as u8;
        reply[32..34].copy_from_slice(&response.to_le_bytes());
        if kind == 101 {
            let mut stale = reply.clone();
            stale[23] = stale[23].wrapping_sub(1);
            stale[40..42].fill(0);
            let mut unrelated = reply.clone();
            unrelated[8] ^= 1;
            unrelated[40..42].fill(0);
            vec![stale, unrelated, reply]
        } else {
            vec![reply]
        }
    })
    .await;
    let source = script_source("lifx").replace("port: 56700", &format!("port: {port}"));
    let hub = mount_script(
        &source,
        vault_broker("lifx", &[]),
        json!({"lights":[{"name":"Desk","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/lifx/desk";
    assert_eq!(
        first_fact(&hub, path, "brightness@1").await,
        json!({"level":1})
    );
    // A saturated bulb reports only color, so a color_temp fact cannot drop its retained color.
    assert_eq!(
        first_fact(&hub, path, "color@1").await,
        json!({"hue":32768.0 * 360.0 / 65535.0,"saturation":1})
    );
    first_fact(&hub, path, "switch@1").await;
    let quiet = Duration::from_millis(200);
    assert!(
        hub.next_fact_matching(path, hub::schema("color_temp@1"), quiet)
            .await
            .is_err(),
        "a saturated bulb must not report color_temp"
    );
    let answer = hub
        .request(path, hub::schema("brightness@1"), json!({"level":0.5}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"level":32768.0/65535.0}));
    let zone = "/lifx/desk-zone-0";
    assert_eq!(
        first_fact(&hub, zone, "color_temp@1").await,
        json!({"kelvin":3500,"mireds":286})
    );
    assert!(
        hub.next_fact_matching(zone, hub::schema("color@1"), quiet)
            .await
            .is_err(),
        "a white zone reports only color_temp"
    );
    let answer = hub
        .request(zone, hub::schema("color_temp@1"), json!({"kelvin":4000}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"kelvin":4000,"mireds":250}));
    hub.shutdown();
}

#[tokio::test]
async fn lan_ups_only_lists_units_and_reads_bounded_variables() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        for (command, lines) in [
            ("LIST UPS", "UPS rack \"Rack \\\"A\\\"\"\r\nUPS invalid/name \"Ignore\"\n"),
            ("LIST VAR rack", "VAR rack ups.status \"OB LB DISCHRG\"\nVAR rack battery.runtime \"300\"\nVAR rack battery.charge \"12,5\"\nVAR rack ups.realpower \"41\"\nVAR rack input.voltage \"9999\"\n"),
        ] {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();
            assert_eq!(line, format!("{command}\n"));
            reader.get_mut().write_all(format!("BEGIN {command}\r\n{lines}END {command}\n").as_bytes()).await.unwrap();
        }
    });
    let source = script_source("ups").replace("port: 3493", &format!("port: {port}"));
    assert!(wrath_plugin_host::ScriptPackage::compile(&source, None)
        .unwrap()
        .derived()
        .accepted_schemas()
        .is_empty());
    let hub = mount_script(
        &source,
        vault_broker("ups", &[]),
        json!({"devices":[{"host":"127.0.0.1"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/ups/rack", "battery@1").await,
        json!({"level":12.5,"charging":false,"low":true,"replace":false,"runtime_secs":300})
    );
    assert_eq!(
        first_fact(&hub, "/ups/rack", "power@1").await,
        json!({"watts":41})
    );
    server.await.unwrap();
    hub.shutdown();
}

#[tokio::test]
async fn lan_meross_signs_the_header_and_reads_back_the_right_outlet() {
    use md5::{Digest, Md5};
    let on = Arc::new(AtomicUsize::new(0));
    let port = listen(Router::new().route("/config", post(move |Json(request): Json<Value>| {
        let on = on.clone();
        async move {
            let mut header = request["header"].clone();
            let id = header["messageId"].as_str().unwrap();
            assert_eq!(id.len(),32);
            let timestamp = header["timestamp"].as_u64().unwrap();
            let signature = Md5::digest(format!("{id}fixture{timestamp}"));
            assert_eq!(header["sign"], format!("{signature:x}"));
            let payload = match (header["namespace"].as_str().unwrap(), header["method"].as_str().unwrap()) {
                ("Appliance.System.All","GET") => json!({"all":{"system":{"hardware":{"type":"mss"}},"digest":{"togglex":[{"channel":1},{"channel":2}]}}}),
                ("Appliance.Control.ToggleX","GET") => json!({"togglex":[{"channel":1,"onoff":0},{"channel":2,"onoff":on.load(Ordering::Relaxed)}]}),
                ("Appliance.Control.ToggleX","SET") => {
                    assert_eq!(request["payload"],json!({"togglex":{"channel":2,"onoff":1}}));
                    on.store(1,Ordering::Relaxed);
                    json!({})
                }
                other => panic!("unexpected request {other:?}"),
            };
            header["method"] = json!(format!("{}ACK",header["method"].as_str().unwrap()));
            Json(json!({"header":header,"payload":payload}))
        }
    }))).await;
    let source = script_source("meross").replace("port: 80", &format!("port: {port}"));
    let hub = mount_script(
        &source,
        vault_broker("meross", &[("key", "fixture")]),
        json!({"devices":[{"name":"Desk","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/meross/desk-outlet2";
    assert_eq!(
        first_fact(&hub, path, "outlet@1").await,
        json!({"on":false})
    );
    let answer = hub
        .request(path, hub::schema("outlet@1"), json!({"on":true}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"on":true}));
    hub.shutdown();
}

#[tokio::test]
async fn lan_sonoff_encrypts_commands_and_decodes_sealed_readings() {
    use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
    use base64::{engine::general_purpose::STANDARD, Engine};
    use md5::{Digest, Md5};
    let level = Arc::new(AtomicUsize::new(25));
    let port = listen(Router::new().route("/zeroconf/{method}",post(move |AxumPath(method):AxumPath<String>,Json(request):Json<Value>| {
        let level = level.clone();
        async move {
            assert_eq!(request["deviceid"],"sample");
            assert_eq!(request["encrypt"],true);
            let key = Md5::digest("fixture");
            let iv = STANDARD.decode(request["iv"].as_str().unwrap()).unwrap();
            let ciphertext = STANDARD.decode(request["data"].as_str().unwrap()).unwrap();
            let plain = cbc::Decryptor::<aes::Aes128>::new_from_slices(&key,&iv).unwrap().decrypt_padded_vec_mut::<Pkcs7>(&ciphertext).unwrap();
            let body:Value = serde_json::from_slice(&plain).unwrap();
            if method == "dimmable" {
                assert_eq!(body,json!({"switch":"on","brightness":75}));
                level.store(75,Ordering::Relaxed);
                return Json(json!({"error":0}));
            }
            assert_eq!(method,"info");
            assert_eq!(body,json!({}));
            let response = json!({"switch":"on","brightness":level.load(Ordering::Relaxed),"power":"8.5"});
            let iv = [5;16];
            let cipher = cbc::Encryptor::<aes::Aes128>::new(&key,&iv.into());
            Json(json!({"error":0,"iv":STANDARD.encode(iv),"encrypt":true,"data":STANDARD.encode(cipher.encrypt_padded_vec_mut::<Pkcs7>(response.to_string().as_bytes()))}))
        }
    }))).await;
    let source = script_source("sonoff").replace("port: 8081", &format!("port: {port}"));
    let hub = mount_script(
        &source,
        vault_broker("sonoff", &[("key", "fixture")]),
        json!({"devices":[{"name":"Lamp","host":"127.0.0.1","device_id":"sample"}]}),
    )
    .await;
    let path = "/sonoff/lamp-switch0";
    assert_eq!(
        first_fact(&hub, path, "brightness@1").await,
        json!({"level":0.25})
    );
    assert_eq!(
        first_fact(&hub, path, "power@1").await,
        json!({"watts":8.5})
    );
    let answer = hub
        .request(path, hub::schema("brightness@1"), json!({"level":0.75}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"level":0.75}));
    hub.shutdown();
}

#[tokio::test]
async fn lan_meross_door_acknowledgement_alone_does_not_confirm_a_command() {
    let source = format!(
        r#"{}
        let writes = 0;
        ctx.http.fetch = async req => {{
            const {{ header, payload }} = req.body;
            let result = {{}};
            if (header.namespace === "Appliance.System.All") {{
                result = {{all:{{system:{{hardware:{{type:"msg100",uuid:"aabbccdd"}}}}}}}};
            }} else if (header.method === "SET") {{
                if (++writes > 1 || payload.state.open !== 1 || payload.state.execute !== 1 ||
                    payload.state.uuid !== "aabbccdd") throw Error("invalid door command");
            }} else {{
                result = {{state:{{channel:0,open:0}}}};
            }}
            header.method += "ACK";
            return {{status:200, json:() => ({{header,payload:result}})}};
        }};
        ctx.clock.sleep = async () => {{}};
    "#,
        script_source("meross")
    );
    let hub = mount_script(
        &source,
        vault_broker("meross", &[("key", "fixture")]),
        json!({"devices":[{"name":"Garage","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/meross/garage-cover0";
    assert_eq!(
        first_fact(&hub, path, "cover@1").await,
        json!({"state":"closed","position":0})
    );
    let member = hub::family_member(&hub, "/meross");
    let answer = hub
        .assert_ask_required(
            &member,
            path,
            hub::schema("cover@1"),
            json!({"action":"open"}),
        )
        .await
        .approve()
        .await
        .unwrap();
    assert_eq!(answer.payload["code"], "not_confirmed", "{answer:?}");
    hub.shutdown();
}

#[tokio::test]
async fn lan_sonoff_plain_diy_controls_each_outlet_separately() {
    let source = format!(
        r#"{}
        let state = "off";
        ctx.http.fetch = async req => {{
            if (req.body.deviceid !== "sample") throw Error("wrong device");
            if (req.path === "/zeroconf/switches") {{
                const change = req.body.data.switches[0];
                if (change.outlet !== 2) throw Error("wrong outlet");
                state = change.switch;
            }}
            const data = {{switches:[{{outlet:0,switch:"on"}},{{outlet:2,switch:state}}]}};
            return {{ok:true,json:() => ({{error:0,data}})}};
        }};
    "#,
        script_source("sonoff")
    );
    let hub = mount_script(
        &source,
        vault_broker("sonoff", &[]),
        json!({"devices":[{"name":"Strip","host":"127.0.0.1","device_id":"sample"}]}),
    )
    .await;
    let path = "/sonoff/strip-outlet2";
    assert_eq!(
        first_fact(&hub, path, "outlet@1").await,
        json!({"on":false})
    );
    let answer = hub
        .request(path, hub::schema("outlet@1"), json!({"on":true}))
        .await
        .unwrap();
    assert_eq!(answer.payload, json!({"on":true}));
    hub.shutdown();
}

#[tokio::test]
async fn first_party_http_scripts_discover_and_publish_standard_facts() {
    let locks = json!([{"deviceId":"front","attributes":{"lockState":1}}]);
    let blinds = json!([{"deviceURL":"io://hub/1","controllableName":"RollerShutter",
        "states":[{"name":"core:ClosureState","value":25}]}]);
    let nuki = json!([{"nukiId":42,"lastKnownState":{"state":3}}]);
    let thermostat = json!({"thermostatList":[{"identifier":"main","settings":{"hvacMode":"heat"},
        "runtime":{"desiredHeat":680,"desiredCool":770,"actualTemperature":716,"actualHumidity":55}}]});
    let target = json!([{"name":"Bridge","host":"127.0.0.1"}]);
    let setup = "GET /enduser-mobile-web/1/enduserAPI/setup/devices";
    for (id, device, calls, schema, expected) in [
        (
            "august-yale",
            "front",
            vec![
                (
                    "GET /users/locks/mine",
                    json!({"front":{"LockName":"Door"}}),
                ),
                (
                    "GET /locks/front",
                    json!({"LockStatus":{"status":"locked","doorState":"closed"}}),
                ),
            ],
            "contact@1",
            json!({"open":false}),
        ),
        (
            "came-connect",
            "d-1",
            vec![
                ("GET /api/sites", json!({"Data":[{"Devices":[{"Id":1}]}]})),
                (
                    "GET /api/automations/1/commands",
                    json!({"Data":{"Commands":[
                {"Name":"OpenTotal","Id":1},{"Name":"Close","Id":2},{"Name":"Stop","Id":3}]}}),
                ),
                (
                    "GET /api/devicestatus",
                    json!({"Data":[{"Id":1,"States":[{"CommandId":1,"Data":[17,0]}]}]}),
                ),
            ],
            "cover@1",
            json!({"state":"closed","position":0}),
        ),
        (
            "ecobee",
            "main",
            vec![
                ("GET /1/thermostat", thermostat.clone()),
                ("GET /1/thermostat", thermostat),
            ],
            "temperature@1",
            json!({"celsius":22}),
        ),
        (
            "govee-cloud",
            "plug",
            vec![
                (
                    "GET /router/api/v1/user/devices",
                    json!({"data":[{"device":"plug","sku":"test",
                "capabilities":[{"instance":"powerSwitch"}]}]}),
                ),
                (
                    "POST /router/api/v1/device/state",
                    json!({"payload":{"capabilities":[
                {"instance":"powerSwitch","state":{"value":1}}]}}),
                ),
            ],
            "switch@1",
            json!({"on":true}),
        ),
        (
            "nuki",
            "nuki-42",
            vec![("GET /list", nuki.clone()), ("GET /list", nuki)],
            "lock@1",
            json!({"locked":false,"state":"unlocked"}),
        ),
        (
            "rachio",
            "zone",
            vec![
                ("GET /person/info", json!({"id":"owner"})),
                (
                    "GET /person/owner",
                    json!({"id":"owner","devices":[{"id":"garden","on":true,
                "zones":[{"id":"zone","name":"Garden","enabled":true}]}]}),
                ),
                (
                    "GET /device/garden/current_schedule",
                    json!({"zoneId":"zone"}),
                ),
            ],
            "valve@1",
            json!({"active":true,"in_use":true,"on":true,"valve_type":"irrigation","disabled":false}),
        ),
        (
            "ring",
            "d-7",
            vec![
                (
                    "GET /clients_api/ring_devices",
                    json!({"doorbots":[{"id":7}]}),
                ),
                (
                    "GET /clients_api/doorbots/7/history",
                    json!([{"id":1,"kind":"ding","created_at":"2023-11-14T22:13:19Z"}]),
                ),
            ],
            "button@1",
            json!({"action":"press"}),
        ),
        (
            "schlage",
            "front",
            vec![
                ("GET /v1/devices", locks.clone()),
                ("GET /v1/devices", locks),
            ],
            "lock@1",
            json!({"locked":true,"state":"locked"}),
        ),
        (
            "somfy-tahoma",
            "io-hub-1",
            vec![(setup, blinds.clone()), (setup, blinds)],
            "blind@1",
            json!({"position":0.75,"state":"stopped"}),
        ),
    ] {
        let harness = mock_api(id, &calls, json!({"bridges":target,"hubs":target})).await;
        let path = format!("/{id}/{device}");
        assert_eq!(first_fact(&harness, &path, schema).await, expected, "{id}");
        harness.shutdown();
    }
}

#[tokio::test]
async fn first_party_tesla_wakes_before_command_then_reads_back() {
    let path = "/tesla/d-123";
    let data = "GET /api/1/vehicles/ABCDEFGH123456789/vehicle_data";
    let command = "POST /api/1/vehicles/ABCDEFGH123456789/command/charge_start";
    for (status, asleep_at_poll) in [(408, true), (408, false), (500, true)] {
        let unavailable = json!({"error":"vehicle unavailable: vehicle is offline or asleep"});
        let mut calls = vec![(
            "GET /api/1/vehicles",
            json!({"response":[{"id_s":"123","vin":"ABCDEFGH123456789","state":"online"}]}),
            200,
        )];
        if asleep_at_poll {
            calls.push((data, unavailable, status));
        } else {
            calls.push((data, json!({"response":{"state":"online"}}), 200));
            calls.push((command, unavailable, status));
        }
        calls.extend([
            (
                "POST /api/1/vehicles/ABCDEFGH123456789/wake_up",
                json!({"response":{"state":"online"}}),
                200,
            ),
            (command, json!({"response":{"result":true}}), 200),
            (
                data,
                json!({"response":{"charge_state":{"charging_state":"Charging"}}}),
                200,
            ),
        ]);
        let harness = mock_api("tesla", &calls, json!({})).await;
        assert_eq!(
            first_fact(&harness, path, "availability@1").await["status"],
            if asleep_at_poll { "down" } else { "up" }
        );
        let answer = tokio::time::timeout(
            WAIT,
            harness.request(path, hub::schema("switch@1"), json!({"on":true})),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(answer.payload, json!({"on":true}));
        harness.shutdown();
    }
}

#[tokio::test]
async fn first_party_somfy_starts_tls_on_8443_before_sending_a_vault_token() {
    use tokio::io::AsyncReadExt;
    use wrath_adapter_vault::{DnsResolver, EgressBrokerConfig, VaultError};

    // Remap the socket only, so the broker still receives the real URL.
    struct Loopback(std::net::SocketAddr);
    #[async_trait]
    impl DnsResolver for Loopback {
        async fn resolve(
            &self,
            host: &str,
            port: u16,
        ) -> Result<Vec<std::net::SocketAddr>, VaultError> {
            assert_eq!((host, port), ("127.0.0.1", 8443));
            Ok(vec![self.0])
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let id = "somfy-tahoma";
    let vault = vault_broker(id, &[("token", "test-developer-token")]);
    let broker = EgressBroker::with_components(
        vault.store().clone(),
        vault.oauth().clone(),
        Arc::new(Loopback(listener.local_addr().unwrap())),
        EgressBrokerConfig {
            max_redirects: 0,
            max_response_bytes: 512 * 1024,
            ..Default::default()
        },
    );
    let harness = mount_script(
        &script_source(id),
        Arc::new(broker),
        json!({"hubs":[{"name":"Bridge","host":"127.0.0.1"}]}),
    )
    .await;
    let (mut peer, _) = tokio::time::timeout(WAIT, listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut header = [0; 6];
    tokio::time::timeout(WAIT, peer.read_exact(&mut header))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (header[0], header[1], header[5]),
        (22, 3, 1),
        "expected TLS ClientHello"
    );
    harness.shutdown();
}

#[tokio::test]
async fn first_party_shelly_answers_a_real_digest_challenge() {
    let port = listen(Router::new().route(
        "/rpc/Shelly.GetStatus",
        get(|headers: HeaderMap| async move {
            if digest_ok(&headers) {
                Json(FakeShelly::new("abcdef").status()).into_response()
            } else {
                (
                    StatusCode::UNAUTHORIZED,
                    [("www-authenticate", CHALLENGE)],
                    "",
                )
                    .into_response()
            }
        }),
    ))
    .await;
    let source = script_source("shelly").replace("port: 80,", &format!("port: {port},"));
    let harness = mount_script(
        &source,
        vault_broker("shelly", &[("password", PASSWORD)]),
        json!({"devices":[{"name":"Relay","host":"127.0.0.1"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&harness, "/shelly/abcdef-switch0", "switch@1").await,
        json!({"on":false})
    );
    harness.shutdown();
}

async fn serve_yeelight(names: &'static [&'static str]) -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        // Each sighting triggers a probe followed by an initial poll.
        for name in names.iter().flat_map(|name| [name; 2]) {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(socket);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&line).unwrap()["method"],
                "get_prop"
            );
            let reply = json!({"id":1,"result":["off","50","","","",name]});
            stream
                .write_all(format!("{reply}\r\n").as_bytes())
                .await
                .unwrap();
        }
    });
    (port, server)
}

#[tokio::test]
async fn first_party_yeelight_keeps_the_ssdp_id_after_a_rename() {
    use wrath_core::{BusAction, PrincipalKind, Schema, SchemaPattern, SubscriberClass};
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};

    let names = &["Desk", "Hall"];
    let (port, server) = serve_yeelight(names).await;
    let source = script_source("yeelight").replace("port: 55443", &format!("port: {port}"));
    let harness = hub::hub();
    let principal = "/adapters/discovery";
    let discovery = harness
        .register_principal(principal, PrincipalKind::Adapter, SubscriberClass::Standard)
        .unwrap();
    let found = hub::schema("discovery.found@1");
    harness
        .register_schema(Schema::new(found.clone(), json!({"type":"object"})))
        .unwrap();
    harness
        .register_thing(principal, vec![found.clone()], vec![])
        .unwrap();
    harness
        .allow(
            &discovery,
            BusAction::Emit,
            principal,
            SchemaPattern::Exact(found.clone()),
        )
        .unwrap();

    let script = ScriptPackage::compile(&source, Some(&["127.0.0.1/32"])).unwrap();
    let adapter = ScriptAdapter::new(
        script,
        vault_broker("yeelight", &[]),
        Arc::new(MemoryKv::new()),
        json!({}),
    );
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    let sighting = json!({
        "fingerprint":"bulb", "transport":"ssdp", "service_type":"wifi_bulb",
        "instance_name":"Lamp", "matched_adapters":[], "addresses":["127.0.0.1"],
        "properties":{"id":"0x000000000000abcd"}
    });
    for name in names {
        harness
            .emit_as(&discovery, principal, found.clone(), sighting.clone())
            .unwrap();
        assert_eq!(
            first_fact(&harness, "/yeelight/yeelight-0x000000000000abcd", "name@1").await,
            json!({"name":name})
        );
    }
    tokio::time::timeout(WAIT, server).await.unwrap().unwrap();
    harness.shutdown();
}

#[tokio::test]
async fn first_party_local_scripts_read_udp_and_framed_tcp_devices() {
    let mut plug = support::FakeKasa {
        id: "plug".into(),
        alias: "Outlet".into(),
        on: false,
        metered: true,
    };
    let mut bulb = FakeWiz::new("lamp", "ESP01_SHRGB_03");
    let kasa = serve_udp(move |d| plug.answer(d).into_iter().collect()).await;
    let mut light_on = false;
    let kasa_light = serve_udp(move |bytes| {
        let request: Value = serde_json::from_slice(&kasa_decrypt(bytes)).unwrap();
        let service = "smartlife.iot.smartbulb.lightingservice";
        let response = if let Some(state) = request[service]["transition_light_state"].as_object() {
            light_on = state["on_off"] == 1;
            json!({(service):{"transition_light_state":{"err_code":0}}})
        } else {
            json!({"system":{"get_sysinfo":{"deviceId":"bulb","type":"IOT.SMARTBULB",
                "light_state":{"on_off":u8::from(light_on),"brightness":100,
                    "hue":230,"saturation":80,"color_temp":0}}}})
        };
        vec![kasa_encrypt(response.to_string().as_bytes())]
    })
    .await;
    bulb.rgb = Some([51, 85, 255]);
    let wiz = serve_udp(move |d| bulb.answer(d).into_iter().collect()).await;
    let mut on = false;
    let govee = serve_udp(move |bytes| {
        let request: Value = serde_json::from_slice(bytes).unwrap();
        let msg = &request["msg"];
        let data = match msg["cmd"].as_str().unwrap() {
            "scan" => {
                assert_eq!(msg["data"]["account_topic"], "reserve");
                json!({"device":"AB:CD","sku":"H6008"})
            }
            "turn" => {
                on = msg["data"]["value"] == 1;
                return vec![];
            }
            "devStatus" => json!({"onOff":u8::from(on), "brightness":100, "color":{"r":51,"g":85,"b":255},"colorTemInKelvin":0}),
            other => panic!("unexpected request: {other}"),
        };
        let mut reply = Ipv4Addr::LOCALHOST.octets().to_vec();
        reply.extend(json!({"msg":{"cmd":msg["cmd"],"data":data}}).to_string().as_bytes());
        vec![reply]
    }).await;
    let (yeelight, server) = serve_yeelight(&["Desk"]).await;
    for (id, original, port, path) in [
        ("govee", 4003, govee, "/govee/h6008-ab-cd"),
        ("kasa", 9999, kasa, "/kasa/plug"),
        ("kasa", 9999, kasa_light, "/kasa/desk-bulb0"),
        ("wiz", 38899, wiz, "/wiz/light-lamp"),
        ("yeelight", 55443, yeelight, "/yeelight/yeelight-desk"),
    ] {
        let source =
            script_source(id).replace(&format!("port: {original}"), &format!("port: {port}"));
        let target = json!([{"name":"Desk","host":"127.0.0.1"}]);
        let harness = mount_script(
            &source,
            vault_broker(id, &[]),
            if port == kasa_light && id == "kasa" {
                json!({"devices":target})
            } else if id == "yeelight" {
                json!({"lights":target})
            } else {
                json!({})
            },
        )
        .await;
        assert_eq!(
            first_fact(&harness, path, "switch@1").await,
            json!({"on":false})
        );
        if id == "govee" || id == "wiz" || (id == "kasa" && port == kasa_light) {
            assert_eq!(
                first_fact(&harness, path, "color@1").await,
                json!({"hue":230, "saturation":0.8})
            );
        }
        if id != "yeelight" {
            let answer = tokio::time::timeout(
                WAIT,
                harness.request(path, hub::schema("switch@1"), json!({"on":true})),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(answer.payload, json!({"on":true}), "{id}");
        }
        harness.shutdown();
    }
    server.await.unwrap();
}

#[tokio::test]
async fn first_party_kasa_uses_length_prefixed_frames_for_a_configured_plug() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut plug = support::FakeKasa {
            id: "plug".into(),
            alias: "Desk".into(),
            on: false,
            metered: true,
        };
        // Identification, initial reading, command and confirmation.
        for _ in 0..4 {
            let (mut stream, _) = listener.accept().await.unwrap();
            let len = stream.read_u32().await.unwrap() as usize;
            assert!(len < 65536);
            let mut request = vec![0; len];
            stream.read_exact(&mut request).await.unwrap();
            let response = plug.answer(&request).unwrap();
            stream.write_u32(response.len() as u32).await.unwrap();
            stream.write_all(&response).await.unwrap();
        }
    });
    let source = script_source("kasa").replace("port: 9999", &format!("port: {port}"));
    let harness = mount_script_with(
        &source,
        json!({"useTcp": true}),
        vault_broker("kasa", &[]),
        json!({"tcp":true,"devices":[{"name":"Desk","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/kasa/desk-plug0";
    assert_eq!(
        first_fact(&harness, path, "switch@1").await,
        json!({"on":false})
    );
    let answer = tokio::time::timeout(
        WAIT,
        harness.request(path, hub::schema("switch@1"), json!({"on":true})),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(answer.payload, json!({"on":true}));
    tokio::time::timeout(WAIT, server).await.unwrap().unwrap();
    harness.shutdown();
}

fn example(id: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/plugins")
        .join(id)
}

/// An example plugin copied to a scratch folder with `edit` applied to its manifest (a fake
/// device's port), loaded to reach loopback.
fn load_with(id: &str, edit: &[(&str, &str)]) -> LoadedPlugin {
    let dir = std::env::temp_dir().join(format!(
        "wrath-plugin-e2e-{id}-{}-{}",
        std::process::id(),
        COPIES.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let mut manifest = std::fs::read_to_string(example(id).join("plugin.toml")).unwrap();
    for (from, to) in edit {
        assert!(manifest.contains(from), "{id}'s plugin.toml has {from}");
        manifest = manifest.replace(from, to);
    }
    std::fs::write(dir.join("plugin.toml"), manifest).unwrap();
    std::fs::copy(example(id).join("codec.js"), dir.join("codec.js")).unwrap();
    let loaded = load_plugin(&dir, Some(LOOPBACK)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    loaded
}

static COPIES: AtomicUsize = AtomicUsize::new(0);

#[test]
fn every_example_is_two_small_files_that_replay_their_recorded_replies() {
    use wrath_plugin_host::{load_integration, LoadedIntegration};
    let mut packages: Vec<_> = std::fs::read_dir(example(""))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|dir| dir.is_dir())
        .collect();
    packages.sort();
    assert!(packages.len() >= 14);
    for dir in packages {
        let id = dir.file_name().unwrap().to_str().unwrap();
        let LoadedIntegration::Legacy(loaded) =
            load_integration(&dir, None).unwrap_or_else(|e| panic!("{id}: {e}"))
        else {
            panic!("{id}: expected a manifest and codec");
        };
        let codec_lines = loaded.files.codec_text.lines().count();
        let manifest_lines = loaded.files.manifest_text.lines().count();
        let (max_codec, max_manifest) = match id {
            "ecobee" => (75, 40),
            "came-connect" => (65, 55),
            "ring" => (65, 40),
            _ if loaded.derived.http.oauth.is_some() => (65, 40),
            _ => (65, 32),
        };
        assert!(
            (30..=max_codec).contains(&codec_lines),
            "{id}: codec.js has {codec_lines} lines"
        );
        assert!(
            (18..=max_manifest).contains(&manifest_lines),
            "{id}: plugin.toml has {manifest_lines} lines"
        );
        let text = std::fs::read_to_string(example(id).join("tests/replies.toml")).unwrap();
        let replies = Replies::parse(&text).unwrap();
        let problems = lint(&loaded.derived, &loaded.codec, &replies);
        assert!(problems.is_empty(), "{id}: {problems:#?}");
        let report = replay(&loaded.derived, &loaded.codec, &replies);
        assert!(report.ok(), "{id}: {:#?}", report.failures);
        assert!(report.passed >= 5, "{id}: only {} cases", report.passed);
    }
    let kasa = std::fs::read_to_string(example("kasa").join("codec.js")).unwrap();
    assert!(
        kasa.lines().count() <= 60,
        "Kasa's codec.js, XOR included, fits in 60 lines"
    );
}

// ---------------------------------------------------------------------------------------------
// Determinism
// ---------------------------------------------------------------------------------------------

fn sample_device(profile: &str, id: &str, data: Value) -> Device {
    Device {
        id: id.into(),
        slug: id.to_ascii_lowercase(),
        profile: profile.into(),
        host: None,
        name: id.into(),
        data,
    }
}

fn outputs(loaded: &LoadedPlugin, clock: &psychoscript::TestClock, seed: u64) -> Vec<CodecRequest> {
    loaded.codec.set_test_clock(Some(clock.clone()));
    let ctx = CodecContext {
        now_ms: 0,
        random_seed: seed,
    };
    let dev = sample_device("color", "AB:CD", json!({ "sku": "H6008" }));
    let mut out = vec![loaded.codec.poll_request(&dev, &ctx).unwrap()];
    for (trait_name, payload) in [
        ("switch", json!({ "on": true })),
        ("brightness", json!({ "level": 0.42 })),
        ("color", json!({ "hue": 33.0, "saturation": 0.5 })),
    ] {
        let cmd = Command {
            current: None,
            trait_name: trait_name.into(),
            payload,
        };
        out.push(loaded.codec.encode_command(&dev, &cmd, &ctx).unwrap());
    }
    out
}

#[test]
fn the_same_clock_and_seed_give_byte_identical_requests() {
    let clock = psychoscript::TestClock::new(1_700_000_000_000);
    let first = outputs(&load_with("govee-cloud", &[]), &clock, 7);
    let second = outputs(&load_with("govee-cloud", &[]), &clock, 7);
    assert_eq!(
        first, second,
        "two codecs, one clock and one seed: the same bytes"
    );
    let other = outputs(&load_with("govee-cloud", &[]), &clock, 8);
    assert_ne!(first, other, "the seed is the only chance a codec has");

    // A codec that reads the time sees the host's clock, and only it.
    let derived = load_with("nuki", &[]).derived;
    let codec = wrath_plugin_host::PsychoScriptCodec::compile(
        r#"
function identify(reply) { return []; }
function poll(dev) { return { path: "/t", query: { now: Date.now(), r: Math.floor(Math.random() * 1e9) } }; }
function decodeState(dev, reply) { return null; }
function encodeCommand(dev, cmd) { return null; }
"#,
        &derived,
    )
    .unwrap();
    let dev = sample_device("lock", "x", Value::Null);
    let ask = |seed| {
        codec.poll_request(
            &dev,
            &CodecContext {
                now_ms: 5,
                random_seed: seed,
            },
        )
    };
    assert_eq!(ask(1), ask(1));
    let Some(CodecRequest::Http(call)) = ask(1) else {
        panic!("an HTTP poll")
    };
    assert_eq!(
        call.query[0],
        ("now".to_string(), "5".to_string()),
        "Date reads the host's time"
    );
    let test_clock = psychoscript::TestClock::new(1_000);
    codec.set_test_clock(Some(test_clock.clone()));
    let Some(CodecRequest::Http(before)) = ask(1) else {
        panic!()
    };
    test_clock.adjust(250);
    let Some(CodecRequest::Http(after)) = ask(1) else {
        panic!()
    };
    assert_eq!(before.query[0].1, "1000");
    assert_eq!(
        after.query[0].1, "1250",
        "a test clock moves only when the test moves it"
    );
    assert_eq!(
        before.query[1], after.query[1],
        "the same seed, the same random number"
    );
}

// ---------------------------------------------------------------------------------------------
// UDP: WiZ and Kasa
// ---------------------------------------------------------------------------------------------

async fn serve_udp(answer: impl FnMut(&[u8]) -> Vec<Vec<u8>> + Send + 'static) -> u16 {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let port = socket.local_addr().unwrap().port();
    let answer = Arc::new(Mutex::new(answer));
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf).await {
            let replies = (answer.lock())(&buf[..n]);
            for (i, reply) in replies.into_iter().enumerate() {
                if i == 0 {
                    let _ = socket.send_to(&reply, from).await;
                } else {
                    // A late duplicate, after the hub already has its answer.
                    let socket = Arc::clone(&socket);
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        let _ = socket.send_to(&reply, from).await;
                    });
                }
            }
        }
    });
    port
}

async fn udp_broker(derived: &Derived) -> Arc<UdpLanBroker> {
    let policy = UdpLanPolicy::from_capabilities(&derived.capabilities).unwrap();
    Arc::new(
        UdpLanBroker::bind_on(policy, Ipv4Addr::LOCALHOST)
            .await
            .unwrap()
            .with_broadcast_address(Ipv4Addr::LOCALHOST)
            .unwrap(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wiz_is_found_read_and_changed_and_a_late_reply_is_drained() {
    let bulb = Arc::new(Mutex::new(FakeWiz::new("a8bb50000001", "ESP01_SHRGB_03")));
    let device = Arc::clone(&bulb);
    let port = serve_udp(move |datagram| {
        let mut bulb = device.lock();
        let reply = bulb.answer(datagram).into_iter().collect::<Vec<_>>();
        // Every setPilot is acknowledged twice: the second arrives late.
        if datagram.windows(8).any(|w| w == b"setPilot") {
            reply.iter().cloned().chain(reply.iter().cloned()).collect()
        } else {
            reply
        }
    })
    .await;
    let loaded = load_with("wiz", &[("port = 38899", &format!("port = {port}"))]);
    let broker = udp_broker(&loaded.derived).await;
    let (adapter, ticks) = PluginAdapter::new(
        loaded.derived.clone(),
        "0.1.0",
        loaded.codec.clone(),
        Arc::new(HostTransport::udp(Arc::clone(&broker))),
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_discovery_wait(Duration::from_millis(200))
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await; // discovery by broadcast
    let name = harness
        .next_fact_matching("/wiz/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.path.as_str(), "/wiz/a8bb50000001");
    ticks.tick().await; // poll
    let off = harness
        .next_fact_matching("/wiz/a8bb50000001", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(off.payload, json!({ "on": false }));

    let path = "/wiz/a8bb50000001";
    let on = harness
        .request(path, hub::schema("switch@1"), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(
        on.payload,
        json!({ "on": true }),
        "the bulb's own read-back"
    );
    let dim = harness
        .request(path, hub::schema("brightness@1"), json!({ "level": 0.01 }))
        .await
        .unwrap();
    assert_eq!(
        dim.payload,
        json!({ "level": 0.1 }),
        "WiZ floors at 10%, and the answer says so"
    );
    let warm = harness
        .request(path, hub::schema("color_temp@1"), json!({ "kelvin": 2700 }))
        .await
        .unwrap();
    assert_eq!(warm.payload, json!({ "kelvin": 2700 }));
    let green = harness
        .request(
            path,
            hub::schema("color@1"),
            json!({ "hue": 120.0, "saturation": 1.0 }),
        )
        .await
        .unwrap();
    assert_eq!(green.payload, json!({ "hue": 120, "saturation": 1 }));
    assert_eq!(bulb.lock().rgb, Some([0, 255, 0]));

    // The late duplicate of the last setPilot lands on the hub's socket; the next poll drops it
    // before sending, and reads the bulb's real state.
    let drained = broker.drained();
    broker.queued().await.unwrap();
    ticks.tick().await;
    assert!(
        broker.drained() > drained,
        "the late reply was drained, not taken as an answer"
    );
    let after = harness
        .request(path, hub::schema("switch@1"), json!({ "on": false }))
        .await
        .unwrap();
    assert_eq!(after.payload, json!({ "on": false }));
}

/// A Kasa plug or power strip on loopback, speaking the XOR protocol.
#[derive(Clone)]
struct FakeKasaDevice {
    sysinfo: Value,
    relay: Arc<Mutex<Vec<u8>>>,
}

impl FakeKasaDevice {
    fn answer(&self, datagram: &[u8]) -> Vec<Vec<u8>> {
        let Ok(request) = serde_json::from_slice::<Value>(&kasa_decrypt(datagram)) else {
            return Vec::new();
        };
        let mut relay = self.relay.lock();
        if let Some(state) = request
            .pointer("/system/set_relay_state/state")
            .and_then(Value::as_u64)
        {
            let child = request
                .pointer("/context/child_ids/0")
                .and_then(Value::as_str);
            let index = match (child, self.sysinfo.get("children")) {
                (Some(id), Some(Value::Array(children))) => children
                    .iter()
                    .position(|c| c["id"] == json!(id))
                    .unwrap_or(0),
                _ => 0,
            };
            relay[index] = state as u8;
            return vec![kasa_encrypt(
                br#"{"system":{"set_relay_state":{"err_code":0}}}"#,
            )];
        }
        let mut info = self.sysinfo.clone();
        match info.get_mut("children") {
            Some(Value::Array(children)) => {
                for (child, state) in children.iter_mut().zip(relay.iter()) {
                    child["state"] = json!(state);
                }
            }
            _ => info["relay_state"] = json!(relay[0]),
        }
        let watts = if relay[0] == 1 { 12_500 } else { 0 };
        let out = json!({ "system": { "get_sysinfo": info }, "emeter": { "get_realtime": { "power_mw": watts, "total_wh": 1_500 } } });
        vec![kasa_encrypt(out.to_string().as_bytes())]
    }
}

async fn kasa_hub(
    device: FakeKasaDevice,
) -> (
    wrath_adapter_sdk::testing::TestHarness,
    wrath_plugin_host::TickHandle,
) {
    let port = serve_udp(move |d| device.answer(d)).await;
    let loaded = load_with("kasa", &[("port = 9999", &format!("port = {port}"))]);
    let broker = udp_broker(&loaded.derived).await;
    let (adapter, ticks) = PluginAdapter::new(
        loaded.derived.clone(),
        "0.1.0",
        loaded.codec.clone(),
        Arc::new(HostTransport::udp(broker)),
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_discovery_wait(Duration::from_millis(200))
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    (harness, ticks)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kasa_answers_its_xor_probe_and_switches_a_plug_and_one_outlet_of_a_strip() {
    // A metered plug.
    let relay = Arc::new(Mutex::new(vec![1]));
    let plug = FakeKasaDevice {
        sysinfo: json!({ "deviceId": "8006ABCD", "alias": "Kettle", "feature": "TIM:ENE" }),
        relay: Arc::clone(&relay),
    };
    let (harness, ticks) = kasa_hub(plug).await;
    ticks.tick().await;
    let name = harness
        .next_fact_matching("/kasa/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(
        (name.path.as_str(), &name.payload),
        ("/kasa/d-8006abcd", &json!({ "name": "Kettle" }))
    );
    ticks.tick().await;
    let power = harness
        .next_fact_matching("/kasa/d-8006abcd", hub::schema("power@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(power.payload, json!({ "watts": 12.5 }));
    let off = harness
        .request(
            "/kasa/d-8006abcd",
            hub::schema("switch@1"),
            json!({ "on": false }),
        )
        .await
        .unwrap();
    assert_eq!(off.payload, json!({ "on": false }));
    assert_eq!(*relay.lock(), vec![0]);

    // A power strip: each outlet is its own Thing, switched by its child id.
    let outlets = Arc::new(Mutex::new(vec![1, 0]));
    let strip = FakeKasaDevice {
        sysinfo: json!({ "deviceId": "8006STRIP", "alias": "Desk", "children": [
            { "id": "8006STRIP00", "alias": "Lamp" }, { "id": "8006STRIP01", "alias": "Fan" } ] }),
        relay: Arc::clone(&outlets),
    };
    let (harness, ticks) = kasa_hub(strip).await;
    ticks.tick().await;
    ticks.tick().await;
    let fan = harness
        .next_fact_matching("/kasa/d-8006strip01", hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(fan.payload, json!({ "on": false }));
    let on = harness
        .request(
            "/kasa/d-8006strip01",
            hub::schema("switch@1"),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert_eq!(on.payload, json!({ "on": true }));
    assert_eq!(*outlets.lock(), vec![1, 1], "only the Fan outlet changed");
}

// ---------------------------------------------------------------------------------------------
// HTTP: Shelly, Nuki and Govee
// ---------------------------------------------------------------------------------------------

const PASSWORD: &str = "shelly-password";
const TOKEN: &str = "nuki-bridge-token";
const API_KEY: &str = "govee-api-key-from-the-vault";
const CHALLENGE: &str =
    "Digest qop=\"auth\", realm=\"shellyplus2pm-a8032ab1\", nonce=\"6521a9f0\", algorithm=SHA-256";

async fn listen(router: Router) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    port
}

fn vault_broker(plugin: &str, secrets: &[(&str, &str)]) -> Arc<EgressBroker> {
    let store = Arc::new(VaultStore::in_memory());
    for &(secret, value) in secrets {
        store
            .put(SecretEntry::new(
                PrincipalId::new(format!("/adapters/{plugin}")).unwrap(),
                secret,
                vec!["127.0.0.1".to_string()],
                SecretKind::StaticToken,
                SecretValue::from_utf8(value),
                None,
            ))
            .unwrap();
    }
    Arc::new(EgressBroker::new(store))
}

#[derive(Clone)]
struct Shelly {
    fake: Arc<Mutex<FakeShelly>>,
    statuses: Arc<AtomicUsize>,
    unauthorised: Arc<AtomicUsize>,
}

fn digest_ok(headers: &HeaderMap) -> bool {
    let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let params: HashMap<String, String> = auth
        .trim_start_matches("Digest ")
        .split(", ")
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.to_string(), v.trim_matches('"').to_string()))
        .collect();
    let challenge = parse_digest_challenge(CHALLENGE).unwrap();
    let expected = digest_response(
        &challenge,
        "GET",
        &params["uri"],
        &params["username"],
        PASSWORD,
        &params["nc"],
        &params["cnonce"],
    );
    params["username"] == "admin" && expected.as_deref() == Some(params["response"].as_str())
}

async fn shelly_rpc(
    State(server): State<Shelly>,
    AxumPath(method): AxumPath<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
) -> Response {
    if !digest_ok(&headers) {
        server.unauthorised.fetch_add(1, Ordering::SeqCst);
        return (
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", CHALLENGE)],
            "",
        )
            .into_response();
    }
    if method == "Shelly.GetStatus" {
        server.statuses.fetch_add(1, Ordering::SeqCst);
    }
    Json(server.fake.lock().rpc(&method, &query)).into_response()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shelly_answers_digest_on_the_hub_reads_once_per_tick_and_its_shutter_waits_for_a_person() {
    let server = Shelly {
        fake: Arc::new(Mutex::new(FakeShelly::new("a8032ab1"))),
        statuses: Arc::default(),
        unauthorised: Arc::default(),
    };
    let port = listen(
        Router::new()
            .route("/rpc/{method}", get(shelly_rpc))
            .with_state(server.clone()),
    )
    .await;
    let loaded = load_with(
        "shelly",
        &[("[http]\nauth", &format!("[http]\nport = {port}\nauth"))],
    );
    let transport = Arc::new(HostTransport::http(
        vault_broker("shelly", &[("password", PASSWORD)]),
        loaded.derived.adapter_manifest("0.1.0"),
        loaded.derived.egress_options(),
    ));
    let (adapter, ticks) = PluginAdapter::new(
        loaded.derived.clone(),
        "0.1.0",
        loaded.codec.clone(),
        transport,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Hall", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await; // discovery
    assert_eq!(server.statuses.load(Ordering::SeqCst), 1);
    assert!(
        server.unauthorised.load(Ordering::SeqCst) >= 1,
        "the first try carries no password"
    );
    let before = server.statuses.load(Ordering::SeqCst);
    ticks.tick().await; // one poll for three channels
    assert_eq!(
        server.statuses.load(Ordering::SeqCst) - before,
        1,
        "one Shelly.GetStatus per tick"
    );
    let power = harness
        .next_fact_matching("/shelly/a8032ab1-switch0", hub::schema("power@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(power.payload, json!({ "watts": 0 }));
    let on = harness
        .request(
            "/shelly/a8032ab1-switch1",
            hub::schema("switch@1"),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert_eq!(on.payload, json!({ "on": true }));
    assert_eq!(server.fake.lock().outputs, [false, true]);

    // cover@1 is Critical in the hub's table, not by anything the plugin says.
    let sam = hub::family_member(&harness, "/shelly");
    let pending = harness
        .assert_ask_required(
            &sam,
            "/shelly/a8032ab1-cover0",
            hub::schema("cover@1"),
            json!({ "position": 1.0 }),
        )
        .await;
    assert_eq!(
        server.fake.lock().cover_state,
        "closed",
        "nothing moves before the approval"
    );
    let opening = pending.approve().await.unwrap();
    assert_eq!(
        opening.payload,
        json!({ "state": "opening", "position": 0 })
    );
}

#[derive(Clone)]
struct Bridge {
    fake: Arc<Mutex<FakeNuki>>,
    lists: Arc<AtomicUsize>,
    tokens: Arc<Mutex<Vec<String>>>,
}

fn token_ok(bridge: &Bridge, query: &HashMap<String, String>) -> bool {
    bridge
        .tokens
        .lock()
        .push(query.get("token").cloned().unwrap_or_default());
    query.get("token").map(String::as_str) == Some(TOKEN)
}

async fn nuki_list(
    State(bridge): State<Bridge>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !token_ok(&bridge, &query) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    bridge.lists.fetch_add(1, Ordering::SeqCst);
    Json(bridge.fake.lock().list()).into_response()
}

async fn nuki_action(
    State(bridge): State<Bridge>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if !token_ok(&bridge, &query) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let id = query["nukiId"].parse().unwrap();
    let action = query["action"].parse().unwrap();
    Json(bridge.fake.lock().lock_action(id, action)).into_response()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nuki_gets_its_token_from_the_vault_on_a_non_80_port_and_a_lock_waits_for_a_person() {
    let bridge = Bridge {
        fake: Arc::new(Mutex::new(FakeNuki {
            locks: vec![(11, "Front".into(), 3, 80), (12, "Back".into(), 1, 55)],
            jammed: false,
        })),
        lists: Arc::default(),
        tokens: Arc::default(),
    };
    let router = Router::new()
        .route("/list", get(nuki_list))
        .route("/lockAction", get(nuki_action))
        .with_state(bridge.clone());
    let port = listen(router).await;
    assert_ne!(port, 80);
    let loaded = load_with("nuki", &[("port = 8080", &format!("port = {port}"))]);
    assert!(
        loaded.derived.http.cleartext,
        "the token crosses the LAN as the device demands"
    );
    assert_eq!(
        loaded.derived.http.query.get("token").map(String::as_str),
        Some("secret://token")
    );
    let transport = Arc::new(HostTransport::http(
        vault_broker("nuki", &[("token", TOKEN)]),
        loaded.derived.adapter_manifest("0.1.0"),
        loaded.derived.egress_options(),
    ));
    let (adapter, ticks) = PluginAdapter::new(
        loaded.derived.clone(),
        "0.1.0",
        loaded.codec.clone(),
        transport,
        Arc::new(MemoryKv::new()),
        vec![Target::new("Bridge", "127.0.0.1")],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await;
    let name = harness
        .next_fact_matching("/nuki/nuki-11", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.payload, json!({ "name": "Front" }));
    let lists = bridge.lists.load(Ordering::SeqCst);
    ticks.tick().await;
    assert_eq!(
        bridge.lists.load(Ordering::SeqCst) - lists,
        1,
        "/list once for two locks"
    );
    let battery = harness
        .next_fact_matching("/nuki/nuki-12", hub::schema("battery@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(battery.payload, json!({ "level": 55 }));

    let sam = hub::family_member(&harness, "/nuki");
    let pending = harness
        .assert_ask_required(
            &sam,
            "/nuki/nuki-11",
            hub::schema("lock@1"),
            json!({ "locked": true }),
        )
        .await;
    assert_eq!(
        bridge.fake.lock().locks[0].2,
        3,
        "still unlocked before the approval"
    );
    let locked = pending.approve().await.unwrap();
    assert_eq!(locked.payload, json!({ "locked": true, "state": "locked" }));
    assert_eq!(bridge.fake.lock().locks[0].2, 1);
    let tokens = bridge.tokens.lock().clone();
    assert!(
        !tokens.is_empty() && tokens.iter().all(|t| t == TOKEN),
        "every call carried the vault's token"
    );
}

/// The Govee cloud, faked on loopback. The real broker injects the header from the vault; only
/// the last hop is moved: `https://openapi.api.govee.com` is sent to the fake instead, because
/// the broker never lets a cloud host resolve to this machine.
struct ToFakeCloud {
    broker: Arc<EgressBroker>,
    manifest: wrath_core::AdapterManifest,
    options: EgressOptions,
    port: u16,
    seen: Arc<Mutex<Vec<Wire>>>,
}

#[async_trait]
impl Transport for ToFakeCloud {
    async fn exchange(&self, wire: &Wire, timeout: Duration) -> Result<Reply, TransportError> {
        self.seen.lock().push(wire.clone());
        let Wire::Http {
            method,
            url,
            headers,
            body,
        } = wire
        else {
            return Err(TransportError::Denied("not HTTP".into()));
        };
        let url = url.replace(
            "https://openapi.api.govee.com",
            &format!("http://127.0.0.1:{}", self.port),
        );
        let request = wrath_adapter_vault::EgressRequest {
            method: method.clone(),
            url,
            headers: headers.clone(),
            body: body.clone(),
            timeout_ms: Some(timeout.as_millis() as u64),
        };
        self.broker
            .execute_with(&self.manifest, request, &self.options)
            .await
            .map(|r| Reply::Http {
                status: r.status,
                body: r.body,
            })
            .map_err(|e| TransportError::Unreachable(e.to_string()))
    }

    async fn broadcast(
        &self,
        _: u16,
        _: &[u8],
        _: Duration,
    ) -> Result<Vec<(String, Vec<u8>)>, TransportError> {
        Err(TransportError::Denied(
            "a cloud plugin does not broadcast".into(),
        ))
    }
}

#[derive(Clone, Default)]
struct Cloud {
    keys: Arc<Mutex<Vec<String>>>,
    on: Arc<Mutex<bool>>,
    controls: Arc<Mutex<Vec<Value>>>,
}

fn key_of(cloud: &Cloud, headers: &HeaderMap) -> bool {
    let key = headers
        .get("govee-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    cloud.keys.lock().push(key.clone());
    key == API_KEY
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn govee_gets_its_api_key_header_from_the_vault_and_answers_from_the_command() {
    let cloud = Cloud::default();
    let router = Router::new()
        .route(
            "/router/api/v1/user/devices",
            get(|State(cloud): State<Cloud>, headers: HeaderMap| async move {
                if !key_of(&cloud, &headers) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                Json(json!({ "code": 200, "data": [{ "sku": "H5080", "device": "11:22:33:44", "deviceName": "Kettle plug",
                    "capabilities": [{ "instance": "powerSwitch" }] }] })).into_response()
            }),
        )
        .route(
            "/router/api/v1/device/state",
            post(|State(cloud): State<Cloud>, headers: HeaderMap| async move {
                if !key_of(&cloud, &headers) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                let on = u8::from(*cloud.on.lock());
                Json(json!({ "payload": { "capabilities": [{ "instance": "online", "state": { "value": true } },
                    { "instance": "powerSwitch", "state": { "value": on } }] } })).into_response()
            }),
        )
        .route(
            "/router/api/v1/device/control",
            post(|State(cloud): State<Cloud>, headers: HeaderMap, Json(body): Json<Value>| async move {
                if !key_of(&cloud, &headers) {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                *cloud.on.lock() = body.pointer("/payload/capability/value") == Some(&json!(1));
                cloud.controls.lock().push(body);
                Json(json!({ "code": 200 })).into_response()
            }),
        )
        .with_state(cloud.clone());
    let port = listen(router).await;
    let loaded = load_with("govee-cloud", &[]);
    let mut manifest = loaded.derived.adapter_manifest("0.1.0");
    for cap in &mut manifest.sandbox {
        if matches!(cap, SandboxCapability::Egress(_)) {
            *cap = SandboxCapability::Egress(EgressRule::LocalOnly {
                cidrs: vec!["127.0.0.0/8".into()],
            });
        }
    }
    let seen = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(ToFakeCloud {
        broker: vault_broker("govee-cloud", &[("api_key", API_KEY)]),
        manifest,
        options: EgressOptions::plugin(None, true),
        port,
        seen: Arc::clone(&seen),
    });
    let (adapter, ticks) = PluginAdapter::new(
        loaded.derived.clone(),
        "0.1.0",
        loaded.codec.clone(),
        transport,
        Arc::new(MemoryKv::new()),
        Vec::new(),
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();

    ticks.tick().await; // discovery through the cloud
    let name = harness
        .next_fact_matching("/govee-cloud/**", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.payload, json!({ "name": "Kettle plug" }));
    let path = name.path.as_str().to_string();
    ticks.tick().await; // poll
    let off = harness
        .next_fact_matching(&path, hub::schema("switch@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(off.payload, json!({ "on": false }));
    let on = harness
        .request(&path, hub::schema("switch@1"), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(
        on.payload,
        json!({ "on": true }),
        "confirm = false: answered from the command"
    );
    assert!(*cloud.on.lock());
    let control = cloud.controls.lock()[0].clone();
    assert_eq!(
        control["payload"]["capability"]["instance"],
        json!("powerSwitch")
    );
    assert!(control["requestId"].as_str().unwrap().starts_with("wrath-"));

    let keys = cloud.keys.lock().clone();
    assert!(
        keys.len() >= 3 && keys.iter().all(|k| k == API_KEY),
        "every call carried the vault's key: {keys:?}"
    );
    for wire in seen.lock().iter() {
        let Wire::Http { headers, .. } = wire else {
            panic!()
        };
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "Govee-API-Key" && v == "secret://api_key"),
            "the engine and the codec only ever held the name of the key: {headers:?}"
        );
    }
}

#[path = "support/oauth.rs"]
mod oauth;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_plugins_receive_only_redacted_api_replies_and_confirm_their_commands() {
    use wrath_adapter_vault::{OAuthCredential, PkceBootstrap};
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let (origin, cloud) = oauth::start().await;
    for (id, base, path, schema) in [
        ("ecobee", oauth::ECOBEE, "/ecobee/d-101", "thermostat@1"),
        ("came-connect", oauth::CAME, "/came-connect/d-42", "cover@1"),
    ] {
        let loaded = load_with(id, &[(base, &origin)]);
        let derived = &loaded.derived;
        let plan = derived.http.oauth.as_ref().unwrap();
        let gate = plan.bootstrap.is_some();
        let broker = Arc::new(EgressBroker::with_http_oauth(Arc::new(
            VaultStore::in_memory(),
        )));
        broker
            .oauth()
            .store_credential(
                derived.principal(),
                OAUTH_ACCESS,
                OAuthCredential {
                    token_url: plan.token_url.clone(),
                    token_auth: plan.token_auth,
                    client_id: if gate { "app" } else { "test-key" }.into(),
                    client_secret: gate.then(|| SecretValue::from_utf8("private")),
                    pkce_bootstrap: plan.bootstrap.as_ref().map(|p| PkceBootstrap {
                        auth_code_url: p.auth_code_url.clone(),
                        redirect_uri: p.redirect_uri.clone(),
                        username: "tester".into(),
                        password: SecretValue::from_utf8("test-password"),
                    }),
                    refresh_token: (!gate).then(|| SecretValue::from_utf8("test-initial")),
                    access_token: SecretValue::new(Vec::new()),
                    allowed_hosts: vec!["127.0.0.1".into()],
                    expires_at: None,
                    scopes: vec![],
                },
            )
            .unwrap();
        let transport = HostTransport::http(
            broker,
            derived.adapter_manifest("0.1.0"),
            derived.egress_options(),
        );
        let (adapter, ticks) = PluginAdapter::new(
            derived.clone(),
            "0.1.0",
            loaded.codec,
            Arc::new(transport),
            Arc::new(MemoryKv::new()),
            vec![],
        )
        .unwrap()
        .with_clock(hub::clock())
        .with_manual_ticks();
        let harness = hub::hub();
        harness.mount_adapter(Arc::new(adapter)).await.unwrap();
        ticks.tick().await;
        let name = harness
            .next_fact_matching(path, hub::schema("name@1"), WAIT)
            .await
            .unwrap();
        assert_eq!(name.payload["name"], "[REDACTED]");
        ticks.tick().await;
        let fact = harness
            .next_fact_matching(path, hub::schema(schema), WAIT)
            .await
            .unwrap();
        if gate {
            assert_eq!(fact.payload["state"], "closed");
            let member = hub::family_member(&harness, "/came-connect");
            // The numbers are the gate's own: this one opens on 3, which no plugin assumed.
            for (action, state, number) in [
                ("open", "opening", 3),
                ("stop", "stopped", 129),
                ("close", "closing", 5),
            ] {
                let answer = harness
                    .assert_ask_required(
                        &member,
                        path,
                        hub::schema(schema),
                        json!({"action":action}),
                    )
                    .await
                    .approve()
                    .await
                    .unwrap();
                assert_eq!(answer.payload["state"], state, "{answer:?}");
                assert_eq!(cloud.gate_command.load(Ordering::SeqCst), number);
            }
        } else {
            assert_eq!(fact.payload["current_celsius"], 21.2);
            let answer = harness
                .request(path, hub::schema(schema), json!({"target_celsius":21.5}))
                .await
                .unwrap();
            assert_eq!(answer.payload["target_celsius"], 21.5);
        }
    }
    assert_eq!(cloud.codes.load(Ordering::SeqCst), 1);
    assert_eq!(cloud.refreshes.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_command_that_arrives_while_the_grant_rotates_does_not_lose_the_new_grant() {
    use wrath_adapter_vault::OAuthCredential;
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let (origin, cloud) = oauth::start().await;
    let loaded = load_with("ecobee", &[(oauth::ECOBEE, &origin)]);
    let derived = &loaded.derived;
    let plan = derived.http.oauth.as_ref().unwrap();
    let broker = Arc::new(EgressBroker::with_http_oauth(Arc::new(
        VaultStore::in_memory(),
    )));
    broker
        .oauth()
        .store_credential(
            derived.principal(),
            OAUTH_ACCESS,
            OAuthCredential {
                token_url: plan.token_url.clone(),
                token_auth: plan.token_auth,
                client_id: "test-key".into(),
                client_secret: None,
                pkce_bootstrap: None,
                refresh_token: Some(SecretValue::from_utf8("test-initial")),
                access_token: SecretValue::new(Vec::new()),
                allowed_hosts: vec!["127.0.0.1".into()],
                expires_at: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let transport = HostTransport::http(
        broker.clone(),
        derived.adapter_manifest("0.1.0"),
        derived.egress_options(),
    );
    let (adapter, ticks) = PluginAdapter::new(
        derived.clone(),
        "0.1.0",
        loaded.codec,
        Arc::new(transport),
        Arc::new(MemoryKv::new()),
        vec![],
    )
    .unwrap()
    .with_clock(hub::clock())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    let path = "/ecobee/d-101";
    ticks.tick().await;
    harness
        .next_fact_matching(path, hub::schema("name@1"), WAIT)
        .await
        .unwrap();

    // The next poll rotates the grant: the service retires the old one at once and keeps
    // its answer back, so the new grant exists only in a reply that has not arrived.
    cloud.rotate_slowly.store(true, Ordering::SeqCst);
    let poll = ticks.start();
    tokio::time::timeout(WAIT, cloud.held.notified())
        .await
        .expect("the poll should refresh its rejected access token");
    // A request is served at once, which drops that poll. Only then does the service answer.
    let (answer, ()) = tokio::join!(
        harness.request(
            path,
            hub::schema("thermostat@1"),
            json!({"target_celsius":21.5})
        ),
        async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            cloud.release.notify_one();
        }
    );
    assert_eq!(answer.unwrap().payload["target_celsius"], 21.5);
    poll.await.unwrap();
    assert_eq!(
        cloud.retired_offered.load(Ordering::SeqCst),
        0,
        "the retired grant was offered again"
    );
    let sealed = broker
        .oauth()
        .load_persisted_bundle(&derived.principal(), OAUTH_ACCESS)
        .unwrap()
        .unwrap();
    assert_eq!(
        sealed.refresh_token.as_ref().unwrap().as_str().unwrap(),
        "test-final",
        "the rotated grant is sealed for the next refresh and the next start"
    );
}

/// The Ring plugin on a hub of its own, signed in to the loopback service with the token Ring
/// first issued, ticked by hand on a clock the test moves.
struct RingHub {
    harness: wrath_adapter_sdk::testing::TestHarness,
    ticks: wrath_plugin_host::engine::TickHandle,
    clock: Arc<wrath_plugin_host::engine::ManualClock>,
    store: Arc<VaultStore>,
    principal: PrincipalId,
}

async fn ring_hub(origin: &str) -> RingHub {
    use wrath_adapter_vault::OAuthCredential;
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let loaded = load_with(
        "ring",
        &[(oauth::RING_API, origin), (oauth::RING_OAUTH, origin)],
    );
    let derived = &loaded.derived;
    let plan = derived.http.oauth.as_ref().unwrap();
    assert!(
        plan.bootstrap.is_none(),
        "Ring signs in with a refresh token only"
    );
    let store = Arc::new(VaultStore::in_memory());
    store
        .put(SecretEntry::new(
            derived.principal(),
            "hardware_id",
            vec!["127.0.0.1".to_string()],
            SecretKind::StaticToken,
            SecretValue::from_utf8("test-hardware"),
            None,
        ))
        .unwrap();
    let broker = Arc::new(EgressBroker::with_http_oauth(Arc::clone(&store)));
    broker
        .oauth()
        .store_credential(
            derived.principal(),
            OAUTH_ACCESS,
            OAuthCredential {
                token_url: plan.token_url.clone(),
                token_auth: plan.token_auth,
                client_id: "ring_official_android".into(),
                client_secret: None,
                pkce_bootstrap: None,
                refresh_token: Some(SecretValue::from_utf8("ring-initial")),
                access_token: SecretValue::new(Vec::new()),
                allowed_hosts: vec!["127.0.0.1".into()],
                expires_at: None,
                scopes: vec![],
            },
        )
        .unwrap();
    let transport = HostTransport::http(
        broker,
        derived.adapter_manifest("0.1.0"),
        derived.egress_options(),
    );
    let clock = hub::clock();
    let (adapter, ticks) = PluginAdapter::new(
        derived.clone(),
        "0.1.0",
        loaded.codec,
        Arc::new(transport),
        Arc::new(MemoryKv::new()),
        vec![],
    )
    .unwrap()
    .with_clock(clock.clone())
    .with_manual_ticks();
    let harness = hub::hub();
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    RingHub {
        harness,
        ticks,
        clock,
        store,
        principal: derived.principal(),
    }
}

/// Ring, read from its cloud: the refresh token is replaced at first use and the newest one is
/// used next, the access token never reaches the codec, and every press is published once:
/// a press that stays in the history for several reads, and each of two that fall between
/// two reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ring_publishes_each_press_once_and_keeps_its_rotated_token() {
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let (origin, cloud) = oauth::start().await;
    let RingHub {
        harness,
        ticks,
        store,
        principal,
        ..
    } = ring_hub(&origin).await;
    let path = "/ring/d-7001";

    ticks.tick().await;
    let name = harness
        .next_fact_matching(path, hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(name.payload["name"], "[REDACTED]");

    // Nobody has pressed it: the doorbell reports its battery and no motion, and no press.
    ticks.tick().await;
    let battery = harness
        .next_fact_matching(path, hub::schema("battery@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(battery.payload["level"], 87);
    let motion = harness
        .next_fact_matching(path, hub::schema("motion@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(motion.payload["detected"], false);

    // One press, read three times: one press is published, without the name the codec gave it.
    cloud.ring_presses.store(1, Ordering::SeqCst);
    let brief = Duration::from_millis(300);
    ticks.tick().await;
    let press = harness
        .next_fact_matching(path, hub::schema("button@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(press.payload, json!({"action":"press"}));
    for _ in 0..2 {
        let reads = cloud.ring_reads.load(Ordering::SeqCst);
        ticks.tick().await;
        assert!(
            harness
                .next_fact_matching(path, hub::schema("button@1"), brief)
                .await
                .is_err(),
            "a press already published was published again"
        );
        assert!(
            cloud.ring_reads.load(Ordering::SeqCst) > reads,
            "the history was not read"
        );
    }

    // Two more presses before the next read: the history now holds three, newest first. Both
    // new ones are published, not only the newest, and the first is not published again.
    cloud.ring_presses.store(3, Ordering::SeqCst);
    ticks.tick().await;
    for nth in ["first", "second"] {
        let press = harness
            .next_fact_matching(path, hub::schema("button@1"), WAIT)
            .await
            .unwrap_or_else(|_| panic!("the {nth} of two presses in one read was lost"));
        assert_eq!(press.payload, json!({"action":"press"}));
    }
    assert!(
        harness
            .next_fact_matching(path, hub::schema("button@1"), brief)
            .await
            .is_err(),
        "two new presses were published as three"
    );
    // The same three stay in every reply that follows, and none is published again.
    for _ in 0..3 {
        let reads = cloud.ring_reads.load(Ordering::SeqCst);
        ticks.tick().await;
        assert!(
            harness
                .next_fact_matching(path, hub::schema("button@1"), brief)
                .await
                .is_err(),
            "a press already published was published again"
        );
        assert!(
            cloud.ring_reads.load(Ordering::SeqCst) > reads,
            "the history was not read"
        );
    }

    // A press after those is a new event again.
    cloud.ring_presses.store(4, Ordering::SeqCst);
    ticks.tick().await;
    let press = harness
        .next_fact_matching(path, hub::schema("button@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(press.payload, json!({"action":"press"}));

    // The replaced refresh token was the one offered next, and what the vault holds is the
    // newest access token, under the one handle a plugin may name.
    assert_eq!(cloud.ring_refreshes.load(Ordering::SeqCst), 1);
    assert_eq!(
        store
            .get(&principal, OAUTH_ACCESS)
            .unwrap()
            .unwrap()
            .value
            .as_str()
            .unwrap(),
        "ring-fresh"
    );
}

/// A CAME gate is run by the numbers its own board listed when it was found, and they are
/// remembered across restarts. The board is set up again while the hub is off, so that one
/// number both opens and closes. The hub must not go on sending what it remembers: once the
/// board has been asked, the gate is run by nothing until its list can be trusted again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gate_whose_board_was_set_up_again_is_not_run_by_the_numbers_it_had() {
    use wrath_adapter_vault::{OAuthCredential, PkceBootstrap};
    use wrath_plugin_host::manifest::OAUTH_ACCESS;

    let (origin, cloud) = oauth::start().await;
    let loaded = load_with("came-connect", &[(oauth::CAME, &origin)]);
    let derived = &loaded.derived;
    let plan = derived.http.oauth.as_ref().unwrap();
    let bootstrap = plan.bootstrap.as_ref().unwrap();
    let broker = Arc::new(EgressBroker::with_http_oauth(Arc::new(
        VaultStore::in_memory(),
    )));
    broker
        .oauth()
        .store_credential(
            derived.principal(),
            OAUTH_ACCESS,
            OAuthCredential {
                token_url: plan.token_url.clone(),
                token_auth: plan.token_auth,
                client_id: "app".into(),
                client_secret: Some(SecretValue::from_utf8("private")),
                pkce_bootstrap: Some(PkceBootstrap {
                    auth_code_url: bootstrap.auth_code_url.clone(),
                    redirect_uri: bootstrap.redirect_uri.clone(),
                    username: "tester".into(),
                    password: SecretValue::from_utf8("test-password"),
                }),
                refresh_token: None,
                access_token: SecretValue::new(Vec::new()),
                allowed_hosts: vec!["127.0.0.1".into()],
                expires_at: None,
                scopes: vec![],
            },
        )
        .unwrap();
    // One run of the hub: the plugin started on whatever it remembers in `kv`.
    let kv = MemoryKv::new();
    let start = || async {
        let transport = HostTransport::http(
            broker.clone(),
            derived.adapter_manifest("0.1.0"),
            derived.egress_options(),
        );
        let (adapter, ticks) = PluginAdapter::new(
            derived.clone(),
            "0.1.0",
            loaded.codec.clone(),
            Arc::new(transport),
            Arc::new(kv.clone()),
            vec![],
        )
        .unwrap()
        .with_clock(hub::clock())
        .with_manual_ticks();
        let harness = hub::hub();
        harness.mount_adapter(Arc::new(adapter)).await.unwrap();
        (harness, ticks)
    };
    // A family member asks the gate to do `action` and the owner agrees: the state it
    // answers with, or the code it is refused with.
    async fn run(
        harness: &wrath_adapter_sdk::testing::TestHarness,
        action: &str,
    ) -> Result<Value, Value> {
        let sam = PrincipalId::new("/principals/sam").unwrap();
        let known = harness.bus().grants().list_for_principal(&sam);
        let member = if known.is_empty() {
            hub::family_member(harness, "/came-connect")
        } else {
            sam
        };
        let answer = harness
            .assert_ask_required(
                &member,
                "/came-connect/d-42",
                hub::schema("cover@1"),
                json!({"action":action}),
            )
            .await
            .approve()
            .await
            .unwrap();
        if answer.schema == hub::schema("cover@1") {
            Ok(answer.payload["state"].clone())
        } else {
            Err(answer.payload["code"].clone())
        }
    }
    let sent = || cloud.gate_command.load(Ordering::SeqCst);

    // Found and added: it opens on 3, as its board lists.
    let (harness, ticks) = start().await;
    ticks.tick().await;
    ticks.tick().await;
    assert_eq!(run(&harness, "open").await, Ok(json!("opening")));
    assert_eq!(sent(), 3);
    harness.shutdown();

    // The board is set up again while the hub is off. Started again, the hub reads the gate,
    // then looks again and asks the board for its commands.
    cloud
        .board
        .store(oauth::BOARD_SHARES_A_NUMBER, Ordering::SeqCst);
    let (harness, ticks) = start().await;
    ticks.tick().await;
    ticks.tick().await;
    for action in ["open", "close", "stop"] {
        let refused = run(&harness, action).await;
        assert_eq!(refused, Err(json!("unsupported_capability")), "{action}");
    }
    assert_eq!(
        sent(),
        3,
        "a number the gate had before was sent to its board"
    );
    harness.shutdown();

    // Nor does another restart bring those numbers back, before the board is asked anything.
    let (harness, ticks) = start().await;
    harness
        .next_fact_matching("/came-connect/d-42", hub::schema("name@1"), WAIT)
        .await
        .unwrap();
    let refused = run(&harness, "close").await;
    assert_eq!(refused, Err(json!("unsupported_capability")));
    assert_eq!(sent(), 3);

    // Set up once more with a number for each: the gate is run by the new list.
    cloud.board.store(oauth::BOARD_OPENS_ON_4, Ordering::SeqCst);
    ticks.tick().await;
    ticks.tick().await;
    assert_eq!(run(&harness, "open").await, Ok(json!("opening")));
    assert_eq!(sent(), 4);
}

/// Whether a doorbell is online comes with the device list, read every 15 minutes; its presses
/// come with its history, read every 20 seconds. A doorbell that was offline when the list was
/// read, and is pressed once it is back, is heard at the next read of its history: the press is
/// not held back, and the doorbell is not called down, until the list is read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ring_doorbell_that_came_back_is_heard_before_the_device_list_is_read_again() {
    let (origin, cloud) = oauth::start().await;
    cloud.ring_offline.store(true, Ordering::SeqCst);
    let RingHub {
        harness,
        ticks,
        clock,
        ..
    } = ring_hub(&origin).await;
    let path = "/ring/d-7001";
    let next = |name: &'static str| harness.next_fact_matching(path, hub::schema(name), WAIT);

    ticks.tick().await;
    next("name@1").await.unwrap();
    ticks.tick().await;
    assert_eq!(
        next("availability@1").await.unwrap().payload["status"],
        "down"
    );

    // Half a minute after the list said "offline" it is back and has been pressed. The list
    // itself is not read again for a quarter of an hour.
    clock.advance(30_000);
    cloud.ring_pressed_at.store(40, Ordering::SeqCst);
    cloud.ring_presses.store(1, Ordering::SeqCst);
    ticks.tick().await;
    assert_eq!(
        next("availability@1").await.unwrap().payload["status"],
        "up",
        "a doorbell that recorded a press was still called down"
    );
    let press = next("button@1")
        .await
        .expect("a press was held back by what the device list said earlier");
    assert_eq!(press.payload, json!({"action":"press"}));
    assert_eq!(next("motion@1").await.unwrap().payload["detected"], false);
}

// The test owns the next read reply. The server records what reached the wire after vault
// injection. No command can pass on its acknowledgement alone: each needs a second GET.
struct DeviceCloud {
    harness: wrath_adapter_sdk::testing::TestHarness,
    member: PrincipalId,
    ticks: wrath_plugin_host::TickHandle,
    reply: tokio::sync::watch::Sender<String>,
    calls: tokio::sync::mpsc::Receiver<(String, Value)>,
    path: &'static str,
    poll: &'static str,
}

impl DeviceCloud {
    async fn start(
        id: &'static str,
        host: &str,
        path: &'static str,
        poll: &'static str,
        discovery: Value,
    ) -> Self {
        use axum::body::Bytes;
        use axum::http::{Method, Uri};
        use wrath_adapter_vault::OAuthCredential;
        use wrath_plugin_host::manifest::OAUTH_ACCESS;

        let production = load_plugin(&example(id), None).unwrap();
        let rules: Vec<_> = production
            .derived
            .capabilities
            .iter()
            .filter_map(|cap| match cap {
                SandboxCapability::Egress(rule) => Some(rule),
                _ => None,
            })
            .collect();
        assert_eq!(
            rules,
            [&EgressRule::HostPattern {
                hosts: vec![host.into()]
            }]
        );
        let (reply, response) = tokio::sync::watch::channel(discovery.to_string());
        let (record, calls) = tokio::sync::mpsc::channel(16);
        let api = move |method: Method, uri: Uri, headers: HeaderMap, bytes: Bytes| {
            let record = record.clone();
            let response = response.clone();
            async move {
                match id {
                    "august-yale" => {
                        assert_eq!(headers["x-august-access-token"], "test-access");
                        assert_eq!(headers["x-august-api-key"], "test-key");
                        assert_eq!(headers["accept-version"], "0.0.1");
                    }
                    "rachio" => assert_eq!(headers["authorization"], "Bearer test-key"),
                    "schlage" => {
                        assert_eq!(headers["x-api-key"], "test-key");
                        assert_eq!(headers["authorization"], "Bearer test-access");
                    }
                    "tesla" => assert_eq!(headers["authorization"], "Bearer test-access"),
                    _ => unreachable!(),
                }
                let body = if bytes.is_empty() {
                    Value::Null
                } else {
                    assert_eq!(headers["content-type"], "application/json");
                    serde_json::from_slice(&bytes).unwrap()
                };
                record
                    .send((format!("{method} {uri}"), body))
                    .await
                    .unwrap();
                match (method, uri.path()) {
                    (Method::GET, "/1/public/person/info") => json!({"id":"account"}).to_string(),
                    (Method::GET, _) => response.borrow().clone(),
                    _ => "{}".into(),
                }
            }
        };
        async fn token(axum::Form(form): axum::Form<HashMap<String, String>>) -> Json<Value> {
            assert_eq!(form["grant_type"], "refresh_token");
            assert_eq!(form["client_id"], "test-client");
            assert_eq!(form["refresh_token"], "test-initial");
            Json(json!({
                "access_token":"test-access", "refresh_token":"test-rotated", "expires_in":3600
            }))
        }
        let router = Router::new()
            .fallback(api)
            .route("/oauth2/v3/token", post(token));
        let origin = format!("http://127.0.0.1:{}", listen(router).await);
        let base = format!("https://{host}");
        let mut edits = vec![(base.as_str(), origin.as_str())];
        if id == "tesla" {
            edits.push(("https://fleet-auth.prd.vn.cloud.tesla.com", &origin));
        }
        let loaded = load_with(id, &edits);
        let derived = &loaded.derived;
        let broker = if let Some(plan) = &derived.http.oauth {
            assert_eq!(plan.token_url, format!("{origin}/oauth2/v3/token"));
            let broker = Arc::new(EgressBroker::with_http_oauth(Arc::new(
                VaultStore::in_memory(),
            )));
            assert_eq!(plan.refresh_token.as_deref(), Some("refresh_token"));
            broker
                .oauth()
                .store_credential(
                    derived.principal(),
                    OAUTH_ACCESS,
                    OAuthCredential {
                        token_url: plan.token_url.clone(),
                        token_auth: plan.token_auth,
                        client_id: "test-client".into(),
                        client_secret: None,
                        pkce_bootstrap: None,
                        refresh_token: Some(SecretValue::from_utf8("test-initial")),
                        access_token: SecretValue::new(Vec::new()),
                        allowed_hosts: vec!["127.0.0.1".into()],
                        expires_at: None,
                        scopes: vec![],
                    },
                )
                .unwrap();
            broker
        } else if id == "rachio" {
            vault_broker(id, &[("api_key", "test-key")])
        } else {
            vault_broker(
                id,
                &[("api_key", "test-key"), ("access_token", "test-access")],
            )
        };
        let transport = HostTransport::http(
            broker.clone(),
            derived.adapter_manifest("0.1.0"),
            derived.egress_options(),
        );
        let (adapter, ticks) = PluginAdapter::new(
            derived.clone(),
            "0.1.0",
            loaded.codec,
            Arc::new(transport),
            Arc::new(MemoryKv::new()),
            vec![],
        )
        .unwrap()
        .with_clock(hub::clock())
        .with_manual_ticks();
        let harness = hub::hub();
        harness
            .register_schema(wrath_adapter_sdk::schemas::contact_schema())
            .unwrap();
        harness
            .register_schema(wrath_adapter_sdk::schemas::valve_schema())
            .unwrap();
        harness.mount_adapter(Arc::new(adapter)).await.unwrap();
        ticks.tick().await;
        if id == "tesla" {
            let stored = broker
                .oauth()
                .load_persisted_bundle(&derived.principal(), OAUTH_ACCESS)
                .unwrap()
                .unwrap();
            assert_eq!(
                stored.refresh_token.as_ref().unwrap().as_str().unwrap(),
                "test-rotated"
            );
        }
        let member = hub::family_member(&harness, &format!("/{id}"));
        Self {
            harness,
            member,
            ticks,
            reply,
            calls,
            path,
            poll,
        }
    }

    fn expect(&mut self, request: &str, body: Value) {
        assert_eq!(self.calls.try_recv().unwrap(), (request.to_owned(), body));
    }

    async fn read(&mut self, reply: Value) {
        self.reply.send_replace(reply.to_string());
        self.ticks.tick().await;
        self.expect(self.poll, Value::Null);
        assert!(self.calls.is_empty());
    }

    async fn fact(&self, schema: &str, expected: Value) {
        let event = self
            .harness
            .next_fact_matching(self.path, hub::schema(schema), WAIT)
            .await
            .unwrap();
        assert_eq!(event.payload, expected);
    }

    async fn command(
        &mut self,
        schema: &str,
        payload: Value,
        request: &str,
        body: Value,
        read_back: Value,
    ) -> Value {
        self.reply.send_replace(read_back.to_string());
        let schema = hub::schema(schema);
        let answer = if schema == hub::schema("switch@1") {
            self.harness
                .request(self.path, schema.clone(), payload)
                .await
                .unwrap()
        } else {
            let pending = self
                .harness
                .assert_ask_required(&self.member, self.path, schema.clone(), payload)
                .await;
            assert!(self.calls.is_empty(), "no write until approved");
            pending.approve().await.unwrap()
        };
        assert_eq!(answer.schema, schema, "{:?}", answer.payload);
        self.expect(request, body);
        self.expect(self.poll, Value::Null);
        assert!(self.calls.is_empty());
        answer.payload
    }

    async fn malformed_poll(&mut self) {
        self.reply.send_replace("{".into());
        self.ticks.tick().await;
        self.expect(self.poll, Value::Null);
        self.ticks.tick().await; // The host backs off for one tick after a parse error.
        self.read(json!({"error":"missing data"})).await;
    }
}

#[tokio::test]
async fn august_yale_reports_doorsense_independently_of_the_bolt() {
    let mut api = DeviceCloud::start(
        "august-yale",
        "api-production.august.com",
        "/august-yale/front",
        "GET /locks/front",
        json!({"front":{"LockName":"Front"}, "../bad":{"LockName":"Invalid"}}),
    )
    .await;
    api.expect("GET /users/locks/mine", Value::Null);
    api.malformed_poll().await;
    api.read(json!({"LockStatus":{"status":"jammed","doorState":"open"}, "battery":0.735}))
        .await;
    api.fact("lock@1", json!({"locked":false, "state":"jammed"}))
        .await;
    api.fact("contact@1", json!({"open":true})).await;
    api.fact("battery@1", json!({"level":74})).await;
    for (locked, state, action) in [(true, "locked", "lock"), (false, "unlocked", "unlock")] {
        let answer = api
            .command(
                "lock@1",
                json!({"locked":locked}),
                &format!("PUT /remoteoperate/front/{action}"),
                Value::Null,
                json!({"LockStatus":{"status":state,"doorState":"closed"}}),
            )
            .await;
        assert_eq!(answer, json!({"locked":locked,"state":state}));
    }
    api.fact("contact@1", json!({"open":false})).await;
}

#[tokio::test]
async fn schlage_updates_only_the_requested_lock() {
    let locks = |state| {
        json!([
            {"deviceId":"other","attributes":{"lockState":1}},
            {"deviceId":"door:a","name":"Door","attributes":{"lockState":state,"batteryLevel":0}}
        ])
    };
    let mut api = DeviceCloud::start(
        "schlage",
        "api.allegion.yonomi.cloud",
        "/schlage/door-a",
        "GET /v1/devices?archetype=lock",
        locks(2),
    )
    .await;
    api.expect(api.poll, Value::Null);
    api.malformed_poll().await;
    api.read(locks(2)).await;
    api.fact("lock@1", json!({"locked":false,"state":"jammed"}))
        .await;
    api.fact("battery@1", json!({"level":0})).await;
    for (locked, value) in [(true, 1), (false, 0)] {
        let answer = api
            .command(
                "lock@1",
                json!({"locked":locked}),
                "PUT /v1/devices/door%3Aa",
                json!({"attributes":{"lockState":value}}),
                locks(value),
            )
            .await;
        assert_eq!(answer["locked"], locked);
    }
}

#[tokio::test]
async fn rachio_shares_the_schedule_and_stops_the_controller() {
    let mut api = DeviceCloud::start(
        "rachio",
        "api.rach.io",
        "/rachio/lawn",
        "GET /1/public/device/garden/current_schedule",
        json!({"id":"account", "devices":[{"id":"garden","on":true,"zones":[
            {"id":"lawn","enabled":true},{"id":"beds","enabled":false}
        ]}]}),
    )
    .await;
    api.expect("GET /1/public/person/info", Value::Null);
    api.expect("GET /1/public/person/account", Value::Null);
    api.malformed_poll().await;
    api.read(json!({})).await;
    api.fact(
        "valve@1",
        json!({
            "active":false, "in_use":false, "on":false, "disabled":false, "valve_type":"irrigation"
        }),
    )
    .await;
    let disabled = api
        .harness
        .next_fact_matching("/rachio/beds", hub::schema("valve@1"), WAIT)
        .await
        .unwrap();
    assert_eq!(disabled.payload["disabled"], true);
    let refused = api
        .harness
        .assert_ask_required(
            &api.member,
            "/rachio/beds",
            hub::schema("valve@1"),
            json!({"active":true}),
        )
        .await
        .approve()
        .await
        .unwrap();
    assert_eq!(refused.payload["code"], "unsupported_capability");
    assert!(api.calls.is_empty());
    for (payload, seconds) in [
        (json!({"active":true}), 600),
        (json!({"active":true,"set_duration":45}), 45),
        (json!({"on":true,"set_duration_secs":3600}), 1800),
    ] {
        let opening = api
            .command(
                "valve@1",
                payload,
                "PUT /1/public/zone/start",
                json!({"id":"lawn","duration":seconds}),
                json!({"deviceId":"garden","zoneId":"lawn"}),
            )
            .await;
        assert_eq!(opening["in_use"], true);
        let closing = api
            .command(
                "valve@1",
                json!({"active":false}),
                "PUT /1/public/device/stop_water",
                json!({"id":"garden"}),
                json!({}),
            )
            .await;
        assert_eq!(closing["active"], false);
    }
}

#[tokio::test]
async fn tesla_uses_fleet_oauth_and_distinguishes_charging_from_door_commands() {
    let poll = concat!(
        "GET /api/1/vehicles/AAAAAAAAAAAAAAAAA/vehicle_data",
        "?endpoints=vehicle_state%3Bcharge_state%3Bclimate_state"
    );
    let mut api = DeviceCloud::start(
        "tesla",
        "fleet-api.prd.na.vn.cloud.tesla.com",
        "/tesla/d-101",
        poll,
        json!({"response":[{"id_s":"101","vin":"AAAAAAAAAAAAAAAAA","display_name":"Vehicle"}]}),
    )
    .await;
    api.expect("GET /api/1/vehicles", Value::Null);
    api.malformed_poll().await;
    let state = |locked, charging| {
        json!({"response":{
            "vehicle_state":{"locked":locked},
            "charge_state":{"charging_state":charging,"battery_level":100},
            "climate_state":{"inside_temp":19.5}
        }})
    };
    api.read(state(false, "Stopped")).await;
    api.fact("lock@1", json!({"locked":false,"state":"unlocked"}))
        .await;
    api.fact("switch@1", json!({"on":false})).await;
    api.fact("battery@1", json!({"level":100})).await;
    api.fact("temperature@1", json!({"celsius":19.5})).await;
    for (schema, key, value, action, after) in [
        (
            "lock@1",
            "locked",
            true,
            "door_lock",
            state(true, "Stopped"),
        ),
        (
            "lock@1",
            "locked",
            false,
            "door_unlock",
            state(false, "Stopped"),
        ),
        (
            "switch@1",
            "on",
            true,
            "charge_start",
            state(false, "Charging"),
        ),
        (
            "switch@1",
            "on",
            false,
            "charge_stop",
            state(false, "Stopped"),
        ),
    ] {
        let request = format!("POST /api/1/vehicles/AAAAAAAAAAAAAAAAA/command/{action}");
        let answer = api
            .command(schema, json!({key:value}), &request, json!({}), after)
            .await;
        assert_eq!(answer[key], value);
    }
}

#[test]
fn incomplete_readings_and_invalid_commands_never_imply_an_action() {
    use wrath_plugin_host::codec::CodecError;

    let ctx = CodecContext {
        now_ms: 0,
        random_seed: 0,
    };
    for (id, dev, reply, name, bad) in [
        (
            "august-yale",
            sample_device("lock", "front", Value::Null),
            json!({"LockStatus":{"status":"unknown","doorState":"ajar"},"battery":-1}),
            "lock",
            json!({"locked":"false"}),
        ),
        (
            "schlage",
            sample_device("lock", "front", Value::Null),
            json!([null, {"deviceId":"front","attributes":{"lockState":3,"batteryLevel":101}}]),
            "lock",
            json!({}),
        ),
        (
            "rachio",
            sample_device(
                "zone",
                "lawn",
                json!({"controller":"garden","enabled":true}),
            ),
            json!({"deviceId":"other","zoneId":"lawn"}),
            "valve",
            json!({"active":true,"set_duration_secs":0}),
        ),
        (
            "tesla",
            sample_device("vehicle", "101", json!({"vin":"AAAAAAAAAAAAAAAAA"})),
            json!({"response":{"charge_state":{"charging_state":"Unknown","battery_level":-1},
                "vehicle_state":{"locked":0},"climate_state":{"inside_temp":null}}}),
            "switch",
            json!({"on":1}),
        ),
    ] {
        let codec = load_plugin(&example(id), None).unwrap().codec;
        assert!(codec.identify(b"null", &ctx).unwrap().is_empty(), "{id}");
        let facts = codec
            .decode_state(&dev, reply.to_string().as_bytes(), &ctx)
            .unwrap();
        assert!(facts.is_empty(), "{id}: {facts:?}");
        let command = Command {
            current: None,
            trait_name: name.into(),
            payload: bad,
        };
        assert!(
            matches!(
                codec.encode_command(&dev, &command, &ctx),
                Err(CodecError::Unsupported)
            ),
            "{id}"
        );
    }
}

#[tokio::test]
async fn bundled_media_server_normalizes_players_and_posts_checked_commands() {
    let source = script_source("media")
        + r#"
        let volume = 35;
        ctx.http.fetch = async r => {
            const row = () => ({id:"tv.1",dialect:"tv",volume,mute:true,power:"paused"});
            if (r.path === "/api/players") return {ok:true,json:()=>[row(), {id:".."}]};
            if (r.path !== "/api/players/tv.1/command" || r.method !== "POST" ||
                r.body.action !== "set_volume" || r.body.volume !== 0.48) throw Error("unexpected write");
            volume = 48;
            return {ok:true,json:row};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("media", &[]),
        json!({"host":"127.0.0.1","path":"/api"}),
    )
    .await;
    let path = "/media/players/tv.1";
    assert_eq!(
        first_fact(&hub, path, "media_player@1").await,
        json!({"state":"paused","volume":0.35,"muted":true})
    );
    assert_eq!(
        first_fact(&hub, "/media/status", "media.status@1").await["skipped_players"],
        1
    );
    let reply = hub
        .request(
            path,
            hub::schema("media_player@1"),
            json!({"action":"set_volume","volume":0.48}),
        )
        .await
        .unwrap();
    assert_eq!(reply.payload["volume"], 0.48);
    hub.shutdown();
}

#[tokio::test]
async fn bundled_media_command_reply_keeps_the_dialect_mounted_with_the_player() {
    // The command reply omits the dialect. The decoder must take it from the
    // device data the command carries, or a TV volume of 48 is not scaled to 0.48.
    let source = script_source("media")
        + r#"
        let volume = 35;
        ctx.http.fetch = async r => {
            if (r.path === "/api/players") return {ok:true,json:()=>[{id:"tv.1",dialect:"tv",volume,mute:false,power:"paused"}]};
            if (r.path !== "/api/players/tv.1/command" || r.method !== "POST") throw Error("unexpected write");
            volume = 48;
            return {ok:true,json:()=>({id:"tv.1",volume,mute:false,power:"paused"})};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("media", &[]),
        json!({"host":"127.0.0.1","path":"/api"}),
    )
    .await;
    let path = "/media/players/tv.1";
    assert_eq!(
        first_fact(&hub, path, "media_player@1").await["volume"],
        0.35
    );
    let reply = hub
        .request(
            path,
            hub::schema("media_player@1"),
            json!({"action":"set_volume","volume":0.48}),
        )
        .await
        .unwrap();
    assert_eq!(reply.payload["volume"], 0.48);
    hub.shutdown();
}

#[tokio::test]
async fn authoritative_cloud_discovery_unmounts_a_removed_device_only_after_a_full_inventory() {
    hub::run_script("lanHttp:{}", r#"
        let time = 0, calls = 0, mode = "both";
        const removed = [];
        const runPolls = wrath.definePollingIntegration({
            authoritative: true,
            discover: async () => {
                if (mode === "fail") throw Error("transient");
                const all = [{id:"a", profile:"lamp"}, {id:"b", profile:"lamp"}];
                return mode === "both" ? all : all.slice(0, 1);
            },
            poll: async () => true,
            decode: () => ({switch:{on:true}}),
        });
        const bus = {
            ...ctx.bus,
            unmount: async id => { await ctx.bus.unmount(id); removed.push(id); },
            nextCommand: async () => {
                calls++;
                // A failed rediscovery keeps every device mounted.
                if (calls === 1) { mode = "fail"; time += 300000; return null; }
                // A complete inventory without "b" removes only "b".
                if (calls === 2) { check(removed.length === 0); mode = "one"; time += 300000; return null; }
                throw Error("finished");
            },
        };
        try {
            await runPolls({...ctx, cloud: {}, bus, clock: {now: () => time}});
        } catch (failure) { check(failure.message === "finished"); }
        check(removed.length === 1 && removed[0] === "b");
    "#, Arc::default()).await;
}

#[tokio::test]
async fn govee_cloud_rediscovers_hourly_and_keeps_devices_on_a_failed_inventory() {
    // Each idle wait jumps an hour: a failed reply, a malformed reply, then an
    // inventory where lamp-b was replaced by lamp-c. Only the last may unmount.
    let source = script_source("govee-cloud")
        + r#"
        let skew = 0, calls = 0, mode = "ab";
        const removed = [];
        const now = ctx.clock.now;
        ctx.clock.now = () => now() + skew;
        const device = id => ({ device: id, sku: "H1", deviceName: id,
            capabilities: [{ instance: "powerSwitch" }] });
        const lists = {
            ab: { code: 200, data: [device("lamp-a"), device("lamp-b")] },
            ac: { code: 200, data: [device("lamp-a"), device("lamp-c")] },
            malformed: { code: 200, data: { devices: [] } },
        };
        ctx.http.fetch = async r => {
            if (r.path === "/router/api/v1/user/devices") {
                if (mode === "fail") return { ok: false, status: 503, json: () => ({}) };
                return { ok: true, status: 200, json: () => lists[mode] };
            }
            if (r.path === "/router/api/v1/device/state") return { ok: true, status: 200, json: () =>
                ({ payload: { capabilities: [{ instance: "powerSwitch", state: { value: 0 } }] } }) };
            throw Error("unexpected API request");
        };
        const unmount = ctx.bus.unmount;
        ctx.bus.unmount = async id => { removed.push(id); return unmount(id); };
        const nextCommand = ctx.bus.nextCommand;
        ctx.bus.nextCommand = async (ms, events) => {
            calls++;
            if (calls <= 3) {
                if (removed.length) throw Error("unmounted before a full inventory");
                mode = ["fail", "malformed", "ac"][calls - 1];
                skew += 3600000;
                return null;
            }
            if (calls === 4) {
                if (removed.join() !== "lamp-b") throw Error("expected only lamp-b removed");
                await ctx.bus.emit("lamp-a", "switch", { on: true });
            }
            return nextCommand(ms, events);
        };
    "#;
    let hub = mount_script(&source, vault_broker("govee-cloud", &[]), json!({})).await;
    for device in ["lamp-a", "lamp-b", "lamp-c"] {
        first_fact(&hub, &format!("/govee-cloud/{device}"), "name@1").await;
    }
    // The script reports on only after its checks passed.
    loop {
        let fact = hub
            .next_fact_matching("/govee-cloud/lamp-a", hub::schema("switch@1"), WAIT)
            .await
            .expect("rediscovery checks passed");
        if fact.payload == json!({"on":true}) {
            break;
        }
    }
    hub.shutdown();
}

#[test]
fn cloud_account_integrations_unmount_devices_removed_from_the_account() {
    // Each lists the whole account in one discovery and throws on a partial or
    // malformed inventory, so the kit may drop what the account no longer has.
    for id in ["august-yale", "came-connect", "ecobee", "rachio", "ring", "schlage", "tesla"] {
        assert!(script_source(id).contains("authoritative: true"), "{id}");
    }
}

#[tokio::test]
async fn bundled_calendar_unfolds_text_and_keeps_nested_alarms_out() {
    let source = script_source("calendar")
        + r#"
        ctx.http.fetch = async r => {
            if (r.path !== "/feed.ics" || r.headers.Accept !== "text/calendar") throw Error("bad request");
            return { ok:true, text:'BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:holiday\r\nDTSTART;VALUE=DATE:20261225\r\nSUMMARY:One\\, tw\r\n o\r\nBEGIN:VALARM\r\nDESCRIPTION:alarm\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n' };
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("calendar", &[]),
        json!({"host":"127.0.0.1","feed_path":"/feed.ics"}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/calendar/events/holiday", "calendar.event@1").await,
        json!({"uid":"holiday","summary":"One, two","start":"2026-12-25","all_day":true})
    );
    assert_eq!(
        first_fact(&hub, "/calendar/feed", "calendar.feed@1").await["events"],
        1
    );
    hub.shutdown();
}

#[tokio::test]
async fn calendar_fingerprints_unsafe_ids_and_keeps_the_first_duplicate() {
    let source = script_source("calendar")
        + r#"
        const event = summary => "BEGIN:VEVENT\r\nUID:party@example.org\r\nSUMMARY:" + summary +
            "\r\nDTSTART;TZID=\"America/New_York\":20261225T000000\r\nEND:VEVENT\r\n";
        ctx.http.fetch = async () => ({ok:true, text:
            "BEGIN:VCALENDAR\r\n" + event("First") + event("Second") + "END:VCALENDAR\r\n"});
    "#;
    let hub = mount_script(
        &source,
        vault_broker("calendar", &[]),
        json!({"host":"127.0.0.1","feed_path":"/events.ics"}),
    )
    .await;
    let event = first_fact(
        &hub,
        "/calendar/events/partyexample.org-89a1f6286af77561",
        "calendar.event@1",
    )
    .await;
    assert_eq!(event["summary"], "First");
    assert_eq!(event["start_tzid"], "America/New_York");
    assert_eq!(
        first_fact(&hub, "/calendar/feed", "calendar.feed@1").await["events"],
        1
    );
    hub.shutdown();
}

#[tokio::test]
async fn calendar_recovers_after_failed_emit_without_wedging_unmounted_events() {
    let source = script_source("calendar")
        + r#"
        const feeds = [
            "BEGIN:VCALENDAR\r\n" +
                "BEGIN:VEVENT\r\nUID:alpha\r\nSUMMARY:Alpha\r\nEND:VEVENT\r\n" +
                "BEGIN:VEVENT\r\nUID:beta\r\nSUMMARY:Beta\r\nEND:VEVENT\r\n" +
                "END:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
        ];
        let poll = 0;
        let failAlpha = true;
        ctx.http.fetch = async () => ({ ok: true, text: feeds[Math.min(poll++, feeds.length - 1)] });
        const realEmit = ctx.bus.emit;
        ctx.bus.emit = async (id, name, payload) => {
            if (id === "events/beta") throw Error("unmounted event beta must not be emitted");
            if (id === "events/alpha" && name === "calendar.event" && failAlpha) {
                failAlpha = false;
                throw Error("injected emit failure");
            }
            return realEmit(id, name, payload);
        };
        const realUnmount = ctx.bus.unmount;
        ctx.bus.unmount = async id => {
            if (id === "events/beta") throw Error("unmounted event beta must not be unmounted");
            return realUnmount(id);
        };
        const realSleep = ctx.clock.sleep;
        let sleeps = 0;
        ctx.clock.sleep = async ms => {
            if (sleeps++ === 0) return;
            return realSleep(ms);
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("calendar", &[]),
        json!({"host":"127.0.0.1","feed_path":"/feed.ics"}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/calendar/feed", "availability@1").await,
        json!({"status":"down"})
    );
    assert_eq!(
        first_fact(&hub, "/calendar/events/alpha", "calendar.event@1").await,
        json!({"status":"removed"})
    );
    assert_eq!(
        first_fact(&hub, "/calendar/feed", "availability@1").await,
        json!({"status":"up"})
    );
    let first_feed = first_fact(&hub, "/calendar/feed", "calendar.feed@1").await;
    assert_eq!(first_feed["events"], 2);
    let second_feed = first_fact(&hub, "/calendar/feed", "calendar.feed@1").await;
    assert_eq!(second_feed["status"], "ok");
    assert_eq!(second_feed["events"], 0);
    assert_eq!(second_feed["tracked_keys"], 0);
    assert_eq!(second_feed["read_complete"], true);
    hub.shutdown();
}

#[tokio::test]
async fn calendar_skips_oversized_utf8_event_without_poisoning_feed() {
    let source = script_source("calendar")
        + r#"
        const big = "\uD83D\uDE00".repeat(1024);
        const feeds = [
            "BEGIN:VCALENDAR\r\n" +
                "BEGIN:VEVENT\r\nUID:huge\r\n" +
                "DTSTART;TZID=" + big + ":20261225T000000\r\n" +
                "SUMMARY:" + big + "\r\n" +
                "LOCATION:" + big + "\r\n" +
                "DESCRIPTION:" + big + "\r\n" +
                "STATUS:" + big + "\r\n" +
                "END:VEVENT\r\n" +
                "BEGIN:VEVENT\r\nUID:keep\r\nSUMMARY:Normal\r\nEND:VEVENT\r\n" +
                "END:VCALENDAR\r\n",
            "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n",
        ];
        let poll = 0;
        ctx.http.fetch = async () => ({ ok: true, text: feeds[Math.min(poll++, feeds.length - 1)] });
        const realMount = ctx.bus.mount;
        ctx.bus.mount = async record => {
            if (record.id === "events/huge") throw Error("oversized event must not be mounted");
            return realMount(record);
        };
        const realSleep = ctx.clock.sleep;
        let sleeps = 0;
        ctx.clock.sleep = async ms => {
            if (sleeps++ === 0) return;
            return realSleep(ms);
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("calendar", &[]),
        json!({"host":"127.0.0.1","feed_path":"/feed.ics"}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/calendar/events/keep", "calendar.event@1").await,
        json!({"uid":"keep","summary":"Normal"})
    );
    let first_feed = first_fact(&hub, "/calendar/feed", "calendar.feed@1").await;
    assert_eq!(first_feed["status"], "overflow");
    assert_eq!(first_feed["events"], 1);
    assert_eq!(first_feed["skipped_events"], 1);
    assert_eq!(first_feed["tracked_keys"], 1);
    assert_eq!(first_feed["lifetime_keys"], 1);
    assert_eq!(first_feed["read_complete"], false);
    assert_eq!(
        first_fact(&hub, "/calendar/feed", "availability@1").await,
        json!({"status":"up"})
    );
    assert_eq!(
        first_fact(&hub, "/calendar/events/keep", "calendar.event@1").await,
        json!({"status":"removed"})
    );
    let second_feed = first_fact(&hub, "/calendar/feed", "calendar.feed@1").await;
    assert_eq!(second_feed["status"], "ok");
    assert_eq!(second_feed["events"], 0);
    assert_eq!(second_feed["skipped_events"], 0);
    assert_eq!(second_feed["tracked_keys"], 0);
    assert_eq!(second_feed["lifetime_keys"], 1);
    assert_eq!(second_feed["read_complete"], true);
    hub.shutdown();
}

#[tokio::test]
async fn calendar_store_preserves_lifetime_budget_and_rejects_illegal_transitions() {
    let source = script_source("calendar")
        + r#"
        const check = (cond, msg) => { if (!cond) throw Error(msg); };
        const expectThrow = (fn, msg, needle) => {
            let caught = null;
            try { fn(); } catch (err) { caught = err; }
            check(caught !== null, msg);
            if (needle !== undefined) {
                const detail = caught && caught.message ? caught.message : String(caught);
                check(detail.includes(needle), msg + ": unexpected error: " + detail);
            }
        };
        const mapOf = ids => {
            const m = new Map();
            for (const id of ids) m.set(id, { uid: id, summary: id });
            return m;
        };

        const store = createCalendarStore({ maxPerPoll: 4, maxMounted: 2, maxKnown: 4, maxPayloadBytes: 128 });
        check(store.mounted === undefined && store.known === undefined, "state must stay private");
        check(Object.isFrozen(store) && Object.isFrozen(store.view()), "store and view must be frozen");

        const p1 = store.step({ kind: "feed_parsed", events: mapOf(["events/a", "events/b"]), skipped: 0 });
        check(store.view().trackedKeys === 0 && store.view().lifetimeKeys === 2, "must not mark mounted before mount_ok");
        for (const eff of p1) {
            if (eff.kind === "publish_event") {
                check(eff.needsMount === true, "new event must request mount");
                store.step({ kind: "mount_ok", id: eff.id });
                store.step({ kind: "emit_event_ok", id: eff.id, payload: eff.payload });
            }
        }
        check(store.view().trackedKeys === 2 && store.view().lifetimeKeys === 2, "expected 2 mounted after confirm");

        // Truncated poll while mounted is full: rejected events must not consume lifetime budget.
        const p2 = store.step({ kind: "feed_parsed", events: mapOf(["events/c", "events/d"]), skipped: 1 });
        check(store.view().trackedKeys === 2 && store.view().lifetimeKeys === 2, "rejected events leaked lifetime budget");
        check(p2.filter(e => e.kind === "remove_event" || e.kind === "publish_event").length === 0, "no mount or removal on full truncated poll");
        const p2Feed = p2.find(e => e.kind === "emit_feed").summary;
        check(p2Feed.status === "overflow" && p2Feed.events === 0 && p2Feed.skipped_events === 2, "unexpected p2 summary");
        check(p2Feed.budget_exhausted === false && p2Feed.read_complete === false, "unexpected p2 flags");

        // Complete poll rotates the full mounted set using the remaining 2 lifetime slots.
        const p3 = store.step({ kind: "feed_parsed", events: mapOf(["events/e", "events/f"]), skipped: 0 });
        const kinds = p3.map(e => e.kind).join(",");
        check(kinds === "remove_event,remove_event,emit_feed,publish_event,publish_event,emit_availability", "unexpected effect order: " + kinds);
        for (const eff of p3) {
            if (eff.kind === "remove_event") store.step({ kind: "unmount_ok", id: eff.id });
            if (eff.kind === "publish_event") {
                store.step({ kind: "mount_ok", id: eff.id });
                store.step({ kind: "emit_event_ok", id: eff.id, payload: eff.payload });
            }
        }
        const p3Feed = p3.find(e => e.kind === "emit_feed").summary;
        check(store.view().trackedKeys === 2 && store.view().lifetimeKeys === 4, "expected rotation to 2 mounted, 4 known");
        check(p3Feed.status === "ok" && p3Feed.budget_exhausted === true && p3Feed.read_complete === true, "unexpected p3 summary");

        // Unchanged events are skipped until feed_failed clears sentPayload while keeping mounts.
        const p4 = store.step({ kind: "feed_parsed", events: mapOf(["events/e", "events/f"]), skipped: 0 });
        check(p4.filter(e => e.kind === "publish_event").length === 0, "unchanged events must not republish");
        const failed = store.step({ kind: "feed_failed" });
        check(failed.length === 1 && failed[0].kind === "emit_availability" && failed[0].status === "down", "feed_failed must emit down");
        check(store.view().trackedKeys === 2, "feed_failed must preserve mounted membership");
        const p5 = store.step({ kind: "feed_parsed", events: mapOf(["events/e", "events/f"]), skipped: 0 });
        const repub = p5.filter(e => e.kind === "publish_event");
        check(repub.length === 2 && repub.every(e => e.needsMount === false), "republish after failure must not remount");

        // Illegal transitions throw.
        expectThrow(() => store.step({ kind: "emit_event_ok", id: "events/missing", payload: "{}" }), "emit_event_ok on unmounted", "unmounted");
        expectThrow(() => store.step({ kind: "unmount_ok", id: "events/missing" }), "unmount_ok on unmounted", "unmounted");
        expectThrow(() => store.step({ kind: "mount_ok", id: "events/e" }), "duplicate mount_ok", "already mounted");
        expectThrow(() => store.step({ kind: "mount_ok", id: "events/a" }), "mount_ok past maxMounted", "limit exceeded");
        expectThrow(() => store.step({ kind: "mount_ok", id: "events/extra" }), "mount_ok on unadmitted id while full", "unadmitted");
        expectThrow(() => store.step({ kind: "unknown" }), "unknown event kind", "unexpected event");

        // Invalid confirmations are rejected with spare capacity and leave state unchanged.
        const limits = Object.freeze({ maxPerPoll: 4, maxMounted: 2, maxKnown: 4, maxPayloadBytes: 128 });
        const spare = createCalendarStore(limits);
        expectThrow(() => spare.step({ kind: "mount_ok", id: "events/ghost" }), "fresh store mount_ok on unadmitted id", "unadmitted");
        expectThrow(() => spare.step({ kind: "mount_ok" }), "fresh store mount_ok with missing id", "unadmitted");
        expectThrow(() => spare.step({ kind: "mount_ok", id: 123 }), "fresh store mount_ok with non-string id", "unadmitted");
        check(spare.view().trackedKeys === 0 && spare.view().lifetimeKeys === 0, "rejected mount_ok mutated fresh store");

        const sp1 = spare.step({ kind: "feed_parsed", events: mapOf(["events/x"]), skipped: 0 });
        const xPayload = sp1.find(e => e.kind === "publish_event").payload;
        spare.step({ kind: "mount_ok", id: "events/x" });
        expectThrow(() => spare.step({ kind: "mount_ok", id: "events/ghost" }), "spare store mount_ok on unadmitted id", "unadmitted");
        check(spare.view().trackedKeys === 1 && spare.view().lifetimeKeys === 1, "rejected mount_ok mutated spare store");

        expectThrow(() => spare.step({ kind: "emit_event_ok", id: "events/x" }), "emit_event_ok missing payload", "string payload");
        for (const bad of [undefined, null, 42, {}, [], true]) {
            expectThrow(() => spare.step({ kind: "emit_event_ok", id: "events/x", payload: bad }), "emit_event_ok non-string payload", "string payload");
        }
        check(spare.view().trackedKeys === 1 && spare.view().lifetimeKeys === 1, "rejected emit_event_ok changed counts");
        const sp2 = spare.step({ kind: "feed_parsed", events: mapOf(["events/x"]), skipped: 0 });
        const sp2Pub = sp2.filter(e => e.kind === "publish_event");
        check(sp2Pub.length === 1 && sp2Pub[0].needsMount === false, "rejected emit_event_ok must leave event unsent");

        spare.step({ kind: "emit_event_ok", id: "events/x", payload: xPayload });
        expectThrow(() => spare.step({ kind: "emit_event_ok", id: "events/x" }), "emit_event_ok missing payload after emit", "string payload");
        for (const bad of [undefined, null, 42, {}, [], true]) {
            expectThrow(() => spare.step({ kind: "emit_event_ok", id: "events/x", payload: bad }), "emit_event_ok non-string payload after emit", "string payload");
        }
        const sp3 = spare.step({ kind: "feed_parsed", events: mapOf(["events/x"]), skipped: 0 });
        check(sp3.filter(e => e.kind === "publish_event").length === 0, "rejected emit_event_ok must not overwrite sentPayload");

        // Pure reducer returns (state, effects) without mutating prior states.
        const s0 = initialCalendarState();
        const r1 = stepCalendar(s0, { kind: "feed_parsed", events: mapOf(["events/p"]), skipped: 0 }, limits);
        check(Object.isFrozen(r1) && Object.isFrozen(r1.state) && Object.isFrozen(r1.effects), "reducer output must be frozen");
        check(s0.mounted.size === 0 && s0.known.size === 0, "feed_parsed mutated input state");
        check(r1.state.mounted.size === 0 && r1.state.known.size === 1 && r1.state.known.has("events/p"), "feed_parsed next state");
        const pPayload = r1.effects.find(e => e.kind === "publish_event").payload;

        const r1Again = stepCalendar(s0, { kind: "feed_parsed", events: mapOf(["events/p"]), skipped: 0 }, limits);
        check(JSON.stringify(r1Again.effects) === JSON.stringify(r1.effects), "stepCalendar must be deterministic");

        const r2 = stepCalendar(r1.state, { kind: "mount_ok", id: "events/p" }, limits);
        check(r1.state.mounted.size === 0, "mount_ok mutated input state");
        check(r2.state.mounted.size === 1 && r2.state.mounted.get("events/p").sentPayload === null && r2.effects.length === 0, "mount_ok next state");
        expectThrow(() => stepCalendar(r2.state, { kind: "emit_event_ok", id: "events/p", payload: null }, limits), "pure emit_event_ok rejects null", "string payload");
        check(r2.state.mounted.get("events/p").sentPayload === null, "rejected pure emit_event_ok mutated state");

        const r3 = stepCalendar(r2.state, { kind: "emit_event_ok", id: "events/p", payload: pPayload }, limits);
        check(r2.state.mounted.get("events/p").sentPayload === null, "emit_event_ok mutated input state");
        check(r3.state.mounted.get("events/p").sentPayload === pPayload && r3.effects.length === 0, "emit_event_ok next state");

        const r4 = stepCalendar(r3.state, { kind: "feed_failed" }, limits);
        check(r3.state.mounted.get("events/p").sentPayload === pPayload, "feed_failed mutated input state");
        check(r4.state.mounted.get("events/p").sentPayload === null, "feed_failed must clear sentPayload in next state");
        check(r4.effects.length === 1 && r4.effects[0].kind === "emit_availability" && r4.effects[0].status === "down", "feed_failed effects");

        const r5 = stepCalendar(r4.state, { kind: "unmount_ok", id: "events/p" }, limits);
        check(r4.state.mounted.size === 1 && r4.state.mounted.has("events/p"), "unmount_ok mutated input state");
        check(r5.state.mounted.size === 0 && r5.state.known.has("events/p") && r5.effects.length === 0, "unmount_ok next state");

        const defaults = createCalendarStore().step({ kind: "feed_parsed", events: new Map(), skipped: 0 });
        check(defaults.find(e => e.kind === "emit_feed").summary.lifetime_budget === 16384, "default lifetime budget");

        ctx.http.fetch = async () => ({ ok: true, text: "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n" });
    "#;
    let hub = mount_script(
        &source,
        vault_broker("calendar", &[]),
        json!({"host":"127.0.0.1","feed_path":"/feed.ics"}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/calendar/feed", "availability@1").await,
        json!({"status":"up"})
    );
    hub.shutdown();
}

#[tokio::test]
async fn declared_media_players_stay_mounted_when_the_first_snapshot_fails() {
    let source = script_source("media")
        + r#"
        ctx.http.fetch = async () => ({ok:false,status:503});
    "#;
    let hub = mount_script(
        &source,
        vault_broker("media", &[]),
        json!({"host":"127.0.0.1","initial_players":"TV.1, speakers"}),
    )
    .await;
    for id in ["TV.1", "speakers"] {
        let path = format!("/media/players/{id}");
        assert_eq!(
            first_fact(&hub, &path, "availability@1").await["status"],
            "down"
        );
    }
    assert_eq!(
        first_fact(&hub, "/media/status", "media.status@1").await["lifetime_players"],
        2
    );
    hub.shutdown();
}

#[tokio::test]
async fn wiz_bounds_light_readings_and_confirms_the_wire_level() {
    let source = script_source("wiz")
        + r#"
        let state = true, dimming = 150, pending;
        ctx.udp.broadcast = async () => { pending = { result: { mac: "abc", moduleName: "RGB" } }; };
        ctx.udp.send = async ({ bytes }) => {
            const cmd = JSON.parse(bytes);
            if (cmd.method === "setPilot") {
                state = cmd.params.state;
                if (state) dimming = cmd.params.dimming;
                else if ("dimming" in cmd.params) throw Error("expected off");
            } else if (cmd.method === "getPilot") {
                pending = { method:"getPilot", result:{ state, dimming, temp:25000, r:500, g:-1, b:0 } };
            }
        };
        ctx.udp.recv = async () => {
            if (!pending) throw Error("timeout");
            const bytes = new TextEncoder().encode(JSON.stringify(pending));
            pending = null;
            return { host:"127.0.0.1", bytes };
        };
    "#;
    let hub = mount_script(&source, vault_broker("wiz", &[]), json!({})).await;
    let path = "/wiz/light-abc";
    assert_eq!(first_fact(&hub, path, "switch@1").await["on"], true);
    assert_eq!(first_fact(&hub, path, "brightness@1").await["level"], 1);
    assert_eq!(
        first_fact(&hub, path, "color_temp@1").await["kelvin"],
        20000
    );
    assert_eq!(
        first_fact(&hub, path, "color@1").await,
        json!({"hue":0,"saturation":1})
    );
    for (level, expected) in [(0.01, json!(0.1)), (0.0, json!(0))] {
        let reply = hub
            .request(path, hub::schema("brightness@1"), json!({"level":level}))
            .await
            .unwrap();
        assert_eq!(reply.payload, json!({"level":expected}));
    }
    assert_eq!(first_fact(&hub, path, "switch@1").await["on"], false);
    hub.shutdown();
}

#[tokio::test]
async fn shelly_skips_invalid_components_without_losing_valid_measurements() {
    let hub = mock_api("shelly", &[("GET /rpc/Shelly.GetStatus", json!({
        "sys":{"mac":"abc"}, "light:0":{"output":1, "brightness":130, "apower":"err", "aenergy":{"total":4200}},
        "cover:1":{"state":"stopped","current_pos":-1,"apower":1,"aenergy":{"total":-100}},
        "cover:2":{"state":false,"current_pos":45},
    }))], json!({"devices":[{"host":"127.0.0.1","name":"Lights"}]})).await;
    assert_eq!(
        first_fact(&hub, "/shelly/abc-light0", "brightness@1").await["level"],
        1
    );
    assert_eq!(
        first_fact(&hub, "/shelly/abc-light0", "energy@1").await["kwh"],
        4.2
    );
    assert_eq!(
        first_fact(&hub, "/shelly/abc-cover1", "cover@1").await,
        json!({"state":"stopped"})
    );
    assert_eq!(
        first_fact(&hub, "/shelly/abc-cover2", "cover@1").await,
        json!({"position":0.45})
    );
    hub.shutdown();
}

#[tokio::test]
async fn govee_probes_the_sighted_host_without_broadcast_and_bounds_each_reading() {
    let source = script_source("govee")
        + r#"
        let pending, seen = false, on = 0;
        const next = ctx.bus.nextCommand;
        ctx.bus.nextCommand = async wait => {
            if (seen) return next(wait);
            seen = true;
            return {schema:"discovery.found@1", payload:{fingerprint:"device",addresses:["::1","127.0.0.1"]}};
        };
        ctx.udp.broadcast = async () => { throw Error("blocked"); };
        ctx.udp.send = async ({host, bytes}) => {
            if (host !== "127.0.0.1") throw Error("wrong target");
            const {cmd,data} = JSON.parse(bytes).msg;
            if (cmd === "turn") { on = data.value; return; }
            pending = {msg:{cmd,data:cmd === "scan" ? {device:"abc",sku:"lamp"} :
                {onOff:on, brightness:150, colorTemInKelvin:on ? 24000 : 0, color:{r:-1,g:300,b:0}}}};
        };
        ctx.udp.recv = async () => {
            if (!pending) throw Error("timeout");
            const bytes = new TextEncoder().encode(JSON.stringify(pending));
            pending = null;
            return {host:"127.0.0.1", bytes};
        };
    "#;
    let hub = mount_script(&source, vault_broker("govee", &[]), json!({})).await;
    let path = "/govee/lamp-abc";
    assert_eq!(first_fact(&hub, path, "brightness@1").await["level"], 1);
    assert_eq!(
        first_fact(&hub, path, "color@1").await,
        json!({"hue":120,"saturation":1})
    );
    let answer = hub
        .request(path, hub::schema("switch@1"), json!({"on":true}))
        .await
        .unwrap();
    assert_eq!(answer.payload["on"], true);
    assert_eq!(
        first_fact(&hub, path, "color_temp@1").await["kelvin"],
        20000
    );
    hub.shutdown();
}

#[tokio::test]
async fn govee_cloud_mounts_tunable_white_without_rgb() {
    let hub = mock_api("govee-cloud", &[
        ("GET /router/api/v1/user/devices", json!({"data":[{"device":"lamp","sku":"light",
            "capabilities":[{"instance":"brightness"},{"instance":"colorTemperatureK"}]}]})),
        ("POST /router/api/v1/device/state", json!({"payload":{"capabilities":[
            {"instance":"brightness","state":{"value":50}},{"instance":"colorTemperatureK","state":{"value":3000}}]}})),
    ], json!({})).await;
    assert_eq!(
        first_fact(&hub, "/govee-cloud/lamp", "color_temp@1").await["kelvin"],
        3000
    );
    hub.shutdown();
}

#[tokio::test]
async fn notification_paths_are_stable_and_keep_the_display_name() {
    let long = "a".repeat(200);
    let names = [format!("{long} !"), format!("{long} ?")];
    let mut paths = Vec::new();
    for order in [[0, 1], [1, 0]] {
        let source = script_source("notify")
            + r#"
            const mount = ctx.bus.mount;
            ctx.bus.mount = async record => {
                if (record.name === "bad") throw Error("failed mount");
                return mount(record);
            };
        "#;
        let hub = mount_script(
            &source,
            vault_broker("notify", &[]),
            json!({"channels":[
                {"name":"bad","kind":"mock"},
                {"name":names[order[0]],"kind":"mock"}, {"name":names[order[1]],"kind":"mock"}
            ]}),
        )
        .await;
        for index in order {
            let fact = hub
                .next_fact_matching("/notify/channels/**", hub::schema("name@1"), WAIT)
                .await
                .unwrap();
            assert_eq!(fact.payload["name"], names[index]);
            let path = fact.path.as_str();
            assert!(path.rsplit('/').next().unwrap().len() <= 64);
            paths.push(path.to_owned());
        }
        hub.shutdown();
    }
    assert_ne!(paths[0], paths[1]);
    assert_eq!(paths[0], paths[3]);
    assert_eq!(paths[1], paths[2]);
}

#[tokio::test]
async fn tv_media_commands_require_matching_readback_on_both_protocols() {
    let source = script_source("tv")
        + r#"
        let volume = 24, mute = false, title = "One", state = "playing", inputId = "";
        const remote = ["Play", "Pause", "Stop", "Next", "Prev"];
        ctx.http.fetch = async r => {
            const text = value => ({ok:true,text:value});
            const reply = value => ({ok:true,json:()=>({result:[value]})});
            switch (r.path) {
                case "/query/device-info": return text("<device-info><power-mode>PowerOn</power-mode></device-info>");
                case "/query/apps": return text("");
                case "/query/active-app": return text('<app id="'+inputId+'">Source</app>');
                case "/launch/tvinput.hdmi1": inputId = "tvinput.hdmi1"; break;
                case "/query/audio-device": return text("<volume>"+volume+"</volume><mute>"+mute+"</mute>");
                case "/query/media-player":
                    return text('<player state="'+(state==="playing"?"play":state==="paused"?"pause":"stop")+'"><title>'+title+'</title></player>');
                case "/keypress/VolumeUp": volume++; break;
                case "/keypress/VolumeDown": volume--; break;
                case "/keypress/VolumeMute": mute = !mute; break;
                case "/keypress/Back": state = "idle"; break;
                case "/keypress/Play": state = state === "playing" ? "paused" : "playing"; break;
                case "/keypress/Fwd": title = "Two"; break;
                case "/keypress/Rev": title = "One"; break;
                case "/sony/IRCC": {
                    const n = remote.findIndex((_, i) => r.body.includes("<IRCCCode>AAA"+i+"</IRCCCode>"));
                    if (n < 0 || !r.headers.SOAPAction) throw Error("invalid code");
                    if (n < 3) state = ["playing","paused","idle"][n];
                    else title = n === 3 ? "Two" : "One";
                    break;
                }
                default:
                    switch (r.body.method) {
                        case "getPowerStatus": return reply({status:"active"});
                        case "getRemoteControllerInfo": return {ok:true,json:()=>({result:[{},remote.map((name,i)=>({name,value:"AAA"+i}))]})};
                        case "getVolumeInformation": return reply([{target:"speaker",volume,mute}]);
                        case "setAudioVolume": volume = Number(r.body.params[0].volume); return reply({});
                        case "setAudioMute": mute = r.body.params[0].status; return reply({});
                        case "getPlayingContentInfo": return reply({title,state,uri:inputId});
                        case "setPlayContent": inputId = r.body.params[0].uri; return reply({});
                        case "getContentList": return reply([]);
                        default: throw Error("unexpected request");
                    }
            }
            if (r.method !== "POST") throw Error("expected POST");
            return text("");
        };
    "#;
    for brand in ["roku", "bravia"] {
        let hub = mount_script(
            &source,
            vault_broker("tv", &[]),
            json!({"devices":[{"name":"Screen","host":"127.0.0.1","brand":brand}]}),
        )
        .await;
        let path = "/tv/tvs/screen";
        assert_eq!(
            first_fact(&hub, path, "media_player@1").await["volume"],
            0.24
        );
        for payload in [
            json!({"action":"set_volume","volume":0.58}),
            json!({"action":"select_source","source":if brand == "roku" { "tvinput.hdmi1" } else { "extInput:hdmi?port=1" }}),
            json!({"action":"set_volume","volume":0.24}),
            json!({"action":"mute"}),
            json!({"action":"mute"}),
            json!({"action":"unmute"}),
            json!({"action":"next"}),
            json!({"action":"previous"}),
            json!({"action":"pause"}),
            json!({"action":"play"}),
            json!({"action":"stop"}),
        ] {
            let reply = hub
                .request(path, hub::schema("media_player@1"), payload.clone())
                .await
                .unwrap();
            assert_eq!(
                reply.schema,
                hub::schema("media_player@1"),
                "{brand} {payload}: {}",
                reply.payload
            );
        }
        hub.shutdown();
    }
}

#[tokio::test]
async fn bundled_tv_encodes_roku_keypress_and_reports_the_new_app() {
    let source = script_source("tv")
        + r#"
        let app = "Home";
        ctx.http.fetch = async r => {
            if (r.path === "/launch/42" && r.method === "POST") app = "Films";
            const text = {
                "/query/device-info":"<device-info><power-mode>PowerOn</power-mode></device-info>",
                "/query/apps":'<apps><app id="tvinput.hdmi1">HDMI</app></apps>',
                "/query/active-app":'<active-app><app id="42">'+app+'</app></active-app>',
                "/query/media-player":'<player state="pause"/>',
            }[r.path];
            return {ok:!!text || app==="Films",text};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("tv", &[]),
        json!({"devices":[{"name":"Den","brand":"roku","host":"127.0.0.1"}]}),
    )
    .await;
    let path = "/tv/tvs/den";
    assert_eq!(
        first_fact(&hub, path, "media_player@1").await["app"],
        "Home"
    );
    let state = first_fact(&hub, path, "tv@1").await;
    assert_eq!(state["inputs"][0]["input_name"], "HDMI");
    let unsupported = hub
        .request(
            path,
            hub::schema("media_player@1"),
            json!({"action":"mute"}),
        )
        .await
        .unwrap();
    assert_eq!(unsupported.schema, hub::schema("adapter.error@1"));
    assert_eq!(unsupported.payload["code"], "unsupported_capability");
    let reply = hub
        .request(
            path,
            hub::schema("tv.request@1"),
            json!({"action":"launch_app","app":"42"}),
        )
        .await
        .unwrap();
    assert_eq!(reply.schema, hub::schema("tv@1"));
    assert_eq!(
        first_fact(&hub, path, "media_player@1").await["app"],
        "Films"
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_notify_posts_to_the_default_channel_and_deduplicates_success() {
    let source = script_source("notify")
        + r#"
        let calls = 0;
        ctx.http.fetch = async r => {
            if (++calls !== 1 || r.host!=="127.0.0.1" || r.path!=="/send" || r.method!=="POST" ||
                r.body.topic!=="house" || r.body.message!=="Ready" || r.body.priority!==4) throw Error("bad delivery");
            return {ok:true,status:200,json:()=>({id:"first"})};
        };
    "#;
    let hub = mount_script(&source,vault_broker("notify",&[]),json!({"channels":[{"name":"alerts","kind":"ntfy","topic":"house","url":"http://127.0.0.1/send"}]})).await;
    let path = "/notify/send";
    first_fact(&hub, path, "name@1").await;
    let body = json!({"body":"Ready","priority":"high","dedup_key":"once"});
    for duplicate in [false, true] {
        let result = hub
            .request(path, hub::schema("notify.send.request@1"), body.clone())
            .await
            .unwrap();
        assert_eq!(
            result.schema,
            hub::schema("notify.delivery@1"),
            "{:?}",
            result.payload
        );
        assert_eq!(result.payload["delivered"], true);
        assert_eq!(result.payload["deduplicated"], duplicate);
    }
    hub.shutdown();
}

#[tokio::test]
async fn bundled_notify_accepts_named_and_ipv6_channels_but_not_user_info() {
    let source = script_source("notify")
        + r#"
        const seen = [];
        ctx.http.fetch = async r => {
            seen.push(r.host + r.path);
            if (seen.length > 2 || r.host !== ["ntfy.local", "fd00::1"][seen.length - 1] || r.path !== "/send")
                throw Error("bad delivery");
            return {ok:true,status:200,json:()=>({})};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("notify", &[]),
        json!({"channels":[
            {"name":"named","kind":"ntfy","topic":"house","url":"http://NTFY.local/send"},
            {"name":"six","kind":"ntfy","topic":"house","url":"http://[fd00::1]:8080/send"},
            {"name":"sneaky","kind":"ntfy","topic":"house","url":"http://127.0.0.1@evil.example/send"}
        ]}),
    )
    .await;
    first_fact(&hub, "/notify/send", "name@1").await;
    for (channel, delivered) in [("named", true), ("six", true), ("sneaky", false)] {
        let result = hub
            .request(
                &format!("/notify/channels/{channel}"),
                hub::schema("notify.send.request@1"),
                json!({"body":"Ready"}),
            )
            .await
            .unwrap();
        assert_eq!(result.payload["delivered"], delivered, "{channel}: {:?}", result.payload);
    }
    hub.shutdown();
}

#[tokio::test]
async fn bundled_notify_mounts_and_sends_on_a_multi_word_channel() {
    use sha2::Digest;
    let hub = mount_script(
        &script_source("notify"),
        vault_broker("notify", &[]),
        json!({"channels":[{"name":"Family Alerts","kind":"mock"}]}),
    )
    .await;
    let hash = format!("{:x}", sha2::Sha256::digest(b"Family Alerts"));
    let path = format!("/notify/channels/family-alerts-{}", &hash[..16]);
    assert_eq!(
        first_fact(&hub, &path, "name@1").await["name"],
        "Family Alerts"
    );
    for target in [path.as_str(), "/notify/send"] {
        let result = hub
            .request(
                target,
                hub::schema("notify.send.request@1"),
                json!({"body":"Dinner is ready"}),
            )
            .await
            .unwrap();
        assert_eq!(
            result.payload["delivered"],
            true,
            "{target}: {:?}",
            result.payload
        );
        assert_eq!(result.payload["channel"], "Family Alerts");
    }
    hub.shutdown();
}

#[tokio::test]
async fn signed_notification_authenticates_exactly_the_posted_bytes() {
    const KEY: &str = "test signing key";
    async fn receive(headers: HeaderMap, body: axum::body::Bytes) -> StatusCode {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(KEY.as_bytes()).unwrap();
        mac.update(headers["x-wrath-timestamp"].as_bytes());
        mac.update(b".");
        mac.update(&body);
        let expected = format!("sha256={:x}", mac.finalize().into_bytes());
        assert_eq!(headers["x-wrath-signature"], expected);
        assert_eq!(headers["x-wrath-channel"], "door");
        let event: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(event["body"], "Open");
        assert!(!event.to_string().contains(KEY));
        StatusCode::NO_CONTENT
    }
    let port = listen(Router::new().route("/event", post(receive))).await;
    let source = script_source("notify");
    let broker = vault_broker("notify", &[]);
    broker
        .store()
        .put(SecretEntry::new(
            PrincipalId::new("/adapters/notify").unwrap(),
            "secret",
            vec!["127.0.0.1".to_owned()],
            SecretKind::HmacSigningKey,
            SecretValue::from_utf8(KEY),
            None,
        ))
        .unwrap();
    let hub = mount_script_with(&source,json!({ "port": port }),broker,json!({"channels":[{"name":"door","kind":"webhook","url":format!("http://127.0.0.1:{port}/event")}]})).await;
    first_fact(&hub, "/notify/send", "name@1").await;
    let result = hub
        .request(
            "/notify/channels/door",
            hub::schema("notify.send.request@1"),
            json!({"body":"Open"}),
        )
        .await
        .unwrap();
    assert_eq!(result.payload["status_code"], 204, "{:?}", result.payload);
    hub.shutdown();
}

#[tokio::test]
async fn sony_tv_reports_speaker_volume_and_refuses_ambiguous_writes() {
    let source = script_source("tv")
        + r#"
        let volume = 24;
        ctx.http.fetch = async r => {
            if (r.method !== "POST" || r.body.version !== "1.0") throw Error("bad protocol");
            const reply = value => ({ok:true,json:()=>({result:[value]})});
            switch (r.path + "/" + r.body.method) {
                case "/sony/system/getPowerStatus": return reply({status:"active"});
                case "/sony/audio/getVolumeInformation": return reply([{target:"speaker", volume, mute:false}]);
                case "/sony/avContent/getContentList": return reply([]);
                case "/sony/audio/setAudioVolume":
                    if (r.body.params[0].volume !== "58") throw Error("wrong volume");
                    volume = 58;
                    return reply({});
                default: throw Error("unexpected request");
            }
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("tv", &[]),
        json!({"devices":[{"name":"Office","id":"Office.TV_1","host":"127.0.0.1","brand":"bravia"}]}),
    )
    .await;
    let path = "/tv/tvs/Office.TV_1";
    assert_eq!(first_fact(&hub, path, "tv@1").await["level"], 0.24);
    let reply = hub
        .request(
            path,
            hub::schema("tv.request@1"),
            json!({"action":"set_volume","level":0.58,"on":false}),
        )
        .await
        .unwrap();
    assert_eq!(reply.schema, hub::schema("adapter.error@1"));
    let reply = hub
        .request(path, hub::schema("tv.request@1"), json!({"level":0.58}))
        .await
        .unwrap();
    assert_eq!(reply.payload["level"], 0.58);
    hub.shutdown();
}

#[tokio::test]
async fn bundled_frigate_publishes_only_the_camera_locator() {
    let source = script_source("frigate")
        + r#"
    ctx.http.fetch = async r => {
        if (r.path === "/api/config") return {ok:true,json:()=>({cameras:{porch:{friendly_name:"Front Door"},side:{friendly_name:"Front Door"}}})};
        if (r.path === "/api/stats") return {ok:true,json:()=>({cameras:{porch:{detection_fps:2}}})};
        if (!r.path.startsWith("/api/events?after=")) throw Error("bad path");
        return {ok:true,json:()=>[]};
    };"#;
    let hub = mount_script(
        &source,
        vault_broker("frigate", &[]),
        json!({"devices":[{"host":"127.0.0.1","backend":"frigate"}]}),
    )
    .await;
    let fact = first_fact(&hub, "/frigate/cameras/front-door", "camera.snapshot@1").await;
    assert_eq!(fact["path"], "/api/porch/latest.jpg");
    assert_eq!(fact["detecting"], true);
    let side = first_fact(&hub, "/frigate/cameras/front-door-side-1", "camera.snapshot@1").await;
    assert_eq!(side["path"], "/api/side/latest.jpg");
    assert_eq!(
        first_fact(&hub, "/frigate/source", "availability@1").await["status"],
        "up"
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_unifi_reads_clients_and_protect() {
    let source = script_source("unifi")
        + r#"
    ctx.http.fetch=async r=>{
        if (r.path==="/proxy/network/api/s/default/stat/sta") return {ok:true,json:()=>({meta:{rc:"ok"},data:[{mac:"AA-BB-CC-DD-EE-FF"}]})};
        if (r.path!=="/proxy/protect/api/bootstrap") throw Error("unexpected request");
        return {ok:true,json:()=>({cameras:[{id:"abc",name:"Path",state:1,isMotionDetected:true}]})};
    };"#;
    let hub=mount_script(&source,vault_broker("unifi",&[]),json!({"host":"127.0.0.1","integration_api":false,"join_confirm_ms":0,"tracked_clients":[{"person":"resident","mac":"aa:bb:cc:dd:ee:ff"}]})).await;
    assert_eq!(
        first_fact(&hub, "/unifi/presence/resident", "presence@1").await["state"],
        "home"
    );
    assert_eq!(
        first_fact(&hub, "/unifi/cameras/path", "camera.status@1").await["online"],
        true
    );
    hub.shutdown();
}

async fn mount_script_stub(
    source: &str,
    params: Value,
    settings: Value,
    log_sink: Option<Arc<Mutex<Vec<String>>>>,
    stub: impl Fn(&wrath_adapter_vault::EgressRequest) -> Option<wrath_adapter_vault::EgressResponse>
        + Send
        + Sync
        + 'static,
) -> wrath_adapter_sdk::testing::TestHarness {
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let Value::Object(params) = params else {
        panic!("spec params must be an object")
    };
    let script =
        ScriptPackage::compile_with_params(source, &params, Some(&["127.0.0.1/32"])).unwrap();
    let id = script.derived().id.clone();
    let mut adapter = ScriptAdapter::new(
        script,
        vault_broker(&id, &[]),
        Arc::new(MemoryKv::new()),
        settings,
    )
    .with_clock(hub::clock())
    .with_http_stub(stub);
    if let Some(sink) = log_sink {
        adapter = adapter.with_log_sink(sink);
    }
    let harness = hub::hub();
    for schema in wrath_plugin_host::traits::service_schemas()
        .into_iter()
        .chain([wrath_adapter_sdk::schemas::media_player_schema()])
    {
        harness.register_schema(schema).unwrap();
    }
    harness.mount_adapter(Arc::new(adapter)).await.unwrap();
    harness
}

fn stub_reply(status: u16, body: impl Into<Vec<u8>>) -> Option<wrath_adapter_vault::EgressResponse> {
    Some(wrath_adapter_vault::EgressResponse {
        status,
        headers: Vec::new(),
        body: body.into(),
    })
}

fn tick_hook(steps: usize, step_ms: u64) -> String {
    format!(
        r#"
        let __skew = 0, __ticks = 0;
        const __origNow = ctx.clock.now;
        ctx.clock.now = () => __origNow() + __skew;
        const __origNext = ctx.bus.nextCommand;
        ctx.bus.nextCommand = async (ms, events) => {{
            if (__ticks < {steps}) {{
                __ticks++;
                __skew += {step_ms};
                return null;
            }}
            return __origNext(ms, events);
        }};
        "#
    )
}

// These integrations reach only the devices listed in their settings.
fn assert_manual_only(compiled: &wrath_plugin_host::ScriptPackage) {
    let discovery = &compiled.derived().discovery;
    assert_eq!(discovery.targets.as_deref(), Some("devices"));
    assert_eq!(discovery.mdns, None);
    assert_eq!(discovery.ssdp_st, None);
    assert!(!discovery.broadcast);
}
#[tokio::test]
async fn bundled_thread_parses_otbr_strips_secrets_and_marks_down_after_failures() {
    let raw = script_source("thread");
    let compiled = wrath_plugin_host::ScriptPackage::compile(&raw, None).unwrap();
    assert_manual_only(&compiled);
    assert!(!compiled.derived().controls_devices);

    let secret_key = "00112233445566778899aabbccddeeff";
    let secret_pskc = "ffeeddccbbaa99887766554433221100";
    // LOCK-JUSTIFICATION: synchronous LogSink shared with the script runtime.
    let logs = Arc::new(Mutex::new(Vec::new()));
    let node_calls = Arc::new(AtomicUsize::new(0));
    let dataset_accept_ok = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let calls = Arc::clone(&node_calls);
    let accept_ok = Arc::clone(&dataset_accept_ok);

    let source = raw + &tick_hook(3, 1_800_000);
    let hub = mount_script_stub(
        &source,
        json!({"port": 8081}),
        json!({"devices": [{"name": "Hall OTBR", "host": "127.0.0.1"}]}),
        Some(Arc::clone(&logs)),
        move |req| {
            let path = req.url.strip_prefix("http://127.0.0.1:8081")?;
            match path {
                "/node" => {
                    if calls.fetch_add(1, Ordering::SeqCst) >= 1 {
                        return stub_reply(503, "unavailable");
                    }
                    stub_reply(
                        200,
                        json!({
                            "BaId": "0102030405060708090A0B0C0D0E0F10",
                            "State": "leader",
                            "NumOfRouter": 3,
                            "Rloc16": 0x1000,
                            "ExtPanId": "DEAD00BEEF00CAFE",
                            "NetworkName": "HomeThread",
                            "Version": "OPENTHREAD/thread-reference",
                            "LeaderData": { "PartitionId": 123456789 }
                        })
                        .to_string(),
                    )
                }
                "/node/state" => stub_reply(200, "\"leader\""),
                "/node/num-of-router" => stub_reply(200, "3"),
                "/node/leader-data" => stub_reply(200, json!({"PartitionId": 123456789}).to_string()),
                "/node/dataset/active" => {
                    if req.headers.iter().any(|(k, v)| k == "accept" && v == "application/json") {
                        accept_ok.store(true, Ordering::SeqCst);
                    }
                    stub_reply(
                        200,
                        json!({
                            "NetworkName": "HomeThread",
                            "ExtPanId": "DEAD00BEEF00CAFE",
                            "PanId": 0x1234,
                            "Channel": 15,
                            "NetworkKey": secret_key,
                            "PSKc": secret_pskc
                        })
                        .to_string(),
                    )
                }
                _ => stub_reply(404, ""),
            }
        },
    )
    .await;

    let path = "/thread/hall-otbr";
    let fact = first_fact(&hub, path, "thread.router@1").await;
    assert_eq!(
        fact,
        json!({
            "state": "leader",
            "network_name": "HomeThread",
            "ext_pan_id": "dead00beef00cafe",
            "pan_id": "0x1234",
            "channel": 15,
            "rloc16": "0x1000",
            "router_count": 3,
            "partition_id": 123456789,
            "border_agent_id": "0102030405060708090a0b0c0d0e0f10",
            "version": "OPENTHREAD/thread-reference"
        })
    );
    let encoded = fact.to_string();
    assert!(!encoded.contains("NetworkKey") && !encoded.contains(secret_key));
    assert!(!encoded.contains("PSKc") && !encoded.contains(secret_pskc));
    assert!(dataset_accept_ok.load(Ordering::SeqCst));

    assert_eq!(first_fact(&hub, path, "availability@1").await, json!({"status": "up"}));
    assert_eq!(first_fact(&hub, path, "availability@1").await, json!({"status": "down"}));
    let joined_logs = logs.lock().join("\n");
    assert!(!joined_logs.contains(secret_key) && !joined_logs.contains(secret_pskc));
    hub.shutdown();
}

#[tokio::test]
async fn bundled_upnp_parses_igd_soap_and_handles_u32_wraparound_and_reset() {
    let raw = script_source("upnp");
    let compiled = wrath_plugin_host::ScriptPackage::compile(&raw, None).unwrap();
    assert_manual_only(&compiled);
    assert!(!compiled.derived().controls_devices);

    let desc = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <friendlyName>Edge Gateway</friendlyName>
    <deviceList>
      <device>
        <serviceList>
          <service>
            <serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
            <controlURL>/ctl/CmnIfCfg</controlURL>
          </service>
          <service>
            <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
            <controlURL>IPConn</controlURL>
          </service>
        </serviceList>
      </device>
    </deviceList>
  </device>
</root>"#;

    // (uptime, rx_bytes, tx_bytes) for 3 polls spaced 15s apart.
    // Poll 0 -> 1 wraps rx across 2^32 by (1000 + 14000) = 15000 bytes (1000 B/s).
    // Poll 1 -> 2 simulates a router reboot/reset; rates must be omitted.
    let samples: [(u64, u64, u64); 3] = [
        (100, 4_294_966_296, 1_000),
        (115, 14_000, 16_000),
        (5, 500, 100),
    ];
    let poll_idx = Arc::new(AtomicUsize::new(0));
    let idx = Arc::clone(&poll_idx);
    let source = raw + &tick_hook(2, 15_000);

    let hub = mount_script_stub(
        &source,
        json!({"port": 49000}),
        json!({"devices": [{"name": "Gateway", "host": "127.0.0.1", "description_path": "/igd/rootDesc.xml"}]}),
        None,
        move |req| {
            let path = req.url.strip_prefix("http://127.0.0.1:49000")?;
            if req.method == "GET" && path == "/igd/rootDesc.xml" {
                return stub_reply(200, desc);
            }
            if req.method != "POST" {
                return stub_reply(405, "");
            }
            let action = req
                .headers
                .iter()
                .find(|(k, _)| k == "soapaction")
                .map(|(_, v)| v.as_str())?;
            let (uptime, rx, tx) = if action.ends_with("#GetStatusInfo\"") {
                let cur = idx.fetch_add(1, Ordering::SeqCst).min(samples.len() - 1);
                samples[cur]
            } else {
                let cur = idx.load(Ordering::SeqCst).saturating_sub(1).min(samples.len() - 1);
                samples[cur]
            };
            let xml = match (path, action.rsplit('#').next()?.trim_end_matches('"')) {
                ("/igd/IPConn", "GetStatusInfo") => format!(
                    "<s:Envelope><s:Body><u:GetStatusInfoResponse><NewConnectionStatus>Connected</NewConnectionStatus><NewLastConnectionError>ERROR_NONE</NewLastConnectionError><NewUptime>{uptime}</NewUptime></u:GetStatusInfoResponse></s:Body></s:Envelope>"
                ),
                ("/igd/IPConn", "GetExternalIPAddress") => {
                    "<NewExternalIPAddress>198.51.100.42</NewExternalIPAddress>".to_owned()
                }
                ("/ctl/CmnIfCfg", "GetCommonLinkProperties") => {
                    "<NewWANAccessType>Ethernet</NewWANAccessType><NewLayer1UpstreamMaxBitRate>100000000</NewLayer1UpstreamMaxBitRate><NewLayer1DownstreamMaxBitRate>1000000000</NewLayer1DownstreamMaxBitRate><NewPhysicalLinkStatus>Up</NewPhysicalLinkStatus>".to_owned()
                }
                ("/ctl/CmnIfCfg", "GetTotalBytesReceived") => {
                    format!("<NewTotalBytesReceived>{rx}</NewTotalBytesReceived>")
                }
                ("/ctl/CmnIfCfg", "GetTotalBytesSent") => {
                    format!("<NewTotalBytesSent>{tx}</NewTotalBytesSent>")
                }
                ("/ctl/CmnIfCfg", "GetTotalPacketsReceived") => {
                    "<NewTotalPacketsReceived>500</NewTotalPacketsReceived>".to_owned()
                }
                ("/ctl/CmnIfCfg", "GetTotalPacketsSent") => {
                    "<NewTotalPacketsSent>250</NewTotalPacketsSent>".to_owned()
                }
                _ => return stub_reply(404, ""),
            };
            stub_reply(200, xml)
        },
    )
    .await;

    let path = "/upnp/gateway";
    let first = first_fact(&hub, path, "router.stats@1").await;
    assert_eq!(first["connection_status"], "Connected");
    assert_eq!(first["connected"], true);
    assert_eq!(first["external_ip"], "198.51.100.42");
    assert_eq!(first["rx_bytes"], 4_294_966_296u64);
    assert_eq!(first["rx_packets"], 500);
    assert_eq!(first["tx_packets"], 250);
    assert!(first.get("rx_bytes_per_sec").is_none());

    let wrapped = first_fact(&hub, path, "router.stats@1").await;
    assert_eq!(wrapped["rx_bytes"], 14_000);
    assert_eq!(wrapped["rx_bytes_per_sec"], 1000);
    assert_eq!(wrapped["tx_bytes_per_sec"], 1000);

    let reset = first_fact(&hub, path, "router.stats@1").await;
    assert_eq!(reset["uptime_secs"], 5);
    assert!(reset.get("rx_bytes_per_sec").is_none());
    assert!(reset.get("tx_bytes_per_sec").is_none());
    hub.shutdown();
}

#[tokio::test]
async fn bundled_upnp_rejects_off_host_and_traversal_control_urls() {
    for bad in [
        "http://169.254.169.254/latest/meta-data",
        "//192.168.1.99/ctl/IPConn",
        "/ctl/../admin",
        "/ctl/%2e%2e/admin",
    ] {
        let posts = Arc::new(AtomicUsize::new(0));
        let seen_posts = Arc::clone(&posts);
        let desc = format!(
            "<root><device><friendlyName>Bad</friendlyName><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>{bad}</controlURL></service></serviceList></device></root>"
        );
        let source = script_source("upnp") + &tick_hook(2, 1_800_000);
        let hub = mount_script_stub(
            &source,
            json!({"port": 5000}),
            json!({"devices": [{"name": "Bad", "host": "127.0.0.1"}]}),
            None,
            move |req| {
                if req.method == "POST" {
                    seen_posts.fetch_add(1, Ordering::SeqCst);
                    return stub_reply(500, "");
                }
                stub_reply(200, desc.clone())
            },
        )
        .await;
        assert_eq!(
            first_fact(&hub, "/upnp/bad", "availability@1").await,
            json!({"status": "down"}),
            "controlURL {bad}"
        );
        assert_eq!(posts.load(Ordering::SeqCst), 0, "must never POST to {bad}");
        hub.shutdown();
    }
}

fn push_ipp_attr(out: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(name.len() as u16).to_be_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

fn sample_ipp_response(request_id: u32) -> Vec<u8> {
    let mut out = vec![0x01, 0x01, 0x00, 0x00]; // IPP/1.1, successful-ok
    out.extend_from_slice(&request_id.to_be_bytes());
    out.push(0x01); // operation-attributes-tag
    push_ipp_attr(&mut out, 0x47, "attributes-charset", b"utf-8");
    push_ipp_attr(&mut out, 0x48, "attributes-natural-language", b"en");
    out.push(0x04); // printer-attributes-tag
    push_ipp_attr(&mut out, 0x42, "printer-name", b"Office Laser");
    push_ipp_attr(&mut out, 0x41, "printer-make-and-model", b"Example HL-2350");
    push_ipp_attr(&mut out, 0x23, "printer-state", &3i32.to_be_bytes());
    push_ipp_attr(&mut out, 0x44, "printer-state-reasons", b"none");
    push_ipp_attr(&mut out, 0x21, "printer-up-time", &3600i32.to_be_bytes());
    push_ipp_attr(&mut out, 0x21, "queued-job-count", &0i32.to_be_bytes());
    for (i, name) in ["Black", "Cyan", "Waste", "Drum"].iter().enumerate() {
        push_ipp_attr(&mut out, 0x42, if i == 0 { "marker-names" } else { "" }, name.as_bytes());
    }
    for (i, level) in [82i32, -2, -3, -1].iter().enumerate() {
        push_ipp_attr(&mut out, 0x21, if i == 0 { "marker-levels" } else { "" }, &level.to_be_bytes());
    }
    for (i, kind) in ["toner", "toner", "waste-toner", "opc"].iter().enumerate() {
        push_ipp_attr(&mut out, 0x44, if i == 0 { "marker-types" } else { "" }, kind.as_bytes());
    }
    for (i, color) in ["#000000", "#00FFFF", "#000000", "#000000"].iter().enumerate() {
        push_ipp_attr(&mut out, 0x42, if i == 0 { "marker-colors" } else { "" }, color.as_bytes());
    }
    out.push(0x03); // end-of-attributes-tag
    out
}

#[tokio::test]
async fn bundled_ipp_encodes_rfc8010_request_and_decodes_markers_and_sentinels() {
    let raw = script_source("ipp");
    let compiled = wrath_plugin_host::ScriptPackage::compile(&raw, None).unwrap();
    assert_manual_only(&compiled);
    assert!(!compiled.derived().controls_devices);

    // LOCK-JUSTIFICATION: synchronous HttpStub Fn callback captures the wire request bytes.
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let seen = Arc::clone(&captured);
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&calls);

    let source = raw + &tick_hook(3, 1_800_000);
    let hub = mount_script_stub(
        &source,
        json!({"port": 631}),
        json!({"devices": [{"name": "Office", "host": "127.0.0.1"}]}),
        None,
        move |req| {
            assert_eq!(req.method, "POST");
            assert_eq!(req.url, "http://127.0.0.1:631/ipp/print");
            assert!(req.headers.iter().any(|(k, v)| k == "content-type" && v == "application/ipp"));
            let body = req.body.as_deref()?;
            let req_id = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            match counter.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    *seen.lock() = body.to_vec();
                    stub_reply(200, sample_ipp_response(req_id))
                }
                // Truncated mid-attribute
                1 => {
                    let mut bad = sample_ipp_response(req_id);
                    bad.truncate(24);
                    stub_reply(200, bad)
                }
                // IPP client-error-bad-request (0x0400)
                2 => {
                    let mut err = vec![0x01, 0x01, 0x04, 0x00];
                    err.extend_from_slice(&req_id.to_be_bytes());
                    err.push(0x03);
                    stub_reply(200, err)
                }
                // Missing end-of-attributes-tag (0x03)
                _ => {
                    let mut bad = sample_ipp_response(req_id);
                    bad.pop();
                    stub_reply(200, bad)
                }
            }
        },
    )
    .await;

    let path = "/ipp/office";
    let fact = first_fact(&hub, path, "printer@1").await;
    assert_eq!(
        fact,
        json!({
            "state": "idle",
            "printer_name": "Office Laser",
            "make_and_model": "Example HL-2350",
            "state_reasons": ["none"],
            "uptime_secs": 3600,
            "queued_jobs": 0,
            "markers": [
                {"name": "Black", "level_percent": 82, "level_status": "ok", "type": "toner", "color": "#000000"},
                {"name": "Cyan", "level_status": "unknown", "type": "toner", "color": "#00FFFF"},
                {"name": "Waste", "level_status": "some_remaining", "type": "waste-toner", "color": "#000000"},
                {"name": "Drum", "level_status": "other", "type": "opc", "color": "#000000"}
            ]
        })
    );

    let wire = captured.lock().clone();
    assert_eq!(&wire[0..4], &[0x01, 0x01, 0x00, 0x0b]); // IPP/1.1 Get-Printer-Attributes
    assert_eq!(wire[8], 0x01); // operation-attributes-tag
    assert_eq!(*wire.last().unwrap(), 0x03); // end-of-attributes-tag
    let wire_text = String::from_utf8_lossy(&wire);
    assert!(wire_text.contains("attributes-charset"));
    assert!(wire_text.contains("attributes-natural-language"));
    assert!(wire_text.contains("ipp://127.0.0.1:631/ipp/print"));
    assert!(wire_text.contains("requested-attributes"));
    // Verify 1setOf empty-name continuation before "printer-make-and-model".
    let cont = b"\x44\x00\x00\x00\x16printer-make-and-model";
    assert!(wire.windows(cont.len()).any(|w| w == cont));

    assert_eq!(first_fact(&hub, path, "availability@1").await, json!({"status": "up"}));
    assert_eq!(first_fact(&hub, path, "availability@1").await, json!({"status": "down"}));
    hub.shutdown();

    // Verify optional TLS (IPPS) selects https:// origin and ipps:// printer-uri.
    let tls_hub = mount_script_stub(
        &script_source("ipp"),
        json!({"port": 443, "tls": true}),
        json!({"devices": [{"name": "Secure", "host": "127.0.0.1", "path": "/printers/main", "tls": true}]}),
        None,
        |req| {
            assert_eq!(req.url, "https://127.0.0.1/printers/main");
            let body = req.body.as_deref()?;
            assert!(String::from_utf8_lossy(body).contains("ipps://127.0.0.1:443/printers/main"));
            let req_id = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            stub_reply(200, sample_ipp_response(req_id))
        },
    )
    .await;
    assert_eq!(first_fact(&tls_hub, "/ipp/secure", "printer@1").await["state"], "idle");
    tls_hub.shutdown();
}

#[tokio::test]
async fn bundled_dlna_polls_didl_executes_commands_and_refuses_failures() {
    let raw = script_source("dlna");
    let compiled = wrath_plugin_host::ScriptPackage::compile(&raw, None).unwrap();
    assert_manual_only(&compiled);
    assert!(compiled.derived().controls_devices);

    let desc = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <friendlyName>Living Room Amp</friendlyName>
    <serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>
        <controlURL>/upnp/control/AVTransport</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>
        <controlURL>/upnp/control/RenderingControl</controlURL>
      </service>
    </serviceList>
  </device>
</root>"#;

    struct Renderer {
        state: &'static str,
        volume: u8,
        muted: bool,
        fail_play: bool,
    }
    // LOCK-JUSTIFICATION: synchronous HttpStub Fn callback mutates simulated renderer state.
    let renderer = Arc::new(Mutex::new(Renderer {
        state: "PAUSED_PLAYBACK",
        volume: 30,
        muted: false,
        fail_play: false,
    }));
    let sim = Arc::clone(&renderer);

    let hub = mount_script_stub(
        &raw,
        json!({"port": 49152}),
        json!({"devices": [{"name": "Living Room", "host": "127.0.0.1"}]}),
        None,
        move |req| {
            let path = req.url.strip_prefix("http://127.0.0.1:49152")?;
            if req.method == "GET" && path == "/description.xml" {
                return stub_reply(200, desc);
            }
            let action = req
                .headers
                .iter()
                .find(|(k, _)| k == "soapaction")
                .and_then(|(_, v)| v.rsplit('#').next())?
                .trim_end_matches('"');
            let body = String::from_utf8_lossy(req.body.as_deref().unwrap_or_default());
            let mut r = sim.lock();
            let xml = match (path, action) {
                ("/upnp/control/AVTransport", "GetTransportInfo") => {
                    format!("<CurrentTransportState>{}</CurrentTransportState>", r.state)
                }
                ("/upnp/control/AVTransport", "GetPositionInfo") => {
                    "<TrackMetaData>&lt;DIDL-Lite&gt;&lt;item&gt;&lt;dc:title&gt;Song &amp;amp; Dance&lt;/dc:title&gt;&lt;dc:creator&gt;Test Artist&lt;/dc:creator&gt;&lt;/item&gt;&lt;/DIDL-Lite&gt;</TrackMetaData>".to_owned()
                }
                ("/upnp/control/RenderingControl", "GetVolume") => {
                    format!("<CurrentVolume>{}</CurrentVolume>", r.volume)
                }
                ("/upnp/control/RenderingControl", "GetMute") => {
                    format!("<CurrentMute>{}</CurrentMute>", u8::from(r.muted))
                }
                ("/upnp/control/AVTransport", "Play") => {
                    if r.fail_play {
                        return stub_reply(500, "<s:Envelope><s:Body><s:Fault><faultstring>UPnPError</faultstring></s:Fault></s:Body></s:Envelope>");
                    }
                    assert!(body.contains("<Speed>1</Speed>"));
                    r.state = "PLAYING";
                    "<PlayResponse/>".to_owned()
                }
                ("/upnp/control/AVTransport", "Pause") => {
                    r.state = "PAUSED_PLAYBACK";
                    "<PauseResponse/>".to_owned()
                }
                ("/upnp/control/AVTransport", "Stop") => {
                    r.state = "STOPPED";
                    "<StopResponse/>".to_owned()
                }
                ("/upnp/control/RenderingControl", "SetVolume") => {
                    assert!(body.contains("<Channel>Master</Channel>"));
                    let start = body.find("<DesiredVolume>")? + "<DesiredVolume>".len();
                    let end = body[start..].find("</DesiredVolume>")? + start;
                    r.volume = body[start..end].parse().ok()?;
                    "<SetVolumeResponse/>".to_owned()
                }
                ("/upnp/control/RenderingControl", "SetMute") => {
                    r.muted = body.contains("<DesiredMute>1</DesiredMute>");
                    "<SetMuteResponse/>".to_owned()
                }
                _ => return stub_reply(404, ""),
            };
            stub_reply(200, xml)
        },
    )
    .await;

    let path = "/dlna/living-room";
    assert_eq!(
        first_fact(&hub, path, "media_player@1").await,
        json!({
            "state": "paused",
            "title": "Song & Dance",
            "artist": "Test Artist",
            "volume": 0.3,
            "muted": false
        })
    );

    let schema = hub::schema("media_player@1");
    assert_eq!(
        hub.request(path, schema.clone(), json!({"action": "play"})).await.unwrap().payload["state"],
        "playing"
    );
    assert_eq!(
        hub.request(path, schema.clone(), json!({"action": "pause"})).await.unwrap().payload["state"],
        "paused"
    );
    assert_eq!(
        hub.request(path, schema.clone(), json!({"action": "stop"})).await.unwrap().payload["state"],
        "idle"
    );
    assert_eq!(
        hub.request(path, schema.clone(), json!({"action": "set_volume", "volume": 0.64})).await.unwrap().payload["volume"],
        0.64
    );
    assert_eq!(
        hub.request(path, schema.clone(), json!({"action": "mute"})).await.unwrap().payload["muted"],
        true
    );

    let unsupported = hub
        .request(path, schema.clone(), json!({"action": "select_source", "source": "hdmi1"}))
        .await
        .unwrap();
    assert_eq!(unsupported.schema, hub::schema("adapter.error@1"));
    assert_eq!(unsupported.payload["code"], "unsupported_capability");

    renderer.lock().fail_play = true;
    let failed = hub
        .request(path, schema, json!({"action": "play"}))
        .await
        .unwrap();
    assert_eq!(failed.schema, hub::schema("adapter.error@1"));
    assert_eq!(failed.payload["ok"], false);
    hub.shutdown();
}

#[tokio::test]
async fn bundled_dlna_rejects_off_host_control_url() {
    for bad in ["http://192.0.2.99/AVTransport", "//192.0.2.99/AVTransport", "/upnp/../secret"] {
        let posts = Arc::new(AtomicUsize::new(0));
        let seen_posts = Arc::clone(&posts);
        let desc = format!(
            "<root><device><friendlyName>Bad</friendlyName><serviceList><service><serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType><controlURL>{bad}</controlURL></service></serviceList></device></root>"
        );
        let hub = mount_script_stub(
            &script_source("dlna"),
            json!({"port": 8200}),
            json!({"devices": [{"name": "Bad", "host": "127.0.0.1"}]}),
            None,
            move |req| {
                if req.method == "POST" {
                    seen_posts.fetch_add(1, Ordering::SeqCst);
                    return stub_reply(500, "");
                }
                stub_reply(200, desc.clone())
            },
        )
        .await;
        assert_eq!(
            first_fact(&hub, "/dlna/bad", "availability@1").await,
            json!({"status": "down"}),
            "controlURL {bad}"
        );
        assert_eq!(posts.load(Ordering::SeqCst), 0, "must never POST to {bad}");
        hub.shutdown();
    }
}

fn register_discovery(
    harness: &wrath_adapter_sdk::testing::TestHarness,
) -> (PrincipalId, wrath_core::SchemaName, wrath_core::SchemaName) {
    use wrath_core::{BusAction, PrincipalKind, Schema, SchemaPattern, SubscriberClass};
    let principal = "/adapters/discovery";
    let discovery = harness
        .register_principal(principal, PrincipalKind::Adapter, SubscriberClass::Standard)
        .unwrap();
    let found = hub::schema("discovery.found@1");
    let lost = hub::schema("discovery.lost@1");
    for schema in [&found, &lost] {
        harness
            .register_schema(Schema::new(schema.clone(), json!({"type": "object"})))
            .unwrap();
    }
    harness
        .register_thing(principal, vec![found.clone(), lost.clone()], vec![])
        .unwrap();
    harness
        .allow(&discovery, BusAction::Emit, principal, SchemaPattern::Any)
        .unwrap();
    (discovery, found, lost)
}

fn discovery_hub() -> (
    wrath_adapter_sdk::testing::TestHarness,
    PrincipalId,
    wrath_core::SchemaName,
    wrath_core::SchemaName,
) {
    let harness = hub::hub();
    for schema in wrath_plugin_host::traits::service_schemas()
        .into_iter()
        .chain([wrath_adapter_sdk::schemas::media_player_schema()])
    {
        harness.register_schema(schema).unwrap();
    }
    let (discovery, found, lost) = register_discovery(&harness);
    (harness, discovery, found, lost)
}

fn script_stub_adapter(
    source: &str,
    params: Value,
    settings: Value,
    stub: impl Fn(&wrath_adapter_vault::EgressRequest) -> Option<wrath_adapter_vault::EgressResponse>
        + Send
        + Sync
        + 'static,
) -> wrath_plugin_host::ScriptAdapter {
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};
    let Value::Object(params) = params else {
        panic!("spec params must be an object")
    };
    let script = ScriptPackage::compile_with_params(source, &params, Some(LOOPBACK)).unwrap();
    let id = script.derived().id.clone();
    ScriptAdapter::new(
        script,
        vault_broker(&id, &[]),
        Arc::new(MemoryKv::new()),
        settings,
    )
    .with_clock(hub::clock())
    .with_http_stub(stub)
}

struct PairAdapter(
    wrath_plugin_host::ScriptAdapter,
    wrath_plugin_host::ScriptAdapter,
);

#[async_trait]
impl wrath_core::Adapter for PairAdapter {
    fn manifest(&self) -> &wrath_core::AdapterManifest {
        wrath_core::Adapter::manifest(&self.0)
    }

    async fn run(
        &self,
        ctx: wrath_core::AdapterContext,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<(), wrath_core::CoreError> {
        tokio::try_join!(
            wrath_core::Adapter::run(&self.0, ctx.clone(), shutdown.clone()),
            wrath_core::Adapter::run(&self.1, ctx, shutdown),
        )?;
        Ok(())
    }
}

#[tokio::test]
async fn bundled_thread_and_ipp_ignore_mdns_sightings_and_loss() {
    let is_mounted = |harness: &wrath_adapter_sdk::testing::TestHarness, raw: &str| {
        let path = wrath_core::Path::new(raw).unwrap();
        harness.bus().paths().resolve(&path).is_some()
    };

    // Two configured Thread instances on non-default ports must never duplicate
    // configured devices under advertised mDNS names, mount extra sightings, or
    // unmount a configured router on discovery.lost@1.
    let (thread_hub, discovery, found, lost) = discovery_hub();
    let bad_thread = Arc::new(AtomicUsize::new(0));
    let thread_src = script_source("thread");
    let make_thread = |name: &str, host: &'static str, port: u16| {
        let bad = Arc::clone(&bad_thread);
        let origin = format!("http://{host}:{port}");
        script_stub_adapter(
            &thread_src,
            json!({"port": port}),
            json!({"devices": [{"name": name, "host": host, "port": port}]}),
            move |req| {
                let Some(path) = req.url.strip_prefix(&origin) else {
                    bad.fetch_add(1, Ordering::SeqCst);
                    return stub_reply(500, "");
                };
                match path {
                    "/node" => {
                        stub_reply(200, json!({"State": "leader", "NetworkName": "Home"}).to_string())
                    }
                    "/node/state" => stub_reply(200, "\"leader\""),
                    "/node/num-of-router" | "/node/leader-data" | "/node/dataset/active" => {
                        stub_reply(404, "")
                    }
                    _ => {
                        bad.fetch_add(1, Ordering::SeqCst);
                        stub_reply(404, "")
                    }
                }
            },
        )
    };
    thread_hub
        .mount_adapter(Arc::new(PairAdapter(
            make_thread("Hall", "127.0.0.1", 8082),
            make_thread("Study", "127.0.0.2", 8083),
        )))
        .await
        .unwrap();
    assert_eq!(first_fact(&thread_hub, "/thread/hall", "thread.router@1").await["state"], "leader");
    assert_eq!(first_fact(&thread_hub, "/thread/study", "thread.router@1").await["state"], "leader");

    for (fp, service_type, instance_name, ip) in [
        ("wrong-thread", "_meshcop._tcp.local", "Wrong", "127.0.0.9"),
        ("fp-hall", "_meshcop._udp.local", "Advertised OTBR", "127.0.0.1"),
        ("fp-study", "_meshcop._udp.local.", "Study", "127.0.0.2"),
        ("fp-extra", "_meshcop._udp.local", "Extra OTBR", "127.0.0.3"),
    ] {
        thread_hub
            .emit_as(
                &discovery,
                "/adapters/discovery",
                found.clone(),
                json!({
                    "fingerprint": fp,
                    "transport": "mdns",
                    "service_type": service_type,
                    "instance_name": instance_name,
                    "addresses": [ip]
                }),
            )
            .unwrap();
    }
    for (fp, service_type) in [
        ("fp-hall", "_meshcop._udp.local"),
        ("fp-study", "_meshcop._udp.local."),
    ] {
        thread_hub
            .emit_as(
                &discovery,
                "/adapters/discovery",
                lost.clone(),
                json!({"fingerprint": fp, "transport": "mdns", "service_type": service_type}),
            )
            .unwrap();
    }
    for dup in [
        "/thread/advertised-otbr",
        "/thread/extra-otbr",
        "/thread/d-127-0-0-1",
        "/thread/d-127-0-0-3",
    ] {
        assert!(
            thread_hub
                .next_fact_matching(dup, hub::schema("name@1"), Duration::from_millis(100))
                .await
                .is_err(),
            "unexpected duplicate mount {dup}"
        );
        assert!(!is_mounted(&thread_hub, dup), "unexpected mount {dup}");
    }
    assert!(is_mounted(&thread_hub, "/thread/hall"));
    assert!(is_mounted(&thread_hub, "/thread/study"));
    assert_eq!(bad_thread.load(Ordering::SeqCst), 0);
    thread_hub.shutdown();

    // Two configured IPP instances on non-default ports and paths must never
    // bind a configured mount to an mDNS fingerprint, duplicate-mount siblings
    // or extra printers, or unmount on discovery.lost@1.
    let (ipp_hub, discovery, found, lost) = discovery_hub();
    let bad_ipp = Arc::new(AtomicUsize::new(0));
    let ipp_src = script_source("ipp");
    let make_ipp = |name: &str, host: &'static str, port: u16, printer_path: &'static str| {
        let bad = Arc::clone(&bad_ipp);
        let expected_url = format!("http://{host}:{port}{printer_path}");
        let expected_uri = format!("ipp://{host}:{port}{printer_path}");
        script_stub_adapter(
            &ipp_src,
            json!({"port": port}),
            json!({"devices": [{"name": name, "host": host, "port": port, "path": printer_path}]}),
            move |req| {
                if req.url != expected_url {
                    bad.fetch_add(1, Ordering::SeqCst);
                    return stub_reply(500, "");
                }
                let body = req.body.as_deref()?;
                if !String::from_utf8_lossy(body).contains(&expected_uri) {
                    bad.fetch_add(1, Ordering::SeqCst);
                    return stub_reply(400, "");
                }
                let req_id = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                stub_reply(200, sample_ipp_response(req_id))
            },
        )
    };
    ipp_hub
        .mount_adapter(Arc::new(PairAdapter(
            make_ipp("Office", "127.0.0.1", 8631, "/printers/office"),
            make_ipp("Studio", "127.0.0.2", 8632, "/printers/studio"),
        )))
        .await
        .unwrap();
    assert_eq!(first_fact(&ipp_hub, "/ipp/office", "printer@1").await["state"], "idle");
    assert_eq!(first_fact(&ipp_hub, "/ipp/studio", "printer@1").await["state"], "idle");

    for (fp, service_type, instance_name, ip) in [
        ("wrong-ipp", "_ipps._tcp.local", "Wrong", "127.0.0.9"),
        ("fp-office", "_ipp._tcp.local.", "Advertised Laser", "127.0.0.1"),
        ("fp-studio", "_ipp._tcp.local", "Studio", "127.0.0.2"),
        ("fp-extra", "_ipp._tcp.local", "Extra Laser", "127.0.0.3"),
    ] {
        ipp_hub
            .emit_as(
                &discovery,
                "/adapters/discovery",
                found.clone(),
                json!({
                    "fingerprint": fp,
                    "transport": "mdns",
                    "service_type": service_type,
                    "instance_name": instance_name,
                    "addresses": [ip]
                }),
            )
            .unwrap();
    }
    for (fp, service_type) in [
        ("fp-office", "_ipp._tcp.local."),
        ("fp-studio", "_ipp._tcp.local"),
    ] {
        ipp_hub
            .emit_as(
                &discovery,
                "/adapters/discovery",
                lost.clone(),
                json!({"fingerprint": fp, "transport": "mdns", "service_type": service_type}),
            )
            .unwrap();
    }
    for dup in [
        "/ipp/advertised-laser",
        "/ipp/extra-laser",
        "/ipp/d-127-0-0-1",
        "/ipp/d-127-0-0-3",
    ] {
        assert!(
            ipp_hub
                .next_fact_matching(dup, hub::schema("name@1"), Duration::from_millis(100))
                .await
                .is_err(),
            "unexpected duplicate mount {dup}"
        );
        assert!(!is_mounted(&ipp_hub, dup), "unexpected mount {dup}");
    }
    assert!(is_mounted(&ipp_hub, "/ipp/office"));
    assert!(is_mounted(&ipp_hub, "/ipp/studio"));
    assert_eq!(bad_ipp.load(Ordering::SeqCst), 0);
    ipp_hub.shutdown();
}

#[tokio::test]
async fn bundled_upnp_keeps_status_only_gateway_up_when_counters_fault() {
    let desc = r#"<root><device><friendlyName>Status Only</friendlyName><serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
        <controlURL>/ctl/CmnIfCfg</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        <controlURL>IPConn</controlURL>
      </service>
    </serviceList></device></root>"#;
    let fault = "<s:Envelope><s:Body><s:Fault><faultstring>UPnPError</faultstring></s:Fault></s:Body></s:Envelope>";
    let polls = Arc::new(AtomicUsize::new(0));
    let seen_polls = Arc::clone(&polls);
    let source = script_source("upnp") + &tick_hook(3, 15_000);

    let hub = mount_script_stub(
        &source,
        json!({"port": 49001}),
        json!({"devices": [{"name": "Status Router", "host": "127.0.0.1", "description_path": "/custom/igd.xml"}]}),
        None,
        move |req| {
            let path = req.url.strip_prefix("http://127.0.0.1:49001")?;
            if req.method == "GET" && path == "/custom/igd.xml" {
                return stub_reply(200, desc);
            }
            let action = req
                .headers
                .iter()
                .find(|(k, _)| k == "soapaction")
                .and_then(|(_, v)| v.rsplit('#').next())?
                .trim_end_matches('"');
            match (path, action) {
                ("/custom/IPConn", "GetStatusInfo") => {
                    let n = seen_polls.fetch_add(1, Ordering::SeqCst);
                    let uptime = 10 + n * 15;
                    stub_reply(
                        200,
                        format!("<NewConnectionStatus>Connected</NewConnectionStatus><NewUptime>{uptime}</NewUptime>"),
                    )
                }
                ("/ctl/CmnIfCfg", "GetCommonLinkProperties") => stub_reply(
                    200,
                    "<NewWANAccessType>Ethernet</NewWANAccessType><NewPhysicalLinkStatus>Up</NewPhysicalLinkStatus>",
                ),
                (
                    "/custom/IPConn",
                    "GetExternalIPAddress",
                )
                | (
                    "/ctl/CmnIfCfg",
                    "GetTotalBytesReceived"
                    | "GetTotalBytesSent"
                    | "GetTotalPacketsReceived"
                    | "GetTotalPacketsSent",
                ) => stub_reply(500, fault),
                _ => stub_reply(404, ""),
            }
        },
    )
    .await;

    let path = "/upnp/status-router";
    for expected_uptime in [10, 25, 40, 55] {
        let fact = first_fact(&hub, path, "router.stats@1").await;
        assert_eq!(fact["connection_status"], "Connected");
        assert_eq!(fact["connected"], true);
        assert_eq!(fact["physical_link_status"], "Up");
        assert_eq!(fact["uptime_secs"], expected_uptime);
        for key in ["rx_bytes", "tx_bytes", "rx_bytes_per_sec", "tx_bytes_per_sec"] {
            assert!(fact.get(key).is_none(), "unexpected {key} in {fact}");
        }
    }
    assert_eq!(
        first_fact(&hub, path, "availability@1").await,
        json!({"status": "up"})
    );
    assert!(
        hub.next_fact_matching(path, hub::schema("availability@1"), Duration::from_millis(100))
            .await
            .is_err(),
        "status-only gateway must stay up past downAfter"
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_dlna_reads_scpd_volume_range_and_isolates_optional_rc_faults() {
    let desc = r#"<root><device><friendlyName>Custom Amp</friendlyName><serviceList>
      <service>
        <serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType>
        <controlURL>av</controlURL>
      </service>
      <service>
        <serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType>
        <SCPDURL>rc-scpd.xml</SCPDURL>
        <controlURL>rc</controlURL>
      </service>
    </serviceList></device></root>"#;
    let scpd = r#"<scpd>
      <actionList>
        <action><name>GetVolume</name><argumentList><argument><name>InstanceID</name></argument></argumentList></action>
        <action><name>SetVolume</name><argumentList><argument><name>DesiredVolume</name></argument></argumentList></action>
      </actionList>
      <serviceStateTable>
        <stateVariable sendEvents="no">
          <name>Volume</name>
          <dataType>ui2</dataType>
          <allowedValueRange><minimum>0</minimum><maximum>64</maximum><step>2</step></allowedValueRange>
        </stateVariable>
      </serviceStateTable>
    </scpd>"#;

    let volume = Arc::new(AtomicUsize::new(16));
    let ignore_set_volume = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mute_calls = Arc::new(AtomicUsize::new(0));
    let vol = Arc::clone(&volume);
    let ignore_vol = Arc::clone(&ignore_set_volume);
    let mutes = Arc::clone(&mute_calls);
    let hub = mount_script_stub(
        &script_source("dlna"),
        json!({"port": 49155}),
        json!({"devices": [{"name": "Studio", "host": "127.0.0.1", "description_path": "/dmr/device.xml"}]}),
        None,
        move |req| {
            let path = req.url.strip_prefix("http://127.0.0.1:49155")?;
            if req.method == "GET" {
                return match path {
                    "/dmr/device.xml" => stub_reply(200, desc),
                    "/dmr/rc-scpd.xml" => stub_reply(200, scpd),
                    _ => stub_reply(404, ""),
                };
            }
            let action = req
                .headers
                .iter()
                .find(|(k, _)| k == "soapaction")
                .and_then(|(_, v)| v.rsplit('#').next())?
                .trim_end_matches('"');
            let body = String::from_utf8_lossy(req.body.as_deref().unwrap_or_default());
            match (path, action) {
                ("/dmr/av", "GetTransportInfo") => {
                    stub_reply(200, "<CurrentTransportState>PLAYING</CurrentTransportState>")
                }
                ("/dmr/av", "GetPositionInfo") => stub_reply(200, "<TrackMetaData>NOT_IMPLEMENTED</TrackMetaData>"),
                ("/dmr/rc", "GetVolume") => {
                    stub_reply(200, format!("<CurrentVolume>{}</CurrentVolume>", vol.load(Ordering::SeqCst)))
                }
                ("/dmr/rc", "SetVolume") => {
                    let start = body.find("<DesiredVolume>")? + "<DesiredVolume>".len();
                    let end = body[start..].find("</DesiredVolume>")? + start;
                    let level: usize = body[start..end].parse().ok()?;
                    if !ignore_vol.load(Ordering::SeqCst) {
                        vol.store(level, Ordering::SeqCst);
                    }
                    stub_reply(200, "<SetVolumeResponse/>")
                }
                ("/dmr/rc", "GetMute" | "SetMute") => {
                    mutes.fetch_add(1, Ordering::SeqCst);
                    stub_reply(500, "<s:Fault/>")
                }
                _ => stub_reply(404, ""),
            }
        },
    )
    .await;

    let path = "/dlna/studio";
    let initial = first_fact(&hub, path, "media_player@1").await;
    assert_eq!(initial, json!({"state": "playing", "volume": 0.25}));
    let schema = hub::schema("media_player@1");
    let updated = hub
        .request(path, schema.clone(), json!({"action": "set_volume", "volume": 0.75}))
        .await
        .unwrap();
    assert_eq!(volume.load(Ordering::SeqCst), 48);
    assert_eq!(updated.payload["volume"], 0.75);
    // Nonrepresentable requests (0..64, step 2) confirm against the quantized
    // target while reporting the true physical reading (beyond the 0.01 margin).
    let rounded_up = hub
        .request(path, schema.clone(), json!({"action": "set_volume", "volume": 0.30}))
        .await
        .unwrap();
    assert_eq!(rounded_up.schema, schema);
    assert_eq!(volume.load(Ordering::SeqCst), 20);
    assert_eq!(rounded_up.payload["volume"], 0.3125);
    let rounded_down = hub
        .request(path, schema.clone(), json!({"action": "set_volume", "volume": 0.296}))
        .await
        .unwrap();
    assert_eq!(rounded_down.schema, schema);
    assert_eq!(volume.load(Ordering::SeqCst), 18);
    assert_eq!(rounded_down.payload["volume"], 0.2813);
    // Staying on the adjacent step (18/64) must not confirm a request for 20/64.
    ignore_set_volume.store(true, Ordering::SeqCst);
    let stuck = hub
        .request(path, schema.clone(), json!({"action": "set_volume", "volume": 0.30}))
        .await
        .unwrap();
    assert_eq!(stuck.schema, hub::schema("adapter.error@1"));
    assert_eq!(stuck.payload["code"], "not_confirmed");
    assert_eq!(volume.load(Ordering::SeqCst), 18);
    let refused = hub
        .request(path, schema, json!({"action": "mute"}))
        .await
        .unwrap();
    assert_eq!(refused.schema, hub::schema("adapter.error@1"));
    assert_eq!(refused.payload["code"], "unsupported_capability");
    assert_eq!(mute_calls.load(Ordering::SeqCst), 0);
    hub.shutdown();

    // Without SCPD, SOAP faults on optional GetVolume and GetMute keep the renderer up.
    let no_scpd_desc = r#"<root><device><friendlyName>Basic</friendlyName><serviceList>
      <service><serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType><controlURL>/av</controlURL></service>
      <service><serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType><controlURL>/rc</controlURL></service>
    </serviceList></device></root>"#;
    let fault = "<s:Envelope><s:Body><s:Fault><faultstring>Invalid Action</faultstring></s:Fault></s:Body></s:Envelope>";
    let basic_hub = mount_script_stub(
        &script_source("dlna"),
        json!({"port": 8200}),
        json!({"devices": [{"name": "Basic", "host": "127.0.0.1"}]}),
        None,
        move |req| {
            let path = req.url.strip_prefix("http://127.0.0.1:8200")?;
            if req.method == "GET" && path == "/description.xml" {
                return stub_reply(200, no_scpd_desc);
            }
            let action = req
                .headers
                .iter()
                .find(|(k, _)| k == "soapaction")
                .and_then(|(_, v)| v.rsplit('#').next())?
                .trim_end_matches('"');
            match (path, action) {
                ("/av", "GetTransportInfo") => {
                    stub_reply(200, "<CurrentTransportState>PLAYING</CurrentTransportState>")
                }
                ("/av", "GetPositionInfo") => stub_reply(500, fault),
                ("/rc", "GetVolume" | "GetMute") => stub_reply(500, fault),
                _ => stub_reply(404, ""),
            }
        },
    )
    .await;
    assert_eq!(
        first_fact(&basic_hub, "/dlna/basic", "media_player@1").await,
        json!({"state": "playing"})
    );
    assert_eq!(
        first_fact(&basic_hub, "/dlna/basic", "availability@1").await,
        json!({"status": "up"})
    );
    basic_hub.shutdown();

    // Off-host or traversal SCPDURL values are refused before any fetch.
    for bad in ["http://192.0.2.99/scpd.xml", "/dmr/../secret.xml"] {
        let extra = Arc::new(AtomicUsize::new(0));
        let seen_extra = Arc::clone(&extra);
        let bad_desc = format!(
            "<root><device><serviceList>\
             <service><serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType><controlURL>/av</controlURL></service>\
             <service><serviceType>urn:schemas-upnp-org:service:RenderingControl:1</serviceType><SCPDURL>{bad}</SCPDURL><controlURL>/rc</controlURL></service>\
             </serviceList></device></root>"
        );
        let bad_hub = mount_script_stub(
            &script_source("dlna"),
            json!({"port": 8200}),
            json!({"devices": [{"name": "Bad", "host": "127.0.0.1"}]}),
            None,
            move |req| {
                if req.method == "GET" && req.url == "http://127.0.0.1:8200/description.xml" {
                    return stub_reply(200, bad_desc.clone());
                }
                seen_extra.fetch_add(1, Ordering::SeqCst);
                stub_reply(500, "")
            },
        )
        .await;
        assert_eq!(
            first_fact(&bad_hub, "/dlna/bad", "availability@1").await,
            json!({"status": "down"}),
            "SCPDURL {bad}"
        );
        assert_eq!(extra.load(Ordering::SeqCst), 0, "must never fetch {bad}");
        bad_hub.shutdown();
    }
}

#[tokio::test]
async fn bundled_dlna_and_upnp_ignore_ssdp_sightings_and_loss() {
    let is_mounted = |harness: &wrath_adapter_sdk::testing::TestHarness, raw: &str| {
        let path = wrath_core::Path::new(raw).unwrap();
        harness.bus().paths().resolve(&path).is_some()
    };
    let dlna_desc = "<root><device><friendlyName>Player</friendlyName><serviceList>\
        <service><serviceType>urn:schemas-upnp-org:service:AVTransport:1</serviceType><controlURL>av</controlURL></service>\
        </serviceList></device></root>";
    let dlna_st = "urn:schemas-upnp-org:device:MediaRenderer:1";

    // Two configured DLNA instances on non-default ports and description paths
    // must not duplicate-mount each other or unconfigured SSDP sightings.
    let (dlna_hub, discovery, found, lost) = discovery_hub();
    let bad_dlna = Arc::new(AtomicUsize::new(0));
    let living_playing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let bad_a = Arc::clone(&bad_dlna);
    let playing_a = Arc::clone(&living_playing);
    let dlna_src = script_source("dlna");
    let inst_a = script_stub_adapter(
        &dlna_src,
        json!({"port": 49152}),
        json!({"devices": [{"name": "Living", "host": "127.0.0.1", "port": 49152, "description_path": "/dmr/living.xml"}]}),
        move |req| {
            let Some(path) = req.url.strip_prefix("http://127.0.0.1:49152") else {
                bad_a.fetch_add(1, Ordering::SeqCst);
                return stub_reply(500, "");
            };
            match (req.method.as_str(), path) {
                ("GET", "/dmr/living.xml") => stub_reply(200, dlna_desc),
                ("POST", "/dmr/av") => {
                    let action = req
                        .headers
                        .iter()
                        .find(|(k, _)| k == "soapaction")
                        .and_then(|(_, v)| v.rsplit('#').next())?
                        .trim_end_matches('"');
                    match action {
                        "Play" => {
                            playing_a.store(true, Ordering::SeqCst);
                            stub_reply(200, "<PlayResponse/>")
                        }
                        "GetTransportInfo" => {
                            let state = if playing_a.load(Ordering::SeqCst) { "PLAYING" } else { "STOPPED" };
                            stub_reply(200, format!("<CurrentTransportState>{state}</CurrentTransportState>"))
                        }
                        _ => stub_reply(200, "<TrackMetaData>NOT_IMPLEMENTED</TrackMetaData>"),
                    }
                }
                _ => {
                    bad_a.fetch_add(1, Ordering::SeqCst);
                    stub_reply(404, "")
                }
            }
        },
    );
    let bad_b = Arc::clone(&bad_dlna);
    let inst_b = script_stub_adapter(
        &dlna_src,
        json!({"port": 49153}),
        json!({"devices": [{"name": "Bedroom", "host": "127.0.0.2", "port": 49153, "description_path": "/dmr/bedroom.xml"}]}),
        move |req| {
            let Some(path) = req.url.strip_prefix("http://127.0.0.2:49153") else {
                bad_b.fetch_add(1, Ordering::SeqCst);
                return stub_reply(500, "");
            };
            match (req.method.as_str(), path) {
                ("GET", "/dmr/bedroom.xml") => stub_reply(200, dlna_desc),
                ("POST", "/dmr/av") => {
                    stub_reply(200, "<CurrentTransportState>STOPPED</CurrentTransportState>")
                }
                _ => {
                    bad_b.fetch_add(1, Ordering::SeqCst);
                    stub_reply(404, "")
                }
            }
        },
    );
    dlna_hub.mount_adapter(Arc::new(PairAdapter(inst_a, inst_b))).await.unwrap();
    assert_eq!(first_fact(&dlna_hub, "/dlna/living", "media_player@1").await["state"], "idle");
    assert_eq!(first_fact(&dlna_hub, "/dlna/bedroom", "media_player@1").await["state"], "idle");

    for (fp, ip, loc) in [
        ("fp-living", "127.0.0.1", "http://127.0.0.1:49152/dmr/living.xml"),
        ("fp-other", "127.0.0.1", "http://127.0.0.1:49152/other/dmr.xml"),
        ("fp-port", "127.0.0.1", "http://127.0.0.1:9999/other.xml"),
        ("fp-trav", "127.0.0.1", "http://127.0.0.1:49152/dmr/../secret.xml"),
        ("fp-extra", "127.0.0.3", "http://127.0.0.3:49152/dmr/extra.xml"),
        ("fp-evil", "127.0.0.1", "http://192.0.2.99:49152/evil.xml"),
    ] {
        dlna_hub
            .emit_as(
                &discovery,
                "/adapters/discovery",
                found.clone(),
                json!({
                    "fingerprint": fp,
                    "transport": "ssdp",
                    "service_type": dlna_st,
                    "addresses": [ip],
                    "location": loc
                }),
            )
            .unwrap();
    }
    dlna_hub
        .emit_as(
            &discovery,
            "/adapters/discovery",
            lost,
            json!({"fingerprint": "fp-living", "transport": "ssdp", "service_type": dlna_st}),
        )
        .unwrap();
    for dup in ["/dlna/d-127-0-0-1", "/dlna/d-127-0-0-3"] {
        assert!(
            dlna_hub
                .next_fact_matching(dup, hub::schema("name@1"), Duration::from_millis(100))
                .await
                .is_err(),
            "unexpected duplicate mount {dup}"
        );
        assert!(!is_mounted(&dlna_hub, dup), "unexpected mount {dup}");
    }
    assert_eq!(
        dlna_hub
            .request("/dlna/living", hub::schema("media_player@1"), json!({"action": "play"}))
            .await
            .unwrap()
            .payload["state"],
        "playing"
    );
    assert!(is_mounted(&dlna_hub, "/dlna/living"));
    assert!(is_mounted(&dlna_hub, "/dlna/bedroom"));
    assert_eq!(bad_dlna.load(Ordering::SeqCst), 0);
    dlna_hub.shutdown();

    // Two configured UPnP instances on non-default ports and description paths
    // similarly ignore passive SSDP sightings.
    let upnp_desc = "<root><device><friendlyName>Router</friendlyName><serviceList>\
        <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>ip</controlURL></service>\
        </serviceList></device></root>";
    let upnp_st = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
    let (upnp_hub, discovery, found, lost) = discovery_hub();
    let bad_upnp = Arc::new(AtomicUsize::new(0));
    let upnp_src = script_source("upnp");
    let make_upnp = |name: &str, host: &'static str, port: u16, desc_path: &'static str| {
        let bad = Arc::clone(&bad_upnp);
        let origin = format!("http://{host}:{port}");
        let ctl = "/igd/ip";
        script_stub_adapter(
            &upnp_src,
            json!({"port": port}),
            json!({"devices": [{"name": name, "host": host, "port": port, "description_path": desc_path}]}),
            move |req| {
                let Some(path) = req.url.strip_prefix(&origin) else {
                    bad.fetch_add(1, Ordering::SeqCst);
                    return stub_reply(500, "");
                };
                if req.method == "GET" && path == desc_path {
                    return stub_reply(200, upnp_desc);
                }
                if req.method == "POST" && path == ctl {
                    return stub_reply(200, "<NewConnectionStatus>Connected</NewConnectionStatus>");
                }
                bad.fetch_add(1, Ordering::SeqCst);
                stub_reply(404, "")
            },
        )
    };
    upnp_hub
        .mount_adapter(Arc::new(PairAdapter(
            make_upnp("Main", "127.0.0.1", 49000, "/igd/main.xml"),
            make_upnp("Backup", "127.0.0.2", 49001, "/igd/backup.xml"),
        )))
        .await
        .unwrap();
    assert_eq!(first_fact(&upnp_hub, "/upnp/main", "router.stats@1").await["connected"], true);
    assert_eq!(first_fact(&upnp_hub, "/upnp/backup", "router.stats@1").await["connected"], true);
    for (fp, ip, loc) in [
        ("fp-main", "127.0.0.1", "http://127.0.0.1:49000/igd/main.xml"),
        ("fp-other", "127.0.0.1", "http://127.0.0.1:49000/other/igd.xml"),
        ("fp-port", "127.0.0.1", "http://127.0.0.1:9999/other.xml"),
        ("fp-trav", "127.0.0.1", "http://127.0.0.1:49000/igd/../secret.xml"),
        ("fp-extra", "127.0.0.3", "http://127.0.0.3:49000/igd/extra.xml"),
        ("fp-evil", "127.0.0.1", "http://192.0.2.99:49000/evil.xml"),
    ] {
        upnp_hub
            .emit_as(
                &discovery,
                "/adapters/discovery",
                found.clone(),
                json!({
                    "fingerprint": fp,
                    "transport": "ssdp",
                    "service_type": upnp_st,
                    "addresses": [ip],
                    "location": loc
                }),
            )
            .unwrap();
    }
    upnp_hub
        .emit_as(
            &discovery,
            "/adapters/discovery",
            lost,
            json!({"fingerprint": "fp-main", "transport": "ssdp", "service_type": upnp_st}),
        )
        .unwrap();
    for dup in ["/upnp/d-127-0-0-1", "/upnp/d-127-0-0-3"] {
        assert!(
            upnp_hub
                .next_fact_matching(dup, hub::schema("name@1"), Duration::from_millis(100))
                .await
                .is_err(),
            "unexpected duplicate mount {dup}"
        );
        assert!(!is_mounted(&upnp_hub, dup), "unexpected mount {dup}");
    }
    assert!(is_mounted(&upnp_hub, "/upnp/main"));
    assert!(is_mounted(&upnp_hub, "/upnp/backup"));
    assert_eq!(bad_upnp.load(Ordering::SeqCst), 0);
    upnp_hub.shutdown();
}

#[tokio::test]
async fn bundled_sonos_encodes_soap_and_reads_back_volume() {
    let source = script_source("sonos")
        + r#"
    let volume=35;
    ctx.http.fetch=async r=>{
        if(r.method!=="POST" || !r.body.includes("<InstanceID>0</InstanceID>")) throw Error("bad SOAP");
        if(r.headers.SOAPACTION.endsWith('#SetVolume"') && r.path==="/MediaRenderer/RenderingControl/Control" &&
          r.body.includes("<DesiredVolume>48</DesiredVolume>")) volume=48;
        return {ok:true,text:"<CurrentTransportState>PAUSED_PLAYBACK</CurrentTransportState><CurrentVolume>"+volume+"</CurrentVolume><CurrentMute>0</CurrentMute>"};
    };"#;
    let hub = mount_script(
        &source,
        vault_broker("sonos", &[]),
        json!({"devices":[{"host":"127.0.0.1","speaker_id":"RINCON_1"}]}),
    )
    .await;
    let path = "/sonos/speakers/RINCON_1";
    assert_eq!(
        first_fact(&hub, path, "media_player@1").await,
        json!({"state":"paused","volume":0.35,"muted":false})
    );
    let reply = hub
        .request(
            path,
            hub::schema("media_player@1"),
            json!({"action":"set_volume","volume":0.48}),
        )
        .await
        .unwrap();
    assert_eq!(reply.payload["volume"], 0.48);
    hub.shutdown();
}

#[tokio::test]
async fn bundled_bambu_requests_full_report_and_merges_deltas() {
    let source = script_source("bambu")
        + r#"
    let step=0;
    ctx.stream={ open:async()=>{},write:async p=>{if(p.pushing.command==="pushall" && p.pushing.sequence_id==="1") step=1;},
      read:async()=>{if(step===1){step++;return {print:{gcode_state:"RUNNING",mc_percent:12,device:{ctc:{info:{temp:36}}}}};}
        if(step===2){step++;return {print:{bed_temper:41,layer_num:7}};}
        if(step===3){step++;return {print:{device:{ctc:{info:{temp:null}}}}};}
        if(step===4){step++;return {print:{chamber_temper:0,device:{ctc:{info:{temp:(50 << 16) | 37}}}}};}
        if(step===5){step++;return {print:{chamber_temper:38}};}
        if(step===6){step++;return {print:{device:{ctc:{info:{temp:65535}}},chamber_temper:"39.5"}};}
        if(step===7){step++;return {print:{device:{ctc:{info:{temp:0}}},chamber_temper:36}};}
        if(step===8){step++;return {print:{device:{ctc:{info:{temp:(50 << 16)}}},chamber_temper:35}};}
        if(step===9){step++;return {print:{device:{ctc:{info:{temp:0}}}}};}
        await ctx.clock.sleep(1000);return null;}};
    "#;
    let hub = mount_script(
        &source,
        vault_broker("bambu", &[]),
        json!({"devices":[{"host":"127.0.0.1","serial":"01SN","name":"Printer"}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/bambu/01sn/bed-temperature", "temperature@1").await["celsius"],
        41
    );
    let job = first_fact(&hub, "/bambu/01sn/printer", "printer3d@1").await;
    assert_eq!(job["state"], "printing");
    assert_eq!(job["progress_percent"], 12);
    for expected in [36, 37, 38] {
        let reading = first_fact(&hub, "/bambu/01sn/chamber-temperature", "temperature@1").await;
        assert_eq!(reading["celsius"], expected);
    }
    let fallback = first_fact(&hub, "/bambu/01sn/chamber-temperature", "temperature@1").await;
    assert_eq!(fallback["celsius"], 39.5);
    for expected in [36, 35, 0] {
        let reading = first_fact(&hub, "/bambu/01sn/chamber-temperature", "temperature@1").await;
        assert_eq!(reading["celsius"], expected);
    }
    hub.shutdown();
}

#[tokio::test]
async fn bundled_bambu_merges_readings_and_sparse_tray_updates() {
    let source = script_source("bambu")
        + r#"
    const reports = [
      {gcode_state:"RUNNING",mc_percent:1,mc_remaining_time:70,stg_cur:2,print_type:"cloud",
       "3D":{layer_num:2,total_layer_num:200},spd_lvl:2,spd_mag:100,
       nozzle_temper:218,nozzle_target_temper:220,bed_target_temper:60,
       nozzle_type:"HX01",nozzle_diameter:"0.4",wifi_signal:"-48dBm",
       cooling_fan_speed:"7",big_fan1_speed:"0",big_fan2_speed:"10",heatbreak_fan_speed:"15",
       sdcard:true,ipcam:{timelapse:"enable",rtsp_url:"private"},gcode_file:"private",
       print_error:46,hms:[{attr:1,code:2}],
       ams:{tray_now:"6",ams_exist_bits:"2",tray_exist_bits:"50",ams:[{id:"1",temp:"26.9",humidity:"2",humidity_raw:"32",
         tray:[{id:"2",tray_type:"PLA",tray_color:"FF8800FF",remain:73,tag_uid:"private"},
               {id:"0",tray_type:"PETG",remain:-1}]}]}},
      {layer_num:3,print_error:0,hms:[],wifi_signal:"",cooling_fan_speed:"16",big_fan1_speed:false,lights_report:{},
       ams:{ams:[{id:"1",tray:[{id:"2",remain:9}]}]}},
      {ams:{tray_now:"4",ams:[]}},
      {ams:{tray_now:"255",ams:[{id:"1",tray:[{id:"2",tray_type:""}]}]}},
      {ams:{tray_exist_bits:"0"},sdcard:false,ipcam:{timelapse:"disable"}}
    ];
    ctx.stream={open:async()=>{},write:async()=>{},read:async()=>{
      if(reports.length) return {print:reports.shift()};
      await ctx.clock.sleep(1000);return null;
    }};
    "#;
    let hub = mount_script(
        &source,
        vault_broker("bambu", &[]),
        json!({"devices":[{"host":"127.0.0.1","serial":"01SN","name":"Printer"}]}),
    )
    .await;
    let path = "/bambu/01sn/printer";
    let job = first_fact(&hub, path, "printer3d@1").await;
    assert_eq!(job, json!({
        "state":"printing","progress_percent":1,"remaining_minutes":70,
        "layer":2,"total_layers":200,"speed":"standard","speed_percent":100,
        "nozzle_target_celsius":220,"bed_target_celsius":60,"nozzle_type":"HX01",
        "nozzle_diameter_mm":0.4,"sd_card_present":true,"timelapse_enabled":true,
        "part_fan_percent":47,"aux_fan_percent":0,"chamber_fan_percent":67,"heatbreak_fan_percent":100,
        "has_print_error":true,"hms_errors":[{"attr":1,"code":2}],
        "ams":[{"unit":1,"slot":0,"filament":"PETG","active":false},
               {"unit":1,"slot":2,"filament":"PLA","color":"FF8800FF","remaining_percent":73,"low":false,"active":true}]
    }));
    let delta = first_fact(&hub, path, "printer3d@1").await;
    assert_eq!(delta["layer"], 3);
    assert_eq!(delta["part_fan_percent"], 47);
    assert_eq!(delta["ams"][0], job["ams"][0]);
    assert_eq!(delta["ams"][1]["remaining_percent"], 9);
    assert_eq!(delta["ams"][1]["low"], true);
    assert_eq!(delta["has_print_error"], false);
    assert_eq!(delta["hms_errors"], json!([]));
    let switched = first_fact(&hub, path, "printer3d@1").await;
    assert_eq!(switched["ams"][0]["active"], true);
    assert_eq!(switched["ams"][1]["active"], false);
    let removed = first_fact(&hub, path, "printer3d@1").await;
    assert_eq!(removed["ams"], json!([job["ams"][0]]));
    let unloaded = first_fact(&hub, path, "printer3d@1").await;
    assert_eq!(unloaded["ams"], json!([]));
    assert_eq!(unloaded["sd_card_present"], false);
    assert_eq!(unloaded["timelapse_enabled"], false);
    hub.shutdown();
}

#[tokio::test]
async fn bundled_bambu_mounts_only_reported_ams_sensors_and_removes_disconnected_units() {
    let source = script_source("bambu")
        + r#"
    const reports = [
      {gcode_state:"IDLE",ams:{ams_exist_bits:"5",ams:[
        {id:"2",temp:"26.9",humidity:"2",humidity_raw:"32"},
        {id:"0",temp:"25.5",humidity:"3"},
        {id:"1",temp:"30",humidity_raw:"44"}
      ]}},
      {ams:{ams:[{id:"1",temp:"31",humidity_raw:"45"},{id:"2",humidity_raw:"0"}]}},
      {ams:{ams_exist_bits:"4"},lights_report:[{node:"chamber_light",mode:"off"}]},
      {__drop:true},
      {gcode_state:"IDLE",ams:{ams_exist_bits:"4",ams:[{id:"2",temp:"27.0"}]}}
    ];
    const realSleep=ctx.clock.sleep; let ticks=0;
    ctx.clock={now:()=>++ticks*1e9,sleep:realSleep};
    ctx.stream={open:async()=>{},write:async()=>{},read:async()=>{
      if(!reports.length){await ctx.clock.sleep(1000);return null;}
      const next=reports.shift();
      if(next.__drop) throw Error("disconnect");
      return {print:next};
    }};
    "#;
    let hub = mount_script(
        &source,
        vault_broker("bambu", &[]),
        json!({"devices":[{"host":"127.0.0.1","serial":"01SN","name":"Printer"}]}),
    )
    .await;
    let temp = first_fact(&hub, "/bambu/01sn/ams-2-temperature", "temperature@1").await;
    assert_eq!(temp["celsius"], 26.9);
    for expected in [32, 0] {
        let rh = first_fact(&hub, "/bambu/01sn/ams-2-humidity", "humidity@1").await;
        assert_eq!(rh["percent"], expected);
    }
    let removed = first_fact(&hub, "/bambu/01sn/ams-0-temperature", "temperature@1").await;
    assert_eq!(removed["celsius"], 25.5);
    first_fact(&hub, "/bambu/01sn/chamber-light", "switch@1").await;
    let mounted = |leaf: &str| {
        let path = wrath_core::Path::new(format!("/bambu/01sn/{leaf}")).unwrap();
        hub.bus().paths().resolve(&path).is_some()
    };
    assert!(!mounted("ams-0-temperature"));
    assert!(!mounted("ams-1-temperature"));
    assert!(mounted("ams-2-humidity"));
    assert!(mounted("ams-2-temperature"));
    let initial_up = first_fact(&hub, "/bambu/01sn/ams-2-temperature", "availability@1").await;
    assert_eq!(initial_up["status"], "up");
    let down = first_fact(&hub, "/bambu/01sn/ams-2-temperature", "availability@1").await;
    assert_eq!(down["status"], "down");
    let up = first_fact(&hub, "/bambu/01sn/ams-2-temperature", "availability@1").await;
    assert_eq!(up["status"], "up");
    let recovered = first_fact(&hub, "/bambu/01sn/ams-2-temperature", "temperature@1").await;
    assert_eq!(recovered["celsius"], 27.0);
    hub.shutdown();
}

#[tokio::test]
async fn bundled_ev_checks_limits_and_normalizes_meter_units() {
    let source = script_source("ev")
        + r#"
    ctx.http.fetch=async r=>{
        if(r.path!=="/status") throw Error("unexpected path");
        return {ok:true,json:()=>({state:3,amp:12500,voltage:230,session_energy:1530,total_energy:70})};
    };
    const limit=amps=>command({trait:"ev_charger",payload:{max_amps:amps}},{max_amps:32});
    let refused=false;
    try{limit(33);}catch{refused=true;}
    if(!refused || limit(16).amps!==16) throw Error("limit");
    "#;
    let hub = mount_script(
        &source,
        vault_broker("ev", &[]),
        json!({"devices":[{"host":"127.0.0.1","name":"Charger"}]}),
    )
    .await;
    let state = first_fact(&hub, "/ev/charger/1", "ev_charger@1").await;
    assert_eq!(state["session_kwh"], 1.53);
    assert_eq!(state["current_amps"], 12.5);
    assert_eq!(
        first_fact(&hub, "/ev/charger/1/power", "power@1").await["watts"],
        2875
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_ocpp_replies_to_calls_and_keeps_connector_state() {
    let source = script_source("ev")
        + r#"
        const frames=[
           [2,"boot","BootNotification",{}],
           [2,"tx","StartTransaction",{connectorId:2}],
           [2,"meter","MeterValues",{connectorId:2,meterValue:[{sampledValue:[
                {measurand:"Power.Active.Import",value:"7.2",unit:"kW"},
                {value:"12500",unit:"Wh"}
           ]}]}]
        ];
        let index=0;
        ctx.stream={open:async()=>{}, read:async()=>{
            if(index<frames.length)return frames[index];
            await ctx.clock.sleep(2000);
        }, write:async msg=>{
            if(msg[0]!==3 || msg[1]!==frames[index][1])throw Error("invalid response");
            if(index===0 && msg[2].interval!==45)throw Error("heartbeat");
            if(index===1 && msg[2].transactionId!==1)throw Error("transaction");
            index++;
        }};
    "#;
    let hub = mount_script(
        &source,
        vault_broker("ev", &[]),
        json!({"devices":[{"transport":"ocpp","heartbeat_interval_secs":45}]}),
    )
    .await;
    assert_eq!(
        first_fact(&hub, "/ev/charger/2", "ev_charger@1").await["transaction_active"],
        true
    );
    assert_eq!(
        first_fact(&hub, "/ev/charger/2/power", "power@1").await["watts"],
        7200
    );
    assert_eq!(
        first_fact(&hub, "/ev/charger/2/energy", "energy@1").await["kwh"],
        12.5
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_reolink_binds_stills_to_the_configured_channel() {
    let source = script_source("frigate")
        + r#"
        ctx.http.fetch=async r=>{
            if(r.method!=="POST" || r.path!=="/cgi-bin/api.cgi?cmd=GetDevInfo&channel=2" ||
                r.body[1].param.channel!==2)throw Error("unexpected poll");
            return {ok:true,json:()=>[
                {cmd:"GetDevInfo",code:0,value:{DevInfo:{name:"Porch"}}},
                {cmd:"GetEvents",code:0,value:{visitor:{alarm_state:1},ai:{people:{alarm_state:1}}}}
            ]};
        };
    "#;
    let hub = mount_script(
        &source,
        vault_broker("frigate", &[]),
        json!({"devices":[{"backend":"reolink","channel":2,"authenticated":true}]}),
    )
    .await;
    let path = "/frigate/cameras/porch";
    let ring = first_fact(&hub, path, "doorbell.ring@1").await;
    assert!(ring["ring_id"].is_string());
    assert_eq!(
        first_fact(&hub, path, "detection@1").await["kind"],
        "person"
    );
    let still = first_fact(&hub, path, "camera.snapshot@1").await;
    assert_eq!(still["requires_auth"], true);
    assert_eq!(still["query"], json!(["cmd=Snap", "channel=2"]));
    hub.shutdown();
}

#[tokio::test]
async fn bundled_reolink_floodlight_follows_commands_and_the_cameras_own_reading() {
    // The camera's reading lags a command by one poll, and it refuses 13 %.
    let source = script_source("frigate")
        + r#"
        const led={state:0,bright:50};let late=null;
        ctx.http.fetch=async r=>({ok:true,json:()=>r.body.map(({cmd,param})=>{
            if(cmd==="GetDevInfo")return {cmd,code:0,value:{DevInfo:{name:"Porch"}}};
            if(cmd==="SetWhiteLed"){
                if(param.WhiteLed.channel!==2)throw Error("wrong channel");
                if(param.WhiteLed.bright===13)return {cmd,code:1,error:{rspCode:-1}};
                late=param.WhiteLed;
                return {cmd,code:0,value:{rspCode:200}};
            }
            if(cmd==="GetWhiteLed"){
                const value={WhiteLed:{...led}};
                Object.assign(led,late);
                return {cmd,code:0,value};
            }
            return {cmd,code:1,error:{rspCode:-9}};
        })});
    "#;
    let hub = mount_script(
        &source,
        vault_broker("frigate", &[]),
        json!({"devices":[{"backend":"reolink","channel":2}]}),
    )
    .await;
    let path = "/frigate/floodlight";
    assert_eq!(first_fact(&hub, path, "switch@1").await["on"], false);
    let on = hub
        .request(path, hub::schema("switch@1"), json!({"on":true}))
        .await
        .unwrap();
    assert_eq!(on.payload["on"], true);
    let bright = hub
        .request(path, hub::schema("brightness@1"), json!({"level":0.8}))
        .await
        .unwrap();
    assert_eq!(bright.payload["level"], 0.8, "{bright:?}");
    let refused = hub
        .request(path, hub::schema("brightness@1"), json!({"level":0.13}))
        .await;
    assert!(
        refused.is_err() || refused.as_ref().unwrap().payload["ok"] == false,
        "{refused:?}"
    );
    hub.shutdown();
}

#[tokio::test]
async fn bundled_reolink_floodlight_reading_lets_a_battery_camera_sleep() {
    // Asleep for two polls, then awake for two: one reading at the start and one for the wake.
    // Time jumps past the wait between polls. The fifth poll rings the doorbell only if that is all the light was asked.
    let source = script_source("frigate")
        + r#"
        let polls=0,asked=0,now=1e12;
        ctx.clock.now=()=>now+=20000;
        ctx.http.fetch=async r=>polls===5?new Promise(()=>{}):({ok:true,json:()=>r.body.map(({cmd})=>{
            if(cmd==="GetDevInfo")return {cmd,code:0,value:{DevInfo:{name:"Porch"}}};
            if(cmd==="GetEvents"){
                polls++;
                return {cmd,code:0,value:{visitor:{alarm_state:polls===5&&asked===2?1:0}}};
            }
            if(cmd==="GetChannelstatus")
                return {cmd,code:0,value:{status:[{channel:0,sleep:0},{channel:2,sleep:polls<3?1:0}]}};
            if(cmd==="GetWhiteLed"){
                asked++;
                return {cmd,code:0,value:{WhiteLed:{state:0,bright:50}}};
            }
            return {cmd,code:1,error:{rspCode:-9}};
        })});
    "#;
    let hub = mount_script(
        &source,
        vault_broker("frigate", &[]),
        json!({"devices":[{"backend":"reolink","channel":2}]}),
    )
    .await;
    let ring = first_fact(&hub, "/frigate/cameras/porch", "doorbell.ring@1").await;
    assert!(ring["ring_id"].is_string());
    hub.shutdown();
}

/// A receive-only MQTT plugin: one exact topic chosen in its settings, messages delivered by
/// the hub through `ctx.mqtt.recv()`, and no socket of its own. Also the shared DSMR helper.
mod mqtt_capability {
    use super::{hub, signed_dsmr};

    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::json;
    use wrath_adapter_vault::{EgressBroker, VaultStore};
    use wrath_core::AdapterStatus;
    use wrath_plugin_host::kv::MemoryKv;
    use wrath_plugin_host::{ScriptAdapter, ScriptPackage};

    const SPEC: &str = r#"
export const spec = {
  id: "custom-mqtt", name: "Custom meter", category: "energy",
  summary: "Reads a smart meter from one MQTT topic.",
  capabilities: { mqtt: { topicField: "topic" } },
  profiles: { meter: ["power"] },
  fields: [{ key: "topic", label: "MQTT topic", kind: "text", required: true }],
};
"#;

    fn source(spec: &str, run: &str) -> String {
        format!(
            r#"{spec}
            export async function run(ctx) {{
                function check(b) {{ if (!b) throw Error("check failed"); }}
                {run}
            }}
            "#
        )
    }

    fn compile(spec: &str) -> Result<ScriptPackage, String> {
        ScriptPackage::compile(&source(spec, ""), None).map_err(|e| e.to_string())
    }

    fn signed(body: &str) -> String {
        String::from_utf8(signed_dsmr(body.as_bytes())).unwrap()
    }

    fn telegram() -> String {
        signed(concat!(
            "/TST5\r\n\r\n",
            "1-0:1.8.1(000123.500*kWh)\r\n",
            "1-0:1.8.2(000001.000*kWh)\r\n",
            "1-0:2.8.0(000010.000*kWh)\r\n",
            "1-0:1.7.0(01.230*kW)\r\n",
            "1-0:2.7.0(00.000*kW)\r\n",
            "!"
        ))
    }

    /// Run the script to completion under the real supervisor. A failed check fails the adapter.
    async fn finish(source: &str, input: Option<Vec<u8>>) -> Result<(), String> {
        let script = ScriptPackage::compile(source, None).map_err(|e| e.to_string())?;
        let mut adapter = ScriptAdapter::new(
            script,
            Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory()))),
            Arc::new(MemoryKv::new()),
            json!({ "topic": "meters/p1" }),
        );
        if let Some(frame) = input {
            adapter = adapter.with_tcp_input(move || {
                let frame = frame.clone();
                async move { Some(frame) }
            });
        }
        let harness = hub::hub();
        let handle = harness.mount_adapter(Arc::new(adapter)).await.unwrap();
        let outcome = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match harness.supervisor().status(&handle.principal) {
                    Some(AdapterStatus::Failed { message }) => return Err(message),
                    Some(AdapterStatus::Stopped) => return Ok(()),
                    _ => tokio::task::yield_now().await,
                }
            }
        })
        .await
        .expect("script did not finish");
        harness.shutdown();
        outcome
    }

    #[test]
    fn an_mqtt_capability_compiles_to_a_receive_only_local_plugin() {
        let script = compile(SPEC).unwrap();
        assert_eq!(script.mqtt_topic_field(), Some("topic"));
        let derived = script.derived();
        assert_eq!(derived.mqtt_topic_field.as_deref(), Some("topic"));
        assert!(derived.is_tcp());
        assert_eq!(
            derived.connection(),
            wrath_plugin_host::manifest::Connection::Local
        );
        assert!(derived.http.oauth.is_none() && derived.secret_fields.is_empty());

        // topicField defaults to "topic".
        let default = SPEC.replace("{ topicField: \"topic\" }", "{}");
        assert_eq!(compile(&default).unwrap().mqtt_topic_field(), Some("topic"));
        // Any top-level text field can hold the topic.
        let renamed = SPEC
            .replace("topicField: \"topic\"", "topicField: \"meter_topic\"")
            .replace("key: \"topic\"", "key: \"meter_topic\"");
        assert_eq!(
            compile(&renamed).unwrap().mqtt_topic_field(),
            Some("meter_topic")
        );
        // Other transports never carry one.
        let udp = SPEC.replace("mqtt: { topicField: \"topic\" }", "udp: { port: 5000 }");
        assert_eq!(compile(&udp).unwrap().mqtt_topic_field(), None);
    }

    #[test]
    fn mqtt_never_mixes_with_internet_or_another_transport() {
        for caps in [
            "mqtt: { topicField: \"topic\" }, egressHosts: [\"api.example.org\"]",
            "mqtt: { topicField: \"topic\" }, cloudHttp: { baseUrl: \"https://api.example.org\" }",
            "mqtt: { topicField: \"topic\" }, lanHttp: { port: 80 }",
            "mqtt: { topicField: \"topic\" }, tcp: { port: 1502 }",
        ] {
            let spec = SPEC.replace("mqtt: { topicField: \"topic\" }", caps);
            let error = compile(&spec).unwrap_err();
            assert!(
                error.contains("local and internet access cannot mix"),
                "{caps}: {error}"
            );
        }
    }

    #[test]
    fn the_topic_field_must_be_a_declared_top_level_text_field() {
        let missing = SPEC.replace("topicField: \"topic\"", "topicField: \"nowhere\"");
        assert!(compile(&missing).unwrap_err().contains("topicField"));
        let number = SPEC.replace("kind: \"text\"", "kind: \"number\"");
        assert!(compile(&number).unwrap_err().contains("topicField"));
        let secret = SPEC.replace("kind: \"text\"", "kind: \"secret\"");
        assert!(compile(&secret).is_err());
        let no_fields = SPEC.replace(
            "fields: [{ key: \"topic\", label: \"MQTT topic\", kind: \"text\", required: true }],",
            "",
        );
        assert!(compile(&no_fields).unwrap_err().contains("topicField"));
        let not_text = SPEC.replace("topicField: \"topic\"", "topicField: 7");
        assert!(compile(&not_text).unwrap_err().contains("topicField"));
    }

    #[test]
    fn unknown_mqtt_options_are_refused() {
        for options in [
            "{ topicField: \"topic\", host: \"192.0.2.2\" }",
            "{ topicField: \"topic\", port: 1883 }",
            "{ topic: \"meters/#\" }",
        ] {
            let spec = SPEC.replace("{ topicField: \"topic\" }", options);
            assert!(
                compile(&spec).unwrap_err().contains("unknown mqtt option"),
                "{options}"
            );
        }
    }

    #[tokio::test]
    async fn an_mqtt_plugin_reads_hub_messages_through_ctx_mqtt_and_never_gets_a_socket() {
        let run = r#"
            check(ctx.tcp === undefined && ctx.http === undefined && ctx.udp === undefined);
            check(typeof ctx.mqtt.recv === "function" && ctx.mqtt.publish === undefined);
            check(ctx.settings.topic === "meters/p1");
            const reading = wrath.dsmr.telegram(await ctx.mqtt.recv());
            check(reading.import_w === 1230 && reading.export_w === 0);
            check(reading.import_wh === 124500 && reading.export_wh === 10000);
        "#;
        finish(&source(SPEC, run), Some(telegram().into_bytes()))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn an_mqtt_plugin_without_hub_input_is_refused_cleanly() {
        let run = r#"
            check(ctx.tcp === undefined && ctx.http === undefined && ctx.udp === undefined);
            let message = "";
            try { await ctx.mqtt.recv(); } catch (e) { message = String(e?.message ?? e); }
            check(message.includes("MQTT input unavailable"));
        "#;
        finish(&source(SPEC, run), None).await.unwrap();
    }

    #[tokio::test]
    async fn the_dsmr_helper_checks_the_crc_and_reads_lines_text_and_bytes() {
        let frame = serde_json::to_string(&telegram()).unwrap();
        let run = format!(
            r#"
            const frame = {frame};
            const same = r => r.import_w === 1230 && r.export_w === 0
                && r.import_wh === 124500 && r.export_wh === 10000;
            check(same(wrath.dsmr.telegram(frame)));
            check(same(wrath.dsmr.telegram(frame.replace(/\r\n$/, "").split("\r\n"))));
            const codes = [];
            for (let i = 0; i < frame.length; i++) codes.push(frame.charCodeAt(i));
            check(same(wrath.dsmr.telegram(codes)));
            check(same(wrath.dsmr.telegram(new Uint8Array(codes))));
            "#
        );
        finish(&source(SPEC, &run), None).await.unwrap();
    }

    /// Unit cases for wrath.dsmr.telegram: malformed input, a CRC mismatch, zero readings,
    /// missing tariffs and export registers.
    #[tokio::test]
    async fn the_dsmr_helper_handles_malformed_zero_partial_and_export_telegrams() {
        let quote = |body: &str| serde_json::to_string(&signed(body)).unwrap();
        let zero = quote(concat!(
            "/ZERO\r\n\r\n",
            "1-0:1.8.0(000000.000*kWh)\r\n",
            "1-0:2.8.0(000000.000*kWh)\r\n",
            "1-0:1.7.0(00.000*kW)\r\n",
            "1-0:2.7.0(00.000*kW)\r\n",
            "!"
        ));
        let power_only = quote("/PWR\r\n\r\n1-0:1.7.0(00.250*kW)\r\n!");
        let one_tariff = quote("/T1\r\n\r\n1-0:1.8.1(000002.000*kWh)\r\n!");
        let export = quote(concat!(
            "/EXP\r\n\r\n",
            "1-0:1.7.0(00.000*kW)\r\n",
            "1-0:2.7.0(00.500*kW)\r\n",
            "1-0:2.8.1(000002.500*kWh)\r\n",
            "1-0:2.8.2(000001.250*kWh)\r\n",
            "!"
        ));
        let export_total = quote(concat!(
            "/EXT\r\n\r\n",
            "1-0:2.8.0(000004.000*kWh)\r\n",
            "1-0:2.8.1(000001.000*kWh)\r\n",
            "!"
        ));
        let wrong_unit = quote("/UNIT\r\n\r\n1-0:1.7.0(01.230*kWh)\r\n1-0:1.8.0(000001.000*kW)\r\n!");
        let good = serde_json::to_string(&telegram()).unwrap();
        let run = format!(
            r#"
            const fails = (input, message) => {{
                try {{ wrath.dsmr.telegram(input); }} catch (e) {{ return e.message === message; }}
                return false;
            }};
            const good = {good};
            // Malformed input.
            check(fails(42, "expected a telegram"));
            check(fails(null, "expected a telegram"));
            check(fails("", "Incomplete telegram"));
            check(fails("not a telegram", "Incomplete telegram"));
            check(fails(good.replace("/TST5", "TST5"), "Incomplete telegram"));
            check(fails(good.replace(/![0-9A-F]{{4}}/, "!"), "Incomplete telegram"));
            check(fails(good.replace(/![0-9A-F]{{4}}/, "!XYZW"), "Incomplete telegram"));
            check(fails("/" + "x".repeat(16384) + "\r\n!0000", "Invalid telegram"));
            // A CRC mismatch: one changed digit, or a wrong checksum.
            check(fails(good.replace("01.230*kW", "09.230*kW"), "Checksum mismatch"));
            check(fails(good.replace(/!([0-9A-F]{{4}})/, (_, c) => "!" + (c === "0000" ? "0001" : "0000")), "Checksum mismatch"));
            // Zero is a reading, not a missing value.
            const zero = wrath.dsmr.telegram({zero});
            check(zero.import_w === 0 && zero.export_w === 0);
            check(zero.import_wh === 0 && zero.export_wh === 0);
            // Missing registers stay undefined; one tariff alone is the total.
            const power = wrath.dsmr.telegram({power_only});
            check(power.import_w === 250 && power.export_w === undefined);
            check(power.import_wh === undefined && power.export_wh === undefined);
            const tariff = wrath.dsmr.telegram({one_tariff});
            check(tariff.import_wh === 2000 && tariff.import_w === undefined);
            // Export: 2.7.0 watts and the 2.8.x tariffs, with 2.8.0 winning when present.
            const exported = wrath.dsmr.telegram({export});
            check(exported.export_w === 500 && exported.import_w === 0);
            check(exported.export_wh === 3750 && exported.import_wh === undefined);
            check(wrath.dsmr.telegram({export_total}).export_wh === 4000);
            // A register in the wrong unit is ignored rather than misread.
            const unit = wrath.dsmr.telegram({wrong_unit});
            check(unit.import_w === undefined && unit.import_wh === undefined);
            "#
        );
        finish(&source(SPEC, &run), None).await.unwrap();
    }

    /// The example in docs/plugins.md compiles and reads a meter, so the docs cannot drift.
    #[tokio::test]
    async fn the_documented_example_reads_a_meter() {
        let doc = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("docs/plugins.md"),
        )
        .unwrap();
        let example = doc
            .split("```js\n")
            .nth(1)
            .and_then(|rest| rest.split("```").next())
            .expect("a js example in docs/plugins.md");
        assert!(example.contains("ctx.mqtt.recv()"));
        let script = ScriptPackage::compile(example, None).unwrap();
        assert_eq!(script.mqtt_topic_field(), Some("topic"));
        let frame = telegram().into_bytes();
        let sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let adapter = ScriptAdapter::new(
            script,
            Arc::new(EgressBroker::new(Arc::new(VaultStore::in_memory()))),
            Arc::new(MemoryKv::new()),
            json!({ "topic": "meters/p1" }),
        )
        .with_clock(hub::clock())
        .with_tcp_input(move || {
            let first = !sent.swap(true, std::sync::atomic::Ordering::Relaxed);
            let frame = frame.clone();
            async move {
                if first {
                    Some(frame)
                } else {
                    std::future::pending().await
                }
            }
        });
        let harness = hub::hub();
        harness.mount_adapter(Arc::new(adapter)).await.unwrap();
        let power = harness
            .next_fact_matching(
                "/p1-meter/grid",
                hub::schema("power@1"),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(power.payload["watts"], 1230);
        let energy = harness
            .next_fact_matching(
                "/p1-meter/grid",
                hub::schema("energy@1"),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(energy.payload["kwh"], 124.5);
        harness.shutdown();
    }
}

/// `wrath plugins test` with a fixture: `run(ctx)` offline against frames or canned replies.
mod fixture_runner {
    use std::path::Path;
    use std::time::{Duration, Instant};

    use serde_json::{json, Value};
    use wrath_plugin_host::{run_script_fixture, FixtureReport, ScriptFixture, ScriptPackage};

    /// The first `lang` code block of docs/plugins.md, so the docs cannot drift.
    fn doc_block(lang: &str) -> String {
        let doc = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("docs/plugins.md"),
        )
        .unwrap();
        doc.split(&format!("```{lang}\n"))
            .nth(1)
            .and_then(|rest| rest.split("```").next())
            .expect("a code block in docs/plugins.md")
            .to_string()
    }

    async fn run(script: &ScriptPackage, fixture: &Value) -> (FixtureReport, Duration) {
        let fixture = ScriptFixture::parse(&fixture.to_string()).unwrap();
        let started = Instant::now();
        let report = run_script_fixture(script, &fixture).await;
        (report, started.elapsed())
    }

    fn has_fact(report: &FixtureReport, device: &str, schema: &str, key: &str, value: f64) -> bool {
        report.facts.iter().any(|f| {
            f.device == device && f.schema == schema && f.payload[key].as_f64() == Some(value)
        })
    }

    #[tokio::test]
    async fn the_documented_fixture_passes_and_a_wrong_wattage_fails() {
        let script = ScriptPackage::compile(&doc_block("js"), None).unwrap();
        let good: Value = serde_json::from_str(&doc_block("json")).unwrap();
        let (report, _) = run(&script, &good).await;
        assert!(
            report.compiled && report.executed && report.passed,
            "{report:?}"
        );
        assert!(report.mounts.contains(&"grid".to_string()), "{report:?}");
        assert!(has_fact(&report, "grid", "power@1", "watts", 1230.0));
        assert!(report.failures.is_empty() && report.error.is_none());

        let mut wrong = good.clone();
        wrong["expectFacts"][0]["contains"]["watts"] = json!(9999);
        wrong["deadlineMs"] = json!(500);
        let (report, took) = run(&script, &wrong).await;
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert!(report.executed && !report.passed, "{report:?}");
        assert_eq!(report.failures.len(), 1, "{report:?}");
        let failure = &report.failures[0];
        assert!(
            failure.contains("power@1 fact on grid")
                && failure.contains("9999")
                && failure.contains("1230"),
            "{failure}"
        );
    }

    #[tokio::test]
    async fn a_fixture_must_use_the_plugins_own_transport_and_names_unknown_fields() {
        let script = ScriptPackage::compile(&doc_block("js"), None).unwrap();
        let fixture = json!({
            "settings": { "topic": "meters/p1" },
            "httpReplies": [{ "pathContains": "/" }],
            "deadlineMs": 100,
        });
        let (report, _) = run(&script, &fixture).await;
        assert!(!report.passed, "{report:?}");
        assert!(
            report.failures[0].contains("httpReplies is set"),
            "{report:?}"
        );
        let error = ScriptFixture::parse(r#"{"expectFact": []}"#).unwrap_err();
        assert!(error.contains("expectFact"), "{error}");
    }

    const CLOUD: &str = r#"
export const spec = {
  id: "cloud-meter", name: "Cloud meter", category: "energy",
  summary: "Reads grid power from a cloud API.",
  capabilities: { cloudHttp: { baseUrl: "https://api.example.com" } },
  profiles: { meter: ["power"], lamp: ["switch"] },
};

export async function run(ctx) {
  const grid = wrath.deviceId("grid");
  await ctx.bus.mount({ id: grid, name: "Grid", profile: "meter" });
  await ctx.bus.mount({ id: "relay", name: "Relay", profile: "lamp" });
  for (;;) {
    const reply = await ctx.http.fetch({ path: "/v1/meter?site=home" });
    if (reply.ok) await ctx.bus.emit(grid, "power", { watts: reply.json().watts });
    const command = await ctx.bus.nextCommand(50);
    if (command) await ctx.bus.emit(command.id, command.trait, command.payload);
  }
}
"#;

    fn cloud_fixture(path: &str, expected_watts: u32, deadline_ms: u64) -> Value {
        json!({
            "httpReplies": [
                { "method": "GET", "pathContains": path, "body": { "watts": 1230 } }
            ],
            "commands": [{ "device": "relay", "schema": "switch@1", "payload": { "on": true } }],
            "deadlineMs": deadline_ms,
            "expectMounts": ["grid", "relay"],
            "expectFacts": [
                { "device": "grid", "schema": "power", "contains": { "watts": expected_watts } },
                { "device": "relay", "schema": "switch@1", "contains": { "on": true } }
            ]
        })
    }

    #[tokio::test]
    async fn an_http_plugin_runs_offline_against_canned_replies_and_commands() {
        let script = ScriptPackage::compile(CLOUD, None).unwrap();
        let (report, _) = run(&script, &cloud_fixture("/v1/meter", 1230, 5_000)).await;
        assert!(report.executed && report.passed, "{report:?}");
        assert!(has_fact(&report, "grid", "power@1", "watts", 1230.0));
        assert_eq!(
            report.mounts,
            ["grid".to_string(), "relay".to_string()],
            "{report:?}"
        );
    }

    #[tokio::test]
    async fn an_http_plugin_stops_at_its_deadline_and_names_unanswered_requests() {
        let script = ScriptPackage::compile(CLOUD, None).unwrap();
        // A reading that never arrives: the run ends at the deadline instead of hanging.
        let (report, took) = run(&script, &cloud_fixture("/v1/meter", 9999, 300)).await;
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert!(report.executed && !report.passed, "{report:?}");
        assert!(
            report.failures.iter().any(|f| f.contains("9999")),
            "{report:?}"
        );

        // A request nothing in httpReplies answers fails like a network error, and is named.
        let (report, took) = run(&script, &cloud_fixture("/v2/other", 1230, 1_000)).await;
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert!(!report.passed, "{report:?}");
        assert!(
            report
                .failures
                .iter()
                .any(|f| f == "HTTP GET /v1/meter?site=home had no matching entry in httpReplies"),
            "{report:?}"
        );
    }

    const LOGGER: &str = r#"
export const spec = {
  id: "cloud-logger", name: "Cloud logger", category: "energy",
  summary: "Writes log lines and checks the error helpers.",
  capabilities: { cloudHttp: { baseUrl: "https://api.example.com" } },
  profiles: { meter: ["power"] },
};

export async function run(ctx) {
  ctx.log.warn("line one\r\nline\ttwo\u0007");
  ctx.log.info("x".repeat(400));
  ctx.log.warn("auth failed: Bearer secret123");
  if (ctx.log.debug(42) !== undefined) throw Error("log returned a value");
  for (let i = 0; i < 40; i++) ctx.log.warn("burst " + i);
  let passed = 0;
  try { wrath.rethrowBug(new Error("network down")); passed++; } catch (e) {}
  for (const bug of [new ReferenceError("r"), new TypeError("t")]) {
    try { wrath.rethrowBug(bug); } catch (e) { if (e === bug) passed++; }
  }
  if (wrath.errMessage(new TypeError("bad")) !== "TypeError: bad") throw Error("errMessage");
  if (wrath.errMessage("plain") !== "plain") throw Error("errMessage");
  await ctx.bus.mount({ id: "grid", name: "Grid", profile: "meter" });
  await ctx.bus.emit("grid", "power", { watts: passed });
  for (;;) await ctx.bus.nextCommand(50);
}
"#;

    #[tokio::test]
    async fn ctx_log_lines_are_flat_bounded_redacted_and_rate_limited() {
        let script = ScriptPackage::compile(LOGGER, None).unwrap();
        let fixture = json!({
            "deadlineMs": 5_000,
            "expectFacts": [{ "device": "grid", "schema": "power", "contains": { "watts": 3 } }]
        });
        let (report, _) = run(&script, &fixture).await;
        assert!(report.executed && report.passed, "{report:?}");
        let logs = &report.logs;
        assert_eq!(logs[0], "warn: line one  line two", "{logs:?}");
        assert_eq!(logs[1], format!("info: {}", "x".repeat(256)), "{logs:?}");
        assert_eq!(logs[2], "warn: auth failed: Bearer [redacted]", "{logs:?}");
        assert_eq!(logs[3], "debug: 42", "{logs:?}");
        assert!(logs.iter().all(|l| !l.contains("secret123") && !l.contains('\n')));
        // A burst of 40 lines is cut to the per-second budget instead of failing the plugin.
        let bursts = logs.iter().filter(|l| l.starts_with("warn: burst ")).count();
        assert!(bursts > 0 && bursts < 40, "{logs:?}");
        assert!(logs.len() <= 32, "{logs:?}");
        let serialized = serde_json::to_value(&report).unwrap();
        assert!(serialized["logs"].is_array());
    }

    #[tokio::test]
    async fn rethrow_bug_lets_a_script_mistake_stop_the_plugin() {
        let source = LOGGER.replace(
            "let passed = 0;",
            "let passed = 0; try { missing.call(); } catch (e) { wrath.rethrowBug(e); }",
        );
        let script = ScriptPackage::compile(&source, None).unwrap();
        let fixture = json!({
            "deadlineMs": 2_000,
            "expectFacts": [{ "device": "grid", "schema": "power", "contains": { "watts": 3 } }]
        });
        let (report, _) = run(&script, &fixture).await;
        // The ReferenceError is not swallowed: run(ctx) stops before the reading.
        assert!(!report.passed, "{report:?}");
        assert!(!report.mounts.contains(&"grid".to_string()), "{report:?}");
    }
}

/// Host-chosen spec parameters: typed values select a plan, never a source edit.
mod spec_params {
    use serde_json::{json, Map, Value};
    use wrath_plugin_host::manifest::Transport;
    use wrath_plugin_host::ScriptPackage;

    const SOURCE: &str = r#"
export const spec = ({ port = 8080, tls = false, name = "Params lamp", note = "text" } = {}) => ({
  id: "params-lamp", name, category: "lights", summary: "A lamp with host-chosen options.",
  capabilities: { lanHttp: { port, tls: tls || undefined } },
  discovery: { targetsField: "devices" },
  profiles: { lamp: ["switch"] },
  fields: [
    { key: "devices", label: "Lamps", kind: "group", required: true, items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
    ] },
    ...(note === null ? [] : [{ key: "note", label: "Note", kind: note }]),
  ],
});
export async function run(ctx) {}
"#;

    const OBJECT: &str = r#"
export const spec = {
  id: "params-lamp", name: "Params lamp", category: "lights", summary: "A lamp with fixed options.",
  capabilities: { lanHttp: { port: 8080 } },
  discovery: { targetsField: "devices" },
  profiles: { lamp: ["switch"] },
  fields: [{ key: "devices", label: "Lamps", kind: "group", required: true, items: [
    { key: "name", label: "Name", kind: "text", required: true },
    { key: "host", label: "Address", kind: "host", required: true },
  ] }],
};
export async function run(ctx) {}
"#;

    fn params(value: Value) -> Map<String, Value> {
        let Value::Object(map) = value else {
            panic!("expected an object")
        };
        map
    }

    fn compile(value: Value) -> Result<ScriptPackage, String> {
        ScriptPackage::compile_with_params(SOURCE, &params(value), None).map_err(|e| e.to_string())
    }

    fn plan(script: &ScriptPackage) -> (String, wrath_core::AdapterManifest) {
        let derived = script.derived();
        let mut manifest = derived.adapter_manifest("1");
        // Grant ids and timestamps are minted per call; compare only what the plan decides.
        for grant in &mut manifest.bus_grants {
            grant.id = Default::default();
            grant.created_at = Default::default();
        }
        (format!("{derived:?}"), manifest)
    }

    #[test]
    fn primitive_params_reach_a_function_spec_and_defaults_apply_without_them() {
        let plain = ScriptPackage::compile(SOURCE, None).unwrap();
        let empty = compile(json!({})).unwrap();
        assert_eq!(plan(&plain), plan(&empty));
        assert!(matches!(plain.derived().transport, Transport::LanHttp { port: 8080 }));
        assert_eq!(plain.derived().name, "Params lamp");
        assert_eq!(plain.derived().fields.len(), 2);

        let chosen = compile(json!({"port": 8443, "tls": true, "name": "Hall lamp", "note": null}))
            .unwrap();
        assert!(matches!(chosen.derived().transport, Transport::LanHttp { port: 8443 }));
        assert_eq!(chosen.derived().name, "Hall lamp");
        assert_eq!(chosen.derived().fields.len(), 1);

        // An unknown parameter is ignored, as with any options object.
        let extra = compile(json!({"unused": 1.5})).unwrap();
        assert_eq!(plan(&plain), plan(&extra));

        // A plain object spec ignores parameters entirely.
        let object = ScriptPackage::compile_with_params(OBJECT, &params(json!({"port": 9000})), None)
            .unwrap();
        assert!(matches!(object.derived().transport, Transport::LanHttp { port: 8080 }));
    }

    #[test]
    fn params_must_be_identifiers_with_primitive_values() {
        for bad in [json!({"bad-key": 1}), json!({"": 1}), json!({"9port": 1})] {
            let error = compile(bad).unwrap_err();
            assert!(error.contains("spec param name must be an identifier"), "{error}");
        }
        let keyed = |key: String| {
            let mut map = Map::new();
            map.insert(key, json!(1));
            ScriptPackage::compile_with_params(SOURCE, &map, None)
        };
        assert!(keyed("k".repeat(65)).is_err());
        assert!(keyed("k".repeat(64)).is_ok());
        assert!(keyed("_ok_2".into()).is_ok());
        for bad in [json!({"port": {"value": 80}}), json!({"port": [80]})] {
            let error = compile(bad).unwrap_err();
            assert!(error.contains("spec param must be a primitive value"), "{error}");
        }
        // A string stays data: it cannot close the object literal and run code.
        // The spec ignores `unused`, so any thrown error could only come from injection.
        let sneaky = "x\"}); throw Error(\"injected\"); ({\"a\":\"\u{2028}\u{2029}";
        let plain = compile(json!({})).unwrap();
        let quoted = compile(json!({ "unused": sneaky })).unwrap();
        assert_eq!(plan(&plain), plan(&quoted));
    }

    #[test]
    fn comments_and_formatting_inside_a_function_spec_leave_the_plan_unchanged() {
        let reformatted = SOURCE
            .replacen(
                "export const spec = (",
                "// The host passes options; formatting must not matter.\nexport const spec =\n  (  /* options */ ",
                1,
            )
            .replacen("capabilities: { lanHttp: { port, tls: tls || undefined } },", "capabilities: {\n    // One LAN transport.\n    lanHttp: {\n      port,\n      tls: tls || undefined,\n    },\n  },", 1);
        assert_ne!(reformatted, SOURCE);
        for value in [json!({}), json!({"port": 8443, "tls": true}), json!({"note": null})] {
            let original = compile(value.clone()).unwrap();
            let edited =
                ScriptPackage::compile_with_params(&reformatted, &params(value), None).unwrap();
            assert_eq!(plan(&original), plan(&edited));
        }
    }

    #[test]
    fn bundled_function_specs_compile_to_their_shipped_defaults() {
        let root = super::integrations();
        for (id, port) in [
            ("tv", 80),
            ("calendar", 443),
            ("media", 443),
            ("notify", 80),
            ("vacuum", 80),
            ("irrigation", 80),
            ("solar", 443),
            ("thread", 8081),
            ("upnp", 5000),
            ("ipp", 631),
            ("dlna", 8200),
            ("generic-camera", 80),
        ] {
            let source = std::fs::read_to_string(root.join(id).join("index.js")).unwrap();
            assert!(!source.contains("Do not reformat"), "{id}");
            let script = ScriptPackage::compile(&source, None).unwrap();
            assert!(
                matches!(script.derived().transport, Transport::LanHttp { port: p } if p == port),
                "{id}"
            );
            let same = ScriptPackage::compile_with_params(&source, &Map::new(), None).unwrap();
            assert_eq!(plan(&script), plan(&same), "{id}");
        }
        for (id, port) in [("hvac", 6444), ("tuya", 6668)] {
            let source = std::fs::read_to_string(root.join(id).join("index.js")).unwrap();
            let script = ScriptPackage::compile(&source, None).unwrap();
            assert_eq!(script.derived().tcp.as_ref().unwrap().port, port, "{id}");
        }
        let kasa = std::fs::read_to_string(root.join("kasa").join("index.js")).unwrap();
        let udp = ScriptPackage::compile(&kasa, None).unwrap();
        assert!(udp.derived().tcp.is_none() && udp.derived().discovery.broadcast);
        let tcp = ScriptPackage::compile_with_params(&kasa, &params(json!({"useTcp": true})), None)
            .unwrap();
        assert_eq!(tcp.derived().tcp.as_ref().unwrap().port, 9999);
        assert!(!tcp.derived().discovery.broadcast);
    }
}

mod everyday {
    use super::{
        digest_ok, first_fact, hub, listen, mount_script_with, script_source, stub_reply,
        vault_broker, CHALLENGE, PASSWORD, WAIT,
    };
    use axum::http::{HeaderMap, StatusCode, Uri};
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::{Json, Router};
    use parking_lot::Mutex;
    use serde_json::{json, Value};
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use tokio::net::UdpSocket;
    use wrath_adapter_sdk::testing::TestHarness;
    use wrath_adapter_vault::egress::HttpAuth;
    use wrath_adapter_vault::{EgressRequest, EgressResponse};
    use wrath_core::{AdapterStatus, EgressRule, SandboxCapability};
    use wrath_plugin_host::manifest::Transport;
    use wrath_plugin_host::{KvBackend, MemoryKv, ScriptAdapter, ScriptPackage};

    // The hub clock reads 2023-11-14T22:13:20Z.
    const NOW: &str = "2023-11-14T22:13:20.000Z";

    type Seen = Arc<Mutex<Vec<String>>>;

    fn compile(id: &str, params: Value) -> ScriptPackage {
        ScriptPackage::compile_with_params(&script_source(id), params.as_object().unwrap(), None)
            .unwrap()
    }

    /// Runs a script, letting the first `waits` idle waits pass at once. Each wait
    /// is kept in the store, and a device named `done` appears when they are spent.
    fn gated(id: &str, waits: usize) -> String {
        script_source(id)
            + &format!(
                r#"
        {{
            const __waits = [];
            const __now = ctx.clock.now, __next = ctx.bus.nextCommand;
            let __skew = 0;
            const __asked = [];
            const __get = ctx.http.fetch;
            ctx.http.fetch = async request => {{
                __asked.push(__skew);
                await ctx.kv.set("asked", __asked);
                return __get(request);
            }};
            ctx.clock.now = () => __now() + __skew;
            ctx.bus.nextCommand = async ms => {{
                __waits.push(ms);
                await ctx.kv.set("waits", __waits);
                if (__waits.length > {waits}) {{
                    const profile = Object.keys(spec.profiles)[0];
                    await ctx.bus.mount({{ id: "done", name: "Done", profile }});
                    return __next();
                }}
                __skew += ms;
                return null;
            }};
        }}
        "#
            )
    }

    struct Rig {
        hub: TestHarness,
        store: Arc<MemoryKv>,
        seen: Seen,
        id: &'static str,
    }

    async fn start(adapter: ScriptAdapter) -> TestHarness {
        let harness = hub::hub();
        for schema in wrath_plugin_host::traits::service_schemas() {
            harness.register_schema(schema).unwrap();
        }
        harness.mount_adapter(Arc::new(adapter)).await.unwrap();
        harness
    }

    async fn rig(
        id: &'static str,
        params: Value,
        settings: Value,
        waits: usize,
        store: Arc<MemoryKv>,
        answer: impl Fn(usize, &str) -> Option<EgressResponse> + Send + Sync + 'static,
    ) -> Rig {
        let script = ScriptPackage::compile_with_params(
            &gated(id, waits),
            params.as_object().unwrap(),
            Some(&["127.0.0.1/32"]),
        )
        .unwrap();
        // LOCK-JUSTIFICATION: the synchronous HttpStub callback records each request.
        let seen = Seen::default();
        let log = Arc::clone(&seen);
        let adapter = ScriptAdapter::new(script, vault_broker(id, &[]), store.clone(), settings)
            .with_clock(hub::clock())
            .with_http_stub(move |req: &EgressRequest| {
                let mut log = log.lock();
                log.push(req.url.clone());
                answer(log.len() - 1, &req.url)
            });
        Rig {
            hub: start(adapter).await,
            store,
            seen,
            id,
        }
    }

    impl Rig {
        async fn done(&self) -> Vec<u64> {
            first_fact(&self.hub, &format!("/{}/done", self.id), "name@1").await;
            self.stored("waits")
        }
        fn stored(&self, key: &str) -> Vec<u64> {
            serde_json::from_slice(&self.store.load()[key]).unwrap()
        }
        fn calls(&self) -> usize {
            self.seen.lock().len()
        }
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            self.hub.shutdown();
        }
    }

    fn fresh() -> Arc<MemoryKv> {
        Arc::new(MemoryKv::new())
    }

    fn reply(body: Value) -> Option<EgressResponse> {
        stub_reply(200, body.to_string())
    }

    fn with_header(
        mut r: Option<EgressResponse>,
        name: &str,
        value: &str,
    ) -> Option<EgressResponse> {
        r.as_mut()?.headers.push((name.into(), value.into()));
        r
    }

    async fn failure(id: &str, settings: Value) -> String {
        let script = ScriptPackage::compile(&script_source(id), Some(&["127.0.0.1/32"])).unwrap();
        let principal = script.derived().principal();
        let adapter = ScriptAdapter::new(script, vault_broker(id, &[]), fresh(), settings)
            .with_udp_network(Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST)
            .with_clock(hub::clock())
            .with_http_stub(|_| None);
        let harness = start(adapter).await;
        let message = tokio::time::timeout(WAIT, async {
            loop {
                if let Some(AdapterStatus::Failed { message }) =
                    harness.supervisor().status(&principal)
                {
                    return message;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the script refuses its settings");
        harness.shutdown();
        message
    }

    fn merged(base: &Value, key: &str, value: Value) -> Value {
        let mut out = base.clone();
        out[key] = value;
        out
    }

    fn assert_cloud(id: &str, host: &str, schema: &str) {
        let script = compile(id, json!({}));
        let d = script.derived();
        assert!(
            matches!(&d.transport, Transport::CloudHttp { base_url, .. } if base_url == &format!("https://{host}"))
        );
        assert!(d.capabilities.iter().any(|c| matches!(c,
            SandboxCapability::Egress(EgressRule::HostPattern { hosts }) if hosts.len() == 1 && hosts[0] == host)));
        assert!(!d.controls_devices && d.accepted_schemas().is_empty());
        let mut emitted: Vec<_> = d.emitted_schemas().iter().map(|s| s.to_string()).collect();
        emitted.sort();
        let mut expected = vec!["adapter.error@1", "availability@1", "name@1", schema];
        expected.sort_unstable();
        assert_eq!(emitted, expected);
    }

    // Wake on LAN

    fn expected_packet() -> Vec<u8> {
        let mut packet = vec![0xff; 6];
        for _ in 0..16 {
            packet.extend_from_slice(&[0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);
        }
        packet
    }

    #[tokio::test]
    async fn wake_on_lan_sends_one_exact_magic_packet_per_press() {
        let shipped = compile("wake-on-lan", json!({}));
        let d = shipped.derived();
        assert_eq!(d.transport, Transport::Udp { port: 40000 });
        assert!(d.discovery.broadcast && d.controls_devices);
        assert_eq!(d.accepted_schemas(), [hub::schema("button.press@1")]);
        assert!(!wrath_plugin_host::traits::is_retained_trait(
            "button.press"
        ));

        for row in [
            json!({"name":"Desk PC","mac":"00:1A:2b:3C:4d:5E"}),
            json!({"name":"Desk PC","mac":"00-1a-2b-3c-4d-5e","host":"127.0.0.1"}),
            json!({"name":"Desk PC","mac":"001a2b3c4d5e"}),
        ] {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = socket.local_addr().unwrap().port();
            let harness = mount_script_with(
                &script_source("wake-on-lan"),
                json!({"port": port}),
                vault_broker("wake-on-lan", &[]),
                json!({"devices":[row]}),
            )
            .await;
            let path = "/wake-on-lan/desk-pc";
            assert_eq!(
                first_fact(&harness, path, "name@1").await["name"],
                "Desk PC"
            );
            let refused = harness
                .request(
                    path,
                    hub::schema("button.press@1"),
                    json!({"pressed":false}),
                )
                .await
                .unwrap();
            assert_eq!(refused.schema, hub::schema("adapter.error@1"));
            for _ in 0..2 {
                let answer = harness
                    .request(path, hub::schema("button.press@1"), json!({"pressed":true}))
                    .await
                    .unwrap();
                assert_eq!(answer.payload, json!({"pressed":true}));
                let mut buf = [0; 256];
                let n = tokio::time::timeout(WAIT, socket.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(n, 102);
                assert_eq!(&buf[..n], expected_packet().as_slice());
                assert_eq!(
                    first_fact(&harness, path, "button.press@1").await,
                    json!({"pressed":true})
                );
            }
            let mut buf = [0; 8];
            assert!(
                socket.try_recv(&mut buf).is_err(),
                "a refused press sends nothing"
            );
            harness.shutdown();
        }
    }

    #[tokio::test]
    async fn wake_on_lan_refuses_when_the_packet_cannot_be_sent() {
        // The host allows only 127.0.0.1 here, so this target is denied.
        let harness = mount_script_with(
            &script_source("wake-on-lan"),
            json!({}),
            vault_broker("wake-on-lan", &[]),
            json!({"devices":[{"name":"Nas","mac":"001a2b3c4d5e","host":"127.0.0.9"}]}),
        )
        .await;
        first_fact(&harness, "/wake-on-lan/nas", "name@1").await;
        let answer = harness
            .request(
                "/wake-on-lan/nas",
                hub::schema("button.press@1"),
                json!({"pressed":true}),
            )
            .await
            .unwrap();
        assert_eq!(answer.schema, hub::schema("adapter.error@1"));
        assert_eq!(answer.payload["ok"], false);
        harness.shutdown();
    }

    #[tokio::test]
    async fn wake_on_lan_rejects_invalid_addresses() {
        for mac in [
            "",
            "nope",
            "00:1a:2b:3c:4d",
            "00:1a:2b:3c:4d:5e:6f",
            "0:1a:2b:3c:4d:5e",
            "00:1a-2b:3c:4d:5e",
            "00:1a:2b:3c:4d:zz",
            "001a.2b3c.4d5e",
            " 001a2b3c4d5e",
            "001a2b3c4d5e\n",
            "00:00:00:00:00:00",
            "FF:FF:FF:FF:FF:FF",
        ] {
            let message = failure("wake-on-lan", json!({"devices":[{"name":"A","mac":mac}]})).await;
            assert!(
                message.contains("Invalid MAC address"),
                "{mac:?}: {message}"
            );
        }
        let same = json!({"devices":[{"name":"A","mac":"001a2b3c4d5e"},{"name":"B","mac":"00:1A:2B:3C:4D:5E"}]});
        assert!(failure("wake-on-lan", same).await.contains("same MAC"));
        let host = json!({"devices":[{"name":"A","mac":"001a2b3c4d5e","host":"desk.local"}]});
        assert!(failure("wake-on-lan", host)
            .await
            .contains("Invalid address"));
        assert!(failure("wake-on-lan", json!({}))
            .await
            .contains("at least one device"));
    }

    // Forecast.Solar

    fn roof() -> Value {
        json!({"latitude":34.05,"longitude":-118.24,"declination":30.4,"azimuth":-15,"kwp":6.5})
    }

    // 14:13:20 at the site, on UTC-8.
    fn forecast() -> Value {
        json!({
            "result": {
                "watts": {
                    "2023-11-14T12:00:00-08:00": 0, "2023-11-14T13:00:00-08:00": 4200,
                    "2023-11-14T14:00:00-08:00": 3000, "2023-11-14T15:13:20-08:00": 1000,
                    "2023-11-15T08:00:00-08:00": 0, "2023-11-15T09:00:00-08:00": 500
                },
                "watt_hours_period": {
                    "2023-11-14T13:13:20-08:00": 0, "2023-11-14T14:43:20-08:00": 3000,
                    "2023-11-14T15:43:20-08:00": 800, "2023-11-15T09:00:00-08:00": 500
                },
                "watt_hours_day": {"2023-11-14": 12500, "2023-11-15": 9800}
            },
            "message": {"code": 0, "type": "success", "text": "",
                "info": {"timezone": "America/Los_Angeles", "time": "2023-11-14T14:13:20-08:00"},
                "ratelimit": {"period": 3600, "limit": 12, "remaining": 11}}
        })
    }

    #[tokio::test]
    async fn forecast_solar_reports_expected_output_apart_from_measured_energy() {
        // Only solar.forecast@1: power, energy and energy_daily feed real totals.
        assert_cloud("forecast-solar", "api.forecast.solar", "solar.forecast@1");
        assert!(compile("forecast-solar", json!({}))
            .derived()
            .secret_fields
            .is_empty());

        let run = rig("forecast-solar", json!({}), roof(), 5, fresh(), |_, url| {
            if url != "https://api.forecast.solar/estimate/34.05/-118.24/30/-15/6.5?time=iso8601" {
                return stub_reply(404, "");
            }
            reply(forecast())
        })
        .await;
        let waits = run.done().await;
        assert_eq!(waits, [900_000; 6]);
        assert_eq!(run.stored("asked"), [0, 3_600_000]);
        assert_eq!(
            run.calls(),
            2,
            "one request an hour, recomputed locally in between"
        );
        let path = "/forecast-solar/forecast";
        let fact = first_fact(&run.hub, path, "solar.forecast@1").await;
        assert_eq!(
            fact,
            json!({
                "date": "2023-11-14", "power_w": 1000, "today_kwh": 12.5,
                // A third of the current 90 minutes is left, then 800 Wh more.
                "remaining_today_kwh": 1.8, "tomorrow_kwh": 9.8,
                "peak_w": 4200, "peak_at": "2023-11-14T21:00:00.000Z", "updated_at": NOW
            })
        );
        let later = first_fact(&run.hub, path, "solar.forecast@1").await;
        assert_eq!(later["remaining_today_kwh"], 1.3);
        assert_eq!(later["updated_at"], NOW);
        for measured in ["energy_daily@1", "power@1", "energy@1"] {
            let quiet = std::time::Duration::from_millis(20);
            assert!(run
                .hub
                .next_fact_matching(path, hub::schema(measured), quiet)
                .await
                .is_err());
        }
        drop(run);

        let kept = fresh();
        let before = rig(
            "forecast-solar",
            json!({}),
            roof(),
            0,
            kept.clone(),
            |_, _| reply(forecast()),
        )
        .await;
        before.done().await;
        drop(before);
        let again = rig("forecast-solar", json!({}), roof(), 0, kept, |_, _| {
            reply(forecast())
        })
        .await;
        again.done().await;
        assert_eq!(first_fact(&again.hub, path, "solar.forecast@1").await, fact);
        assert_eq!(again.calls(), 0, "a restart reuses the saved forecast");
    }

    #[tokio::test]
    async fn forecast_solar_reports_nothing_at_night() {
        let mut night = forecast();
        night["result"]["watts"] =
            json!({"2023-11-14T07:00:00-08:00": 0, "2023-11-14T08:00:00-08:00": 0});
        night["result"]["watt_hours_period"] = json!({"2023-11-14T08:00:00-08:00": 0});
        night["result"]["watt_hours_day"] = json!({"2023-11-14": 0});
        let run = rig(
            "forecast-solar",
            json!({}),
            roof(),
            0,
            fresh(),
            move |_, _| reply(night.clone()),
        )
        .await;
        let fact = first_fact(&run.hub, "/forecast-solar/forecast", "solar.forecast@1").await;
        assert_eq!(
            fact,
            json!({"date":"2023-11-14","power_w":0,"today_kwh":0,"remaining_today_kwh":0,"updated_at":NOW})
        );
    }

    #[tokio::test]
    async fn forecast_solar_waits_out_rate_limits_and_failures() {
        let settings = merged(&roof(), "poll_interval_secs", json!(900));
        let limited = rig(
            "forecast-solar",
            json!({}),
            settings.clone(),
            4,
            fresh(),
            |n, _| {
                if n == 0 {
                    with_header(
                        stub_reply(429, "{}"),
                        "x-ratelimit-retry-at",
                        "2023-11-14T23:13:20+00:00",
                    )
                } else {
                    reply(forecast())
                }
            },
        )
        .await;
        limited.done().await;
        assert_eq!(limited.stored("asked"), [0, 3_600_000]);

        let other = fresh();
        let held = rig(
            "forecast-solar",
            json!({}),
            settings.clone(),
            0,
            other.clone(),
            |_, _| {
                stub_reply(
                    429,
                    json!({"message":{"ratelimit":{"retry-at":"2023-11-14T23:13:20Z"}}})
                        .to_string(),
                )
            },
        )
        .await;
        held.done().await;
        drop(held);
        let restarted = rig(
            "forecast-solar",
            json!({}),
            settings.clone(),
            4,
            other,
            |_, _| reply(forecast()),
        )
        .await;
        restarted.done().await;
        assert_eq!(restarted.stored("asked"), [3_600_000]);

        let path = "/forecast-solar/forecast";
        let mut negative = forecast();
        negative["result"]["watts"]["2023-11-14T13:00:00-08:00"] = json!(-1);
        let flaky = rig(
            "forecast-solar",
            json!({}),
            settings,
            3,
            fresh(),
            move |n, _| match n {
                0 => stub_reply(503, ""),
                1 => reply(negative.clone()),
                2 => None,
                _ => reply(forecast()),
            },
        )
        .await;
        flaky.done().await;
        assert_eq!(flaky.stored("asked"), [0, 900_000, 1_800_000, 2_700_000]);
        assert_eq!(
            first_fact(&flaky.hub, path, "availability@1").await["status"],
            "down"
        );
        assert_eq!(
            first_fact(&flaky.hub, path, "availability@1").await["status"],
            "up"
        );

        let refused = rig("forecast-solar", json!({}), roof(), 0, fresh(), |_, _| {
            stub_reply(400, "{}")
        })
        .await;
        assert_eq!(
            first_fact(&refused.hub, path, "availability@1").await["status"],
            "down"
        );
    }

    #[tokio::test]
    async fn forecast_solar_rejects_invalid_settings() {
        for (key, bad) in [
            ("latitude", json!(90.01)),
            ("latitude", json!("34")),
            ("latitude", Value::Null),
            ("longitude", json!(-180.5)),
            ("declination", json!(-1)),
            ("declination", json!(91)),
            ("azimuth", json!(200)),
            ("kwp", json!(0)),
            ("kwp", json!(-2)),
            ("kwp", json!(10001)),
            ("poll_interval_secs", json!(899)),
            ("poll_interval_secs", json!(86401)),
        ] {
            let message = failure("forecast-solar", merged(&roof(), key, bad.clone())).await;
            assert!(
                message.contains(&format!("Invalid setting {key}")),
                "{key}={bad}: {message}"
            );
        }
    }

    // Electricity Maps

    fn point(value: Value) -> Value {
        json!({"zone":"DK-DK2","unit":"gCO₂eq/kWh","flowTraced":true,"emissionFactorType":"lifecycle",
            "temporalGranularity":"hourly",
            "data":{"value":value,"datetime":"2023-11-14T22:00:00.000Z","updatedAt":"2023-11-14T22:05:00.250Z",
                "source":"Electricity Maps","isEstimated":false,"estimationMethod":null,"isResampled":false}})
    }

    // A cloud host cannot be a loopback server here, so the same script and headers
    // run over a local connection to prove the vault fills in the key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn electricity_maps_sends_its_key_from_the_vault_and_reads_carbon_intensity() {
        assert_cloud(
            "electricity-maps",
            "api.electricitymaps.com",
            "carbon.intensity@1",
        );
        let package = compile("electricity-maps", json!({}));
        let shipped = package.derived();
        assert_eq!(shipped.http.headers["auth-token"], "secret://api_key");
        assert_eq!(shipped.secret_fields, ["api_key"]);

        let port = listen(Router::new().route(
            "/v5/carbon-intensity/actuals/latest",
            get(|uri: Uri, headers: HeaderMap| async move {
                let token = headers.get("auth-token").and_then(|v| v.to_str().ok());
                if token == Some("grid-key") && uri.query() == Some("zone=DK-DK2") {
                    Json(point(json!(184.27))).into_response()
                } else {
                    StatusCode::UNAUTHORIZED.into_response()
                }
            }),
        ))
        .await;
        let local = script_source("electricity-maps")
            .replace(r#"egressHosts: ["api.electricitymaps.com"],"#, "")
            .replace(
                "cloudHttp: {",
                &format!("lanHttp: {{ port: {port}, cleartext: true,"),
            )
            .replace(r#"baseUrl: "https://api.electricitymaps.com","#, "")
            + r#"
            const __fetch = ctx.http.fetch;
            ctx.http.fetch = r => __fetch({ ...r, host: "127.0.0.1" });
            "#;
        for (key, status) in [("grid-key", "up"), ("wrong-key", "down")] {
            let broker = vault_broker("electricity-maps", &[("api_key", key)]);
            let harness =
                mount_script_with(&local, json!({}), broker, json!({"zone":"DK-DK2"})).await;
            assert_eq!(
                first_fact(&harness, "/electricity-maps/grid", "availability@1").await["status"],
                status
            );
            harness.shutdown();
        }

        let run = rig("electricity-maps", json!({}), json!({"zone":"DK-DK2"}), 1, fresh(), |_, url| {
            if url != "https://api.electricitymaps.com/v5/carbon-intensity/actuals/latest?zone=DK-DK2" {
                return stub_reply(404, "");
            }
            reply(point(json!(184.27)))
        })
        .await;
        assert_eq!(run.done().await, [1_800_000, 1_800_000]);
        assert_eq!(run.calls(), 2);
        let fact = first_fact(&run.hub, "/electricity-maps/grid", "carbon.intensity@1").await;
        assert_eq!(
            fact,
            json!({"zone":"DK-DK2","carbon_intensity_g_per_kwh":184.3,
            "is_estimated":false,"updated_at":"2023-11-14T22:05:00.250Z"})
        );
    }

    #[tokio::test]
    async fn electricity_maps_adds_optional_shares_and_rests_refused_ones() {
        let settings = json!({"zone":"DK-DK2","include_mix":true,"poll_interval_secs":300});
        let run = rig(
            "electricity-maps",
            json!({}),
            settings.clone(),
            1,
            fresh(),
            |_, url| {
                if url.contains("/v5/renewable-energy/actuals/latest?zone=DK-DK2") {
                    reply(point(json!(62)))
                } else if url.contains("/v5/carbon-free-energy/") {
                    stub_reply(403, r#"{"error":"forbidden"}"#)
                } else {
                    reply(point(json!(184)))
                }
            },
        )
        .await;
        assert_eq!(run.done().await, [300_000, 300_000]);
        assert_eq!(run.calls(), 5, "the refused share is not asked again");
        let fact = first_fact(&run.hub, "/electricity-maps/grid", "carbon.intensity@1").await;
        assert_eq!(fact["renewable_percent"], 62);
        assert!(fact.get("fossil_free_percent").is_none());

        let both = rig(
            "electricity-maps",
            json!({}),
            settings.clone(),
            0,
            fresh(),
            |_, url| {
                reply(point(json!(if url.contains("carbon-free") {
                    80
                } else {
                    50
                })))
            },
        )
        .await;
        let fact = first_fact(&both.hub, "/electricity-maps/grid", "carbon.intensity@1").await;
        assert_eq!(
            (&fact["renewable_percent"], &fact["fossil_free_percent"]),
            (&json!(50), &json!(80))
        );

        let broken = rig(
            "electricity-maps",
            json!({}),
            settings,
            0,
            fresh(),
            |_, url| {
                if url.contains("carbon-intensity") {
                    reply(point(json!(100)))
                } else {
                    stub_reply(200, "<html>")
                }
            },
        )
        .await;
        assert_eq!(
            first_fact(&broken.hub, "/electricity-maps/grid", "availability@1").await["status"],
            "up"
        );
    }

    #[tokio::test]
    async fn electricity_maps_keeps_carbon_and_waits_when_a_share_is_rate_limited() {
        let path = "/electricity-maps/grid";
        let settings = json!({"zone":"DK-DK2","include_mix":true,"poll_interval_secs":300});
        // The call that is limited, its retry delay and the wait that follows.
        for (limited, retry, delay) in [
            (1, "7200", 7_200_000),
            (1, "soon", 300_000),
            (2, "600", 600_000),
        ] {
            let run = rig(
                "electricity-maps",
                json!({}),
                settings.clone(),
                1,
                fresh(),
                move |n, url| {
                    if n == limited {
                        with_header(stub_reply(429, "{}"), "Retry-After", retry)
                    } else if url.contains("carbon-intensity") {
                        reply(point(json!(184)))
                    } else {
                        reply(point(json!(60)))
                    }
                },
            )
            .await;
            assert_eq!(run.done().await, [delay, 300_000]);
            let mut asked = vec![0; limited + 1];
            asked.extend_from_slice(&[delay; 3]);
            assert_eq!(
                run.stored("asked"),
                asked,
                "nothing more is asked until then"
            );

            let kept = first_fact(&run.hub, path, "carbon.intensity@1").await;
            assert_eq!(kept["carbon_intensity_g_per_kwh"], 184);
            assert_eq!(kept.get("renewable_percent").is_some(), limited == 2);
            assert!(kept.get("fossil_free_percent").is_none());
            assert_eq!(
                first_fact(&run.hub, path, "availability@1").await["status"],
                "up"
            );
            let next = first_fact(&run.hub, path, "carbon.intensity@1").await;
            assert_eq!(
                (&next["renewable_percent"], &next["fossil_free_percent"]),
                (&json!(60), &json!(60))
            );
        }
    }

    #[tokio::test]
    async fn electricity_maps_handles_refused_keys_and_bad_replies() {
        let path = "/electricity-maps/grid";
        let settings = json!({"zone":"DK-DK2"});
        for status in [401, 403, 404] {
            let run = rig(
                "electricity-maps",
                json!({}),
                settings.clone(),
                0,
                fresh(),
                move |_, _| stub_reply(status, r#"{"error":"Invalid auth-token"}"#),
            )
            .await;
            run.done().await;
            assert_eq!(
                first_fact(&run.hub, path, "availability@1").await["status"],
                "down",
                "{status}"
            );
        }
        let limited = rig(
            "electricity-maps",
            json!({}),
            settings.clone(),
            0,
            fresh(),
            |_, _| with_header(stub_reply(429, "{}"), "Retry-After", "7200"),
        )
        .await;
        assert_eq!(limited.done().await, [7_200_000]);

        let run = rig(
            "electricity-maps",
            json!({}),
            settings,
            4,
            fresh(),
            |n, _| match n {
                0 => reply(point(json!(300))),
                1 => stub_reply(500, ""),
                2 => reply(point(Value::Null)),
                3 => stub_reply(200, "not json"),
                _ => reply(point(json!(250))),
            },
        )
        .await;
        run.done().await;
        for status in ["up", "down", "up"] {
            assert_eq!(
                first_fact(&run.hub, path, "availability@1").await["status"],
                status
            );
        }
        assert_eq!(
            first_fact(&run.hub, path, "carbon.intensity@1").await["carbon_intensity_g_per_kwh"],
            300
        );
        assert_eq!(
            first_fact(&run.hub, path, "carbon.intensity@1").await["carbon_intensity_g_per_kwh"],
            250
        );
    }

    #[tokio::test]
    async fn electricity_maps_rejects_invalid_settings() {
        let long = "A".repeat(33);
        for zone in ["", "D", "DK DK2", "DE&lat=1", "../x", "DE\n", long.as_str()] {
            let message = failure("electricity-maps", json!({"zone":zone})).await;
            assert!(message.contains("Invalid zone"), "{zone:?}: {message}");
        }
        let fast = json!({"zone":"DE","poll_interval_secs":299});
        assert!(failure("electricity-maps", fast)
            .await
            .contains("poll_interval_secs"));
    }

    // Generic cameras

    fn camera(extra: Value) -> Value {
        let mut row = json!({"name":"Front Door","host":"127.0.0.1"});
        row.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        json!({"devices":[row]})
    }

    fn picture(kind: &str) -> Option<EgressResponse> {
        with_header(
            stub_reply(200, vec![0xff, 0xd8, 0xff, 0xd9]),
            "content-type",
            kind,
        )
    }

    const DOOR: &str = "/generic-camera/cameras/front-door";

    #[tokio::test]
    async fn generic_camera_reports_only_where_the_picture_is() {
        super::assert_manual_only(&compile("generic-camera", json!({})));
        assert!(
            !compile("generic-camera", json!({}))
                .derived()
                .controls_devices
        );

        let run = rig(
            "generic-camera",
            json!({"auth":""}),
            camera(json!({})),
            0,
            fresh(),
            |_, url| {
                if url == "http://127.0.0.1/snapshot.jpg" {
                    picture("image/jpeg")
                } else {
                    None
                }
            },
        )
        .await;
        assert_eq!(run.done().await, [60_000]);
        let fact = first_fact(&run.hub, DOOR, "camera.snapshot@1").await;
        assert_eq!(
            fact,
            json!({"camera":"front-door","path":"/snapshot.jpg","kind":"jpeg",
            "requires_auth":false,"observed_at":NOW})
        );
        assert_eq!(
            first_fact(&run.hub, DOOR, "camera.status@1").await["online"],
            true
        );

        let named = rig(
            "generic-camera",
            json!({"auth":""}),
            camera(json!({"name":"Küche"})),
            0,
            fresh(),
            |_, _| picture("image/jpeg"),
        )
        .await;
        // The hub derives the same id on its own.
        first_fact(
            &named.hub,
            "/generic-camera/cameras/camera-a9ec872e6619",
            "camera.snapshot@1",
        )
        .await;

        let params = json!({"tls":true,"port":8443,"auth":"digest","user":"viewer"});
        let settings = merged(
            &camera(json!({"still_path":"/cgi-bin/snapshot.cgi?channel=1&subtype=0"})),
            "poll_interval_secs",
            json!(30),
        );
        let run = rig("generic-camera", params, settings, 0, fresh(), |_, url| {
            if url == "https://127.0.0.1:8443/cgi-bin/snapshot.cgi?channel=1&subtype=0" {
                picture("Image/JPEG; charset=binary")
            } else {
                None
            }
        })
        .await;
        assert_eq!(run.done().await, [30_000]);
        let fact = first_fact(&run.hub, DOOR, "camera.snapshot@1").await;
        assert_eq!(fact["path"], "/cgi-bin/snapshot.cgi");
        assert_eq!(fact["query"], json!(["channel=1", "subtype=0"]));
        assert_eq!(fact["requires_auth"], true);

        for good in [
            "/axis-cgi/jpg/image.cgi?camera=1&resolution=640x480&compression=25",
            "/webcapture.jpg?command=snap&channel=1&stream=sub",
            "/cgi-bin/api.cgi?cmd=Snap&channel=0&snapType=main&width=1280&height=720",
            "/SnapshotJPEG?Resolution=320x240&Quality=Standard",
            "/cgi-bin/video.cgi?msubmenu=jpg&profile=Profile_1",
            "/onvif-http/snapshot?Profile_1",
            "/onvif-http/snapshot?Profile_101",
        ] {
            let settings = camera(json!({"still_path":good}));
            let run = rig(
                "generic-camera",
                json!({"auth":""}),
                settings,
                0,
                fresh(),
                move |_, url| {
                    if url.ends_with(good) {
                        picture("image/jpeg")
                    } else {
                        None
                    }
                },
            )
            .await;
            assert_eq!(run.done().await, [60_000], "{good}");
            let fact = first_fact(&run.hub, DOOR, "camera.snapshot@1").await;
            let query: Vec<&str> = good.split_once('?').unwrap().1.split('&').collect();
            assert_eq!(fact["query"], json!(query), "{good}");
        }
    }

    #[tokio::test]
    async fn generic_camera_refuses_pictures_that_are_not_jpeg() {
        const PNG: &[u8] = b"\x89PNG\r\n\x1a\n";
        for kind in ["image/png", "image/gif", "image/webp", "image/svg+xml"] {
            let run = rig(
                "generic-camera",
                json!({"auth":""}),
                camera(json!({})),
                2,
                fresh(),
                move |_, _| with_header(stub_reply(200, PNG), "content-type", kind),
            )
            .await;
            run.done().await;
            assert_eq!(
                first_fact(&run.hub, DOOR, "availability@1").await["status"],
                "down",
                "{kind}"
            );
            assert_eq!(
                first_fact(&run.hub, DOOR, "camera.status@1").await,
                json!({"online":false,"updated_at":"2023-11-14T22:15:20.000Z"}),
                "{kind}"
            );
            let quiet = std::time::Duration::from_millis(20);
            assert!(
                run.hub
                    .next_fact_matching(DOOR, hub::schema("camera.snapshot@1"), quiet)
                    .await
                    .is_err(),
                "{kind}"
            );
        }
    }

    #[tokio::test]
    async fn generic_camera_goes_down_after_three_failures_and_comes_back() {
        let run = rig(
            "generic-camera",
            json!({"auth":""}),
            camera(json!({})),
            6,
            fresh(),
            |n, _| match n {
                0 | 2 | 6 => picture("image/jpeg"),
                1 => picture("text/html"),
                3 => picture("image/png"),
                4 => stub_reply(500, ""),
                _ => None,
            },
        )
        .await;
        run.done().await;
        assert_eq!(run.calls(), 7);
        for status in ["up", "down", "up"] {
            assert_eq!(
                first_fact(&run.hub, DOOR, "availability@1").await["status"],
                status
            );
        }
        // Down at the third failure in a row, five minutes in; up again a minute later.
        for (online, at) in [
            (true, NOW),
            (false, "2023-11-14T22:18:20.000Z"),
            (true, "2023-11-14T22:19:20.000Z"),
        ] {
            assert_eq!(
                first_fact(&run.hub, DOOR, "camera.status@1").await,
                json!({"online":online,"updated_at":at})
            );
        }
        let first_two = rig(
            "generic-camera",
            json!({"auth":""}),
            camera(json!({})),
            1,
            fresh(),
            |_, _| stub_reply(200, "no content type"),
        )
        .await;
        assert_eq!(first_two.done().await.len(), 2);
        let quiet = std::time::Duration::from_millis(20);
        for schema in ["availability@1", "camera.status@1"] {
            assert!(first_two
                .hub
                .next_fact_matching(DOOR, hub::schema(schema), quiet)
                .await
                .is_err());
        }
    }

    #[tokio::test]
    async fn generic_camera_rejects_unsafe_snapshot_paths() {
        let long = format!("/{}", "a".repeat(128));
        for bad in [
            "snapshot.jpg",
            "http://192.0.2.1/a.jpg",
            "//192.0.2.1/a.jpg",
            "/a/../admin",
            "/..",
            "/a/%2e%2e/admin",
            "/./a.jpg",
            "/a\\..\\b",
            "/a\\b",
            "/a.jpg#x",
            "/a\r\nHost: x",
            "/a\u{0}",
            "/a b.jpg",
            "/a.jpg\n",
            "/a.jpg?channel=../../y",
            "/a.jpg?",
            "/a.cgi?user=me&pwd=x",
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
            long.as_str(),
        ] {
            let message = failure("generic-camera", camera(json!({"still_path":bad}))).await;
            assert!(
                message.contains("Invalid snapshot path"),
                "{bad:?}: {message}"
            );
        }
        let fast = merged(&camera(json!({})), "poll_interval_secs", json!(5));
        assert!(failure("generic-camera", fast)
            .await
            .contains("poll_interval_secs"));
    }
    #[test]
    fn generic_camera_picks_its_sign_in_from_host_choices() {
        let plan = |params: Value| compile("generic-camera", params).derived().clone();
        let basic = plan(json!({"auth":"basic","user":"viewer","port":8080}));
        assert_eq!(basic.transport, Transport::LanHttp { port: 8080 });
        assert!(basic.http.cleartext);
        assert_eq!(
            basic.http.auth,
            Some(HttpAuth::Basic {
                user: "viewer".into(),
                secret: "password".into()
            })
        );
        let digest = plan(json!({"tls":true,"auth":"digest","user":"viewer"}));
        assert_eq!(digest.transport, Transport::LanHttp { port: 443 });
        assert!(!digest.http.cleartext);
        assert_eq!(
            digest.http.auth,
            Some(HttpAuth::Digest {
                user: "viewer".into(),
                secret: "password".into()
            })
        );
        let open = plan(json!({"auth":""}));
        assert!(open.http.auth.is_none() && !open.http.cleartext && open.secret_fields.is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn generic_camera_signs_in_and_accepts_a_full_size_picture() {
        let port = listen(Router::new().route(
            "/snapshot.jpg",
            get(|headers: HeaderMap| async move {
                if !digest_ok(&headers) {
                    return (StatusCode::UNAUTHORIZED, [("www-authenticate", CHALLENGE)])
                        .into_response();
                }
                // Larger than a script may receive, common for a camera's main stream.
                ([("content-type", "image/jpeg")], vec![0u8; 900 * 1024]).into_response()
            }),
        ))
        .await;
        let source = script_source("generic-camera")
            + r#"
            const __fetch = ctx.http.fetch;
            ctx.http.fetch = async r => { const out = await __fetch(r); if (out.bytes.length) throw TypeError("body kept"); return out; };
        "#;
        let harness = mount_script_with(
            &source,
            json!({"port":port,"auth":"digest","user":"admin"}),
            vault_broker("generic-camera", &[("password", PASSWORD)]),
            camera(json!({})),
        )
        .await;
        assert_eq!(
            first_fact(&harness, DOOR, "availability@1").await["status"],
            "up"
        );
        harness.shutdown();
    }
}
