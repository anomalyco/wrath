//! Simulated end-to-end tests: a real hardened `wrath-core` bus, a real adapter, and a
//! channel-backed transport standing in for an MQTT broker.
//!
//! Nothing here touches the network. The bridge is a sequence of messages fed into the
//! transport, and every assertion is about what reached the bus or what the adapter published.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::sync::mpsc;
use wrath_adapter_sdk::testing::TestHarness;
use wrath_adapter_sdk::wrath_core::{
    Adapter, BusAction, EventKind, Origin, PrincipalId, SchemaName, SchemaPattern,
};
use wrath_adapter_zigbee::{
    zigbee_schemas, ChannelTransport, DeclaredDevice, ZigbeeAdapter, ZigbeeCapability,
    ZigbeeConfig, ZigbeeMessage, ZigbeeTransport,
};

const FACT_TIMEOUT: Duration = Duration::from_secs(5);
const PUBLISH_TIMEOUT: Duration = Duration::from_secs(5);

const LAMP_INVENTORY: &str = r#"[
    {
        "friendly_name": "Kitchen Lamp",
        "definition": {
            "model": "LED1545G12",
            "vendor": "IKEA",
            "exposes": [
                {
                    "type": "light",
                    "name": "light",
                    "property": "light",
                    "features": [
                        { "type": "switch", "name": "state", "property": "state", "access": 7 },
                        { "type": "numeric", "name": "brightness", "property": "brightness", "access": 7 }
                    ]
                }
            ]
        }
    },
    {
        "friendly_name": "hallway-sensor",
        "definition": {
            "exposes": [
                { "type": "numeric", "name": "temperature", "property": "temperature", "access": 1 },
                { "type": "numeric", "name": "battery", "property": "battery", "access": 1 }
            ]
        }
    },
    {
        "friendly_name": "remote",
        "definition": {
            "exposes": [
                { "type": "enum", "name": "action", "property": "action", "access": 1 }
            ]
        }
    }
]"#;

fn schema(raw: &str) -> SchemaName {
    SchemaName::parse(raw).expect("static schema name is valid")
}

fn message(topic: &str, payload: &str) -> ZigbeeMessage {
    ZigbeeMessage {
        topic: topic.to_string(),
        payload: payload.as_bytes().to_vec(),
        retained: false,
    }
}

struct Rig {
    harness: TestHarness,
    adapter: Arc<ZigbeeAdapter>,
    transport: Arc<ChannelTransport>,
    inbound: mpsc::Sender<ZigbeeMessage>,
    outbound: mpsc::Receiver<ZigbeeMessage>,
}

impl Rig {
    fn harness() -> TestHarness {
        let harness = TestHarness::new();
        // A host registers the descriptors it expects first; the adapter's own registration is
        // then idempotent rather than a conflict.
        for descriptor in zigbee_schemas() {
            harness
                .register_schema(descriptor)
                .expect("descriptor registration");
        }

        harness
    }

    async fn start(config: ZigbeeConfig) -> Self {
        let harness = Self::harness();
        let (transport, inbound, outbound) = ChannelTransport::pair();
        let transport = Arc::new(transport);
        let adapter = Arc::new(
            ZigbeeAdapter::new(config, Arc::clone(&transport) as Arc<dyn ZigbeeTransport>)
                .expect("adapter builds"),
        );
        let mounted: Arc<dyn Adapter> = adapter.clone();
        harness.mount_adapter(mounted).await.expect("mount");
        adapter.wait_ready().await.expect("ready");

        Self {
            harness,
            adapter,
            transport,
            inbound,
            outbound,
        }
    }

    async fn publish(&self, topic: &str, payload: &str) {
        self.inbound
            .send(message(topic, payload))
            .await
            .expect("transport accepts a message");
    }

    async fn next_publish(&mut self) -> ZigbeeMessage {
        tokio::time::timeout(PUBLISH_TIMEOUT, self.outbound.recv())
            .await
            .expect("a publish arrives")
            .expect("the outbound channel stays open")
    }
}

#[tokio::test]
async fn a_bridge_inventory_and_device_states_become_facts() {
    let rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish(
        "zigbee2mqtt/Kitchen Lamp",
        r#"{"state":"ON","brightness":127}"#,
    )
    .await;
    rig.publish(
        "zigbee2mqtt/hallway-sensor",
        r#"{"temperature":19.5,"battery":80}"#,
    )
    .await;

    let switch = rig
        .harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("switch fact");
    assert_eq!(switch.payload, json!({ "on": true }));

    let brightness = rig
        .harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/brightness",
            schema("brightness@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("brightness fact");
    assert_eq!(brightness.payload, json!({ "level": 0.5 }));

    let temperature = rig
        .harness
        .next_fact_matching(
            "/zigbee/hallway-sensor/temperature",
            schema("temperature@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("temperature fact");
    assert_eq!(temperature.payload, json!({ "celsius": 19.5 }));

    let availability = rig
        .harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/availability",
            schema("availability@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("availability fact");
    assert_eq!(availability.payload, json!({ "status": "up" }));

    let state = rig.adapter.shared().state().await;
    assert_eq!(state.device_count(), 3);
}

#[tokio::test]
async fn a_command_publishes_to_the_set_topic_and_is_acknowledged() {
    let mut rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"ON"}"#)
        .await;
    rig.harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("switch fact");

    let response = rig
        .harness
        .request(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            json!({ "on": false }),
        )
        .await
        .expect("correlated response");
    assert!(matches!(response.kind, EventKind::Response { .. }));
    assert_eq!(response.schema, schema("adapter.ack@1"));
    assert_eq!(response.payload, json!({ "ok": true }));

    let published = rig.next_publish().await;
    assert_eq!(published.topic, "zigbee2mqtt/Kitchen Lamp/set");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&published.payload).expect("json"),
        json!({ "state": "OFF" })
    );
    assert!(!published.retained);
}

#[tokio::test]
async fn a_brightness_command_publishes_a_raw_level() {
    let mut rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish(
        "zigbee2mqtt/Kitchen Lamp",
        r#"{"state":"ON","brightness":10}"#,
    )
    .await;
    rig.harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/brightness",
            schema("brightness@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("brightness fact");

    let response = rig
        .harness
        .request(
            "/zigbee/kitchen-lamp/brightness",
            schema("brightness@1"),
            json!({ "level": 1.0 }),
        )
        .await
        .expect("correlated response");
    assert_eq!(response.schema, schema("adapter.ack@1"));

    let published = rig.next_publish().await;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&published.payload).expect("json"),
        json!({ "brightness": 254, "state": "ON" })
    );
}

#[tokio::test]
async fn a_command_for_a_path_that_is_not_mounted_never_reaches_the_adapter() {
    let mut rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"ON"}"#)
        .await;
    rig.harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("switch fact");

    // Nothing is mounted at this path, so the bus refuses the request before the adapter ever
    // sees it: the outcome is an error or a rejection, never an acknowledgement.
    let outcome = rig
        .harness
        .request(
            "/zigbee/kitchen-lamp/cover",
            schema("cover@1"),
            json!({ "action": "open" }),
        )
        .await;
    if let Ok(event) = outcome {
        assert!(
            !matches!(event.kind, EventKind::Response { .. }),
            "an unmounted path must never be acknowledged"
        );
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(200), rig.outbound.recv())
            .await
            .is_err(),
        "a refused command must not publish"
    );
}

#[tokio::test]
async fn a_device_that_left_the_bridge_is_unmounted_and_cannot_receive_commands() {
    let switch = "/zigbee/kitchen-lamp/switch";
    let mut rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"ON"}"#)
        .await;
    rig.harness
        .next_fact_matching(switch, schema("switch@1"), FACT_TIMEOUT)
        .await
        .expect("switch fact");

    let path = wrath_adapter_sdk::wrath_core::Path::new(switch).unwrap();
    let original = rig.harness.bus().paths().resolve(&path).unwrap();
    rig.publish(
        "zigbee2mqtt/bridge/devices",
        r#"[{ "friendly_name": "remote", "definition": { "exposes": [
            { "type": "enum", "name": "action", "property": "action", "access": 1 }
        ] } }]"#,
    )
    .await;
    rig.publish("zigbee2mqtt/remote", r#"{"action":"single"}"#)
        .await;
    rig.harness
        .next_fact_matching("/zigbee/remote/button", schema("button@1"), FACT_TIMEOUT)
        .await
        .expect("button fact");

    let shared = rig.adapter.shared();
    assert_eq!(shared.state().await.device_count(), 1);
    assert_eq!(
        shared.mounted_keys().await,
        ["remote/availability", "remote/button"]
    );

    assert!(rig.harness.bus().paths().resolve(&path).is_none());
    assert!(rig
        .harness
        .request(switch, schema("switch@1"), json!({"on":false}))
        .await
        .is_err());
    assert!(
        tokio::time::timeout(Duration::from_millis(200), rig.outbound.recv())
            .await
            .is_err(),
        "a refused command must not publish"
    );

    // Reusing the slug must clear the previous value and target the new friendly name.
    rig.publish("zigbee2mqtt/kitchen-lamp", r#"{"state":"ON"}"#)
        .await;
    rig.harness
        .next_fact_matching(switch, schema("switch@1"), FACT_TIMEOUT)
        .await
        .expect("first value on the remounted switch");
    assert_ne!(rig.harness.bus().paths().resolve(&path).unwrap(), original);
    let response = rig
        .harness
        .request(switch, schema("switch@1"), json!({ "on": false }))
        .await
        .expect("correlated response");
    assert_eq!(response.schema, schema("adapter.ack@1"));
    assert_eq!(
        rig.next_publish().await.topic,
        "zigbee2mqtt/kitchen-lamp/set"
    );
}

#[tokio::test]
async fn a_malformed_command_payload_is_a_correlated_error() {
    let rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"ON"}"#)
        .await;
    rig.harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("switch fact");

    let response = rig
        .harness
        .request(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            json!({ "on": "yes" }),
        )
        .await
        .expect("correlated response");
    assert_eq!(response.schema, schema("adapter.error@1"));
    assert_eq!(response.payload["code"], json!("unsupported_command"));
}

#[tokio::test]
async fn a_reading_is_never_a_command_route() {
    let rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish("zigbee2mqtt/hallway-sensor", r#"{"temperature":19.5}"#)
        .await;
    rig.harness
        .next_fact_matching(
            "/zigbee/hallway-sensor/temperature",
            schema("temperature@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("temperature fact");

    // `temperature@1` is not a schema this adapter accepts, so the bus never routes a request
    // on it here: the outcome is a rejection or an error, never an acknowledgement.
    let outcome = rig
        .harness
        .request(
            "/zigbee/hallway-sensor/temperature",
            schema("temperature@1"),
            json!({ "celsius": 30.0 }),
        )
        .await;
    if let Ok(event) = outcome {
        assert!(
            !matches!(event.kind, EventKind::Response { .. }),
            "a reading must never be answered as a command"
        );
    }
}

#[tokio::test]
async fn unchanged_state_is_not_re_emitted() {
    let rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"ON"}"#)
        .await;
    rig.harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("switch fact");

    rig.harness.drain_events();
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"ON"}"#)
        .await;

    let repeated = rig
        .harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            Duration::from_millis(400),
        )
        .await;
    assert!(
        repeated.is_err(),
        "an unchanged state document must not produce a second fact"
    );

    // Restart the same adapter. A retained replay must still be suppressed, so the
    // first fact after the restart must be the change, not the repeated value.
    assert!(rig
        .harness
        .supervisor()
        .stop_adapter(&rig.adapter.manifest().principal));
    rig.harness
        .mount_app(rig.adapter.app())
        .await
        .expect("restart");
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"ON"}"#)
        .await;
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"OFF"}"#)
        .await;
    let changed = rig
        .harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("changed state is emitted");
    assert_eq!(changed.payload, json!({ "on": false }));

    // Retirement clears retained data but reserves ids. Replaying the same value must
    // register it on this runtime and emit the first fact again.
    let principal = &rig.adapter.manifest().principal;
    assert!(rig.harness.supervisor().stop_adapter(principal));
    rig.harness.supervisor().retire_owned_things(principal).unwrap();
    rig.harness.mount_app(rig.adapter.app()).await.unwrap();
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"OFF"}"#).await;
    let replay = rig.harness.next_fact_matching(
        "/zigbee/kitchen-lamp/switch", schema("switch@1"), FACT_TIMEOUT,
    ).await.unwrap();
    assert_eq!(replay.payload, changed.payload);
    assert_eq!(replay.thing_id, changed.thing_id);

    assert!(rig.harness.supervisor().stop_adapter(principal));
    let other = Rig::harness();
    other.mount_app(rig.adapter.app()).await.unwrap();
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"OFF"}"#).await;
    let rebound = other.next_fact_matching(
        "/zigbee/kitchen-lamp/switch", schema("switch@1"), FACT_TIMEOUT,
    ).await.unwrap();
    assert_eq!(rebound.payload, changed.payload);
    assert_ne!(rebound.thing_id, changed.thing_id);
    other.shutdown();
}

#[tokio::test]
async fn a_button_press_becomes_a_button_fact() {
    let rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish("zigbee2mqtt/remote", r#"{"action":"double"}"#)
        .await;

    let fact = rig
        .harness
        .next_fact_matching("/zigbee/remote/button", schema("button@1"), FACT_TIMEOUT)
        .await
        .expect("button fact");
    assert_eq!(fact.payload, json!({ "action": "double_press" }));
    assert_eq!(fact.provenance().origin, Origin::PhysicalControl);

    rig.publish("zigbee2mqtt/remote", r#"{"action":"brightness_up"}"#)
        .await;
    let other = rig
        .harness
        .next_fact_matching("/zigbee/remote/button", schema("button@1"), FACT_TIMEOUT)
        .await
        .expect("remote action");
    assert_eq!(other.provenance().origin, Origin::Adapter);
}

#[tokio::test]
async fn bridge_and_device_availability_reach_the_bus() {
    let rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"ON"}"#)
        .await;
    rig.harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("switch fact");
    rig.harness.drain_events();

    rig.publish("zigbee2mqtt/bridge/state", r#"{"state":"offline"}"#)
        .await;
    let down = rig
        .harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/availability",
            schema("availability@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("availability fact");
    assert_eq!(down.payload, json!({ "status": "down" }));
}

#[tokio::test]
async fn a_declared_and_pinned_lock_emits_and_accepts_commands() {
    let config = ZigbeeConfig::new()
        .expect("config")
        .with_declared_devices([DeclaredDevice::new("Front Door", [ZigbeeCapability::Lock])]);
    let mut rig = Rig::start(config).await;

    // A Critical thing must be pinned before it can emit, and the requester must be pinned too:
    // a path-glob grant on a newly mounted Critical thing downgrades to `Ask`.
    let adapter_principal = PrincipalId::new("/adapters/zigbee").expect("principal");
    let lock_schema = schema("lock@1");
    let thing_id = rig
        .harness
        .pin_adapter_critical_thing(
            &adapter_principal,
            "/zigbee/front-door/lock",
            lock_schema.clone(),
        )
        .expect("pin the lock thing");
    rig.harness
        .pin_thing(
            &PrincipalId::root(),
            BusAction::Request,
            thing_id,
            SchemaPattern::Exact(lock_schema.clone()),
        )
        .expect("pin the requester's interest");

    rig.publish(
        "zigbee2mqtt/bridge/devices",
        r#"[{ "friendly_name": "Front Door", "definition": { "exposes": [
            { "type": "lock", "name": "state", "property": "state", "access": 3 }
        ] } }]"#,
    )
    .await;
    rig.publish("zigbee2mqtt/Front Door", r#"{"state":"LOCK"}"#)
        .await;

    let fact = rig
        .harness
        .next_fact_matching("/zigbee/front-door/lock", schema("lock@1"), FACT_TIMEOUT)
        .await
        .expect("lock fact");
    assert_eq!(fact.payload, json!({ "locked": true, "state": "locked" }));

    let response = rig
        .harness
        .request(
            "/zigbee/front-door/lock",
            schema("lock@1"),
            json!({ "locked": false }),
        )
        .await
        .expect("correlated response");
    assert_eq!(response.schema, schema("adapter.ack@1"));

    let published = rig.next_publish().await;
    assert_eq!(published.topic, "zigbee2mqtt/Front Door/set");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&published.payload).expect("json"),
        json!({ "state": "UNLOCK" })
    );
}

fn desk_lamp_inventory(friendly_name: &str, ieee: &str) -> String {
    format!(
        r#"[{{ "ieee_address": "{ieee}", "friendly_name": "{friendly_name}", "definition": {{ "exposes": [
            {{ "type": "switch", "name": "state", "property": "state", "access": 7 }}
        ] }} }}]"#
    )
}

#[tokio::test]
async fn every_capability_thing_is_shown_by_a_distinct_name() {
    let rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish(
        "zigbee2mqtt/Kitchen Lamp",
        r#"{"state":"ON","brightness":127}"#,
    )
    .await;
    rig.publish(
        "zigbee2mqtt/hallway-sensor",
        r#"{"temperature":19.5,"battery":80}"#,
    )
    .await;

    for (path, shown) in [
        ("/zigbee/kitchen-lamp/switch", "Kitchen Lamp Switch"),
        ("/zigbee/kitchen-lamp/brightness", "Kitchen Lamp Brightness"),
        ("/zigbee/hallway-sensor/temperature", "hallway-sensor Temperature"),
        ("/zigbee/hallway-sensor/battery", "hallway-sensor Battery"),
    ] {
        let fact = rig
            .harness
            .next_fact_matching(path, schema("name@1"), FACT_TIMEOUT)
            .await
            .unwrap_or_else(|err| panic!("{path} has no name: {err}"));
        assert_eq!(fact.payload, json!({ "name": shown }), "{path}");
    }
    // The availability thing is not a device of its own and carries no name.
    assert!(rig
        .harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/availability",
            schema("name@1"),
            Duration::from_millis(200),
        )
        .await
        .is_err());
}

#[tokio::test]
async fn a_declared_lock_is_shown_by_its_name() {
    let config = ZigbeeConfig::new()
        .expect("config")
        .with_declared_devices([DeclaredDevice::new("Front Door", [ZigbeeCapability::Lock])]);
    let rig = Rig::start(config).await;
    let name = rig
        .harness
        .next_fact_matching("/zigbee/front-door/lock", schema("name@1"), FACT_TIMEOUT)
        .await
        .expect("the declared lock is named");
    assert_eq!(name.payload, json!({ "name": "Front Door" }));
    // The lock still accepts only its own Critical command, never the name.
    let manifest = rig.adapter.manifest();
    assert!(manifest
        .schemas_accepted
        .iter()
        .all(|accepted| accepted.as_str() != "name@1"));
}

#[tokio::test]
async fn replaced_hardware_under_the_same_name_gets_a_new_identity() {
    let switch = "/zigbee/desk-lamp/switch";
    let rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish(
        "zigbee2mqtt/bridge/devices",
        &desk_lamp_inventory("Desk Lamp", "0x00158d0000000001"),
    )
    .await;
    rig.publish("zigbee2mqtt/Desk Lamp", r#"{"state":"ON"}"#)
        .await;
    let first = rig
        .harness
        .next_fact_matching(switch, schema("switch@1"), FACT_TIMEOUT)
        .await
        .expect("switch fact");

    // The bridge now reports different hardware under the same friendly name.
    rig.publish(
        "zigbee2mqtt/bridge/devices",
        &desk_lamp_inventory("Desk Lamp", "0x00158d00000000ff"),
    )
    .await;
    rig.publish("zigbee2mqtt/Desk Lamp", r#"{"state":"ON"}"#)
        .await;
    let second = rig
        .harness
        .next_fact_matching(switch, schema("switch@1"), FACT_TIMEOUT)
        .await
        .expect("the new hardware reports again, even with the same value");
    assert_ne!(
        second.thing_id, first.thing_id,
        "new hardware must never inherit the old identity or its approvals"
    );

    // The same hardware reported again keeps its identity.
    rig.publish(
        "zigbee2mqtt/bridge/devices",
        &desk_lamp_inventory("Desk Lamp", "0x00158D00000000FF"),
    )
    .await;
    rig.publish("zigbee2mqtt/Desk Lamp", r#"{"state":"OFF"}"#)
        .await;
    let third = rig
        .harness
        .next_fact_matching(switch, schema("switch@1"), FACT_TIMEOUT)
        .await
        .expect("switch fact");
    assert_eq!(third.payload, json!({ "on": false }));
    assert_eq!(third.thing_id, second.thing_id);
}

#[tokio::test]
async fn a_rename_on_the_bridge_keeps_the_thing_and_shows_the_new_name() {
    let switch = "/zigbee/desk-lamp/switch";
    let mut rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish(
        "zigbee2mqtt/bridge/devices",
        &desk_lamp_inventory("Desk Lamp", "0x00158d0000000001"),
    )
    .await;
    rig.publish("zigbee2mqtt/Desk Lamp", r#"{"state":"ON"}"#)
        .await;
    let before = rig
        .harness
        .next_fact_matching(switch, schema("name@1"), FACT_TIMEOUT)
        .await
        .expect("name fact");
    assert_eq!(before.payload, json!({ "name": "Desk Lamp" }));

    rig.publish(
        "zigbee2mqtt/bridge/devices",
        &desk_lamp_inventory("Reading Lamp", "0x00158d0000000001"),
    )
    .await;
    let after = rig
        .harness
        .next_fact_matching(switch, schema("name@1"), FACT_TIMEOUT)
        .await
        .expect("the new name is shown");
    assert_eq!(after.payload, json!({ "name": "Reading Lamp" }));
    assert_eq!(after.thing_id, before.thing_id, "a rename keeps the identity");

    let response = rig
        .harness
        .request(switch, schema("switch@1"), json!({ "on": false }))
        .await
        .expect("correlated response");
    assert_eq!(response.schema, schema("adapter.ack@1"));
    assert_eq!(rig.next_publish().await.topic, "zigbee2mqtt/Reading Lamp/set");
}

#[tokio::test]
async fn the_transport_is_subscribed_to_the_bridge_grammar() {
    let rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    assert_eq!(
        rig.transport.subscriptions().await,
        vec![
            "zigbee2mqtt/bridge/state".to_string(),
            "zigbee2mqtt/bridge/devices".to_string(),
            "zigbee2mqtt/+".to_string(),
            "zigbee2mqtt/+/availability".to_string(),
            "zigbee2mqtt/zcl/+/+".to_string(),
        ]
    );
}

#[tokio::test]
async fn a_native_zcl_frame_reaches_the_bus() {
    let rig = Rig::start(ZigbeeConfig::new().expect("config")).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;

    // On/Off report: frame control 0x18, sequence 1, command 0x0A, attribute 0x0000, boolean.
    let mut payload = vec![0x18u8, 0x01, 0x0A];
    payload.extend_from_slice(&0x0000u16.to_le_bytes());
    payload.push(0x10);
    payload.push(1);
    rig.inbound
        .send(ZigbeeMessage {
            topic: "zigbee2mqtt/zcl/0006/Kitchen Lamp".to_string(),
            payload,
            retained: false,
        })
        .await
        .expect("transport accepts a message");

    let fact = rig
        .harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("switch fact from a native frame");
    assert_eq!(fact.payload, json!({ "on": true }));
}

#[tokio::test]
async fn an_oversized_payload_is_dropped_without_stopping_the_adapter() {
    let rig = Rig::start(ZigbeeConfig::new().expect("config").with_limits(16, 8, 32)).await;
    rig.publish("zigbee2mqtt/bridge/devices", LAMP_INVENTORY)
        .await;
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"ON"}"#)
        .await;
    rig.harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("switch fact");
    rig.harness.drain_events();

    let oversized = format!("{{\"state\":\"OFF\",\"pad\":\"{}\"}}", "x".repeat(512));
    rig.publish("zigbee2mqtt/Kitchen Lamp", &oversized).await;

    // The adapter keeps running: a later well-formed frame still lands.
    rig.publish("zigbee2mqtt/Kitchen Lamp", r#"{"state":"OFF"}"#)
        .await;
    let fact = rig
        .harness
        .next_fact_matching(
            "/zigbee/kitchen-lamp/switch",
            schema("switch@1"),
            FACT_TIMEOUT,
        )
        .await
        .expect("the adapter survives a rejected frame");
    assert_eq!(fact.payload, json!({ "on": false }));
}
