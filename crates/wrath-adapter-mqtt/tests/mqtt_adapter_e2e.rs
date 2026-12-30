//! End-to-end integration tests for `wrath-adapter-mqtt` using `MockMqttBroker`
//! and a real `wrath-core` `EventBus` + `Supervisor`.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use wrath_adapter_mqtt::{
    schemas, DiscoveryComponent, MockMqttBroker, MockMqttTransport, MqttAdapter, MqttAdapterConfig,
};
use wrath_core::{
    BusAction, DeliveryClass, Event, EventBus, EventKind, Grant, GrantEffect, GrantTarget, Origin,
    PathGlob, PrincipalId, PrincipalKind, Route, RouteFilter, SchemaName, SchemaPattern,
    SubscriberClass, Supervisor,
};

async fn next_event_matching(
    sub: &wrath_core::Subscription,
    schema: SchemaName,
    timeout: Duration,
) -> Event {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "timed out waiting for event with schema {schema}"
        );
        let delivery = tokio::time::timeout(remaining, sub.recv())
            .await
            .expect("timeout waiting for bus event")
            .expect("subscription closed unexpectedly");
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
        if delivery.event.schema == schema {
            return delivery.event;
        }
    }
}

/// Pins one Thing as the hub does when a person confirms a newly found lock or garage door: the
/// observer's `Request` and `Receive`, and the adapter's `Emit` and `Receive` (a Critical
/// trait on a new Thing is never covered by a path grant).
fn pin_for_requests(bus: &EventBus, observer: &PrincipalId, thing: wrath_core::ThingId) {
    let adapter = PrincipalId::new("/adapters/mqtt").unwrap();
    for (principal, action) in [
        (observer.clone(), BusAction::Request),
        (observer.clone(), BusAction::Receive),
        (adapter.clone(), BusAction::Emit),
        (adapter, BusAction::Receive),
    ] {
        bus.grants()
            .add_grant(Grant::new(
                principal,
                action,
                GrantTarget::Thing(thing),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
}

fn setup_bus_and_adapter() -> (
    Arc<EventBus>,
    Arc<Supervisor>,
    MockMqttBroker,
    Arc<MockMqttTransport>,
    Arc<MqttAdapter>,
    PrincipalId,
) {
    let bus = EventBus::new("mqtt-test-bus");
    let sup = Supervisor::new(Arc::clone(&bus));
    let broker = MockMqttBroker::new();
    let transport = broker.connect_client();
    let cfg = MqttAdapterConfig {
        allowed_command_topics: [
            "zigbee2mqtt/#",
            "tasmota/#",
            "zwave/#",
            "shellies/#",
            "esphome/#",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        ..MqttAdapterConfig::default()
    };
    let adapter = Arc::new(MqttAdapter::new(
        cfg,
        Arc::clone(&transport) as Arc<dyn wrath_adapter_mqtt::MqttTransport>,
    ));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants().register_principal(
        observer.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    let all_mqtt = PathGlob::new("/adapters/mqtt/**").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(all_mqtt.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Request,
            GrantTarget::PathGlob(all_mqtt),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();

    (bus, sup, broker, transport, adapter, observer)
}

#[tokio::test]
async fn zigbee2mqtt_light_sensor_availability_and_command_roundtrip() {
    let (bus, sup, broker, _transport, adapter, observer) = setup_bus_and_adapter();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 128 },
    ));

    // Wait briefly for the adapter to finish initial discovery subscriptions.
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 1. Zigbee2MQTT publishes a JSON-schema light + nested sensor sharing one device block.
    broker.publish_str(
        "homeassistant/light/0x00158d0001a2b3c4/light/config",
        r#"{
            "unique_id": "0x00158d0001a2b3c4_light_zigbee2mqtt",
            "name": "Living Room Lamp",
            "schema": "json",
            "brightness": true,
            "brightness_scale": 254,
            "state_topic": "zigbee2mqtt/living_room_lamp",
            "command_topic": "zigbee2mqtt/living_room_lamp/set",
            "availability_mode": "all",
            "availability": [
                {"topic": "zigbee2mqtt/bridge/state", "value_template": "{{ value_json.state }}"},
                {"topic": "zigbee2mqtt/living_room_lamp/availability", "value_template": "{{ value_json.state }}"}
            ],
            "device": {
                "identifiers": ["zigbee2mqtt_0x00158d0001a2b3c4"],
                "manufacturer": "Philips",
                "model": "Hue White",
                "name": "Living Room Lamp"
            }
        }"#,
        true,
    );

    let mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(
        mounted.path.as_str(),
        "/adapters/mqtt/zigbee2mqtt_0x00158d0001a2b3c4/light"
    );
    assert_eq!(mounted.payload["component"], json!("light"));
    assert_eq!(mounted.payload["device"]["manufacturer"], json!("Philips"));
    let light_thing_id = mounted.thing_id;
    let light_path = mounted.path.clone();

    // Publish second component under the SAME device (temperature sensor with value_template).
    broker.publish_str(
        "homeassistant/sensor/0x00158d0001a2b3c4/temperature/config",
        r#"{
            "unique_id": "0x00158d0001a2b3c4_temp_zigbee2mqtt",
            "name": "Lamp Temperature",
            "state_topic": "zigbee2mqtt/living_room_lamp",
            "value_template": "{{ value_json.temperature | float | round(1) }}",
            "unit_of_measurement": "C",
            "device_class": "temperature",
            "device": {
                "identifiers": ["zigbee2mqtt_0x00158d0001a2b3c4"],
                "name": "Living Room Lamp"
            }
        }"#,
        true,
    );

    let sensor_mounted =
        next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(
        sensor_mounted.path.as_str(),
        "/adapters/mqtt/zigbee2mqtt_0x00158d0001a2b3c4/temperature"
    );

    // 2. Test availability_mode: "all" (offline until BOTH bridge & device are online).
    broker.publish_str("zigbee2mqtt/bridge/state", r#"{"state":"online"}"#, true);
    let avty1 = next_event_matching(&sub, schemas::availability(), Duration::from_secs(2)).await;
    assert_eq!(avty1.thing_id, light_thing_id);
    assert_eq!(avty1.payload["status"], json!("down"));

    broker.publish_str(
        "zigbee2mqtt/living_room_lamp/availability",
        r#"{"state":"online"}"#,
        true,
    );
    let avty2 = next_event_matching(&sub, schemas::availability(), Duration::from_secs(2)).await;
    assert_eq!(avty2.thing_id, light_thing_id);
    assert_eq!(avty2.payload["status"], json!("up"));

    // 3. Inbound MQTT state publish produces BOTH light.state@1 and sensor.reading@1!
    broker.publish_str(
        "zigbee2mqtt/living_room_lamp",
        r#"{"state":"ON","brightness":127,"temperature":22.46}"#,
        false,
    );

    let mut got_light = None;
    let mut got_sensor = None;
    for _ in 0..12 {
        let ev = tokio::time::timeout(Duration::from_secs(2), sub.recv())
            .await
            .unwrap()
            .unwrap()
            .event;
        if ev.schema == schemas::light_state() {
            got_light = Some(ev);
        } else if ev.schema == schemas::sensor_reading() {
            got_sensor = Some(ev);
        }
        if got_light.is_some() && got_sensor.is_some() {
            break;
        }
    }

    let light_ev = got_light.expect("expected light.state@1");
    assert_eq!(light_ev.thing_id, light_thing_id);
    assert_eq!(light_ev.payload["on"], json!(true));
    assert_eq!(light_ev.payload["brightness"], json!(127.0));
    assert_eq!(light_ev.payload["brightness_pct"], json!(50));

    let sensor_ev = got_sensor.expect("expected sensor.reading@1");
    assert_eq!(sensor_ev.payload["value"], json!(22.5));
    assert_eq!(sensor_ev.payload["unit"], json!("C"));
    assert_eq!(sensor_ev.payload["device_class"], json!("temperature"));

    // 4. Outbound Wrath Request -> MQTT command publish + correlated Response!
    let req = Event::request(
        light_thing_id,
        light_path.clone(),
        schemas::light_command_request(),
        json!({ "on": true, "brightness_pct": 100 }),
        2_000,
        observer.clone(),
        Origin::Human,
    );
    let resp = bus.request(req).await.unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(resp.schema, schemas::light_command_response());
    assert_eq!(resp.payload["ok"], json!(true));

    let cmd_msgs = broker.published_on("zigbee2mqtt/living_room_lamp/set");
    assert_eq!(cmd_msgs.len(), 1);
    let cmd_json: serde_json::Value = serde_json::from_slice(&cmd_msgs[0].payload).unwrap();
    assert_eq!(cmd_json["state"], json!("ON"));
    assert_eq!(cmd_json["brightness"], json!(254));

    assert_eq!(adapter.mounted_things().len(), 2);
    sup.shutdown_all();
}

#[tokio::test]
async fn covers_all_remaining_components_zwave_tasmota_shelly_esphome_frigate() {
    let (bus, sup, broker, _transport, adapter, observer) = setup_bus_and_adapter();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 256 },
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 1. Tasmota switch (abbreviated keys + `~`)
    broker.publish_str(
        "homeassistant/switch/tasmota_01/relay/config",
        r#"{
            "~": "tasmota/desk",
            "uniq_id": "tasmota_desk_1",
            "stat_t": "~/stat/POWER",
            "cmd_t": "~/cmnd/POWER",
            "pl_on": "ON",
            "pl_off": "OFF"
        }"#,
        true,
    );
    let sw_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // 2. Z-Wave JS UI lock
    broker.publish_str(
        "homeassistant/lock/node_4/front_door/config",
        r#"{
            "unique_id": "zwave_node4_lock",
            "state_topic": "zwave/front_door/lock/state",
            "command_topic": "zwave/front_door/lock/set",
            "value_template": "{{ value_json.state }}",
            "payload_lock": "LOCK",
            "payload_unlock": "UNLOCK",
            "state_locked": "LOCKED",
            "state_unlocked": "UNLOCKED"
        }"#,
        true,
    );
    let lock_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // 3. Shelly cover
    broker.publish_str(
        "homeassistant/cover/shelly_25/blinds/config",
        r#"{
            "unique_id": "shelly_blinds_1",
            "state_topic": "shellies/blinds/roller/0",
            "command_topic": "shellies/blinds/roller/0/command",
            "position_topic": "shellies/blinds/roller/0/pos",
            "set_position_topic": "shellies/blinds/roller/0/command/pos",
            "payload_open": "open",
            "payload_close": "close",
            "payload_stop": "stop"
        }"#,
        true,
    );
    let cover_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // 4. ESPHome-MQTT climate + fan + button
    broker.publish_str(
        "homeassistant/climate/esphome_hvac/thermostat/config",
        r#"{
            "unique_id": "esphome_climate_1",
            "current_temperature_topic": "esphome/hvac/curr_temp",
            "temperature_state_topic": "esphome/hvac/target_temp",
            "temperature_command_topic": "esphome/hvac/target_temp/set",
            "mode_state_topic": "esphome/hvac/mode",
            "mode_command_topic": "esphome/hvac/mode/set"
        }"#,
        true,
    );
    let climate_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    broker.publish_str(
        "homeassistant/fan/esphome_air/purifier/config",
        r#"{
            "unique_id": "esphome_fan_1",
            "state_topic": "esphome/air/state",
            "command_topic": "esphome/air/set",
            "percentage_state_topic": "esphome/air/speed",
            "percentage_command_topic": "esphome/air/speed/set"
        }"#,
        true,
    );
    let fan_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    broker.publish_str(
        "homeassistant/button/esphome_air/reboot/config",
        r#"{
            "unique_id": "esphome_btn_1",
            "state_topic": "esphome/air/reboot/event",
            "command_topic": "esphome/air/reboot/press",
            "payload_press": "REBOOT"
        }"#,
        true,
    );
    let btn_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // 5. Frigate binary_sensor (4-segment discovery topic without node_id)
    broker.publish_str(
        "homeassistant/binary_sensor/frigate_front_person/config",
        r#"{
            "unique_id": "frigate_front_person",
            "state_topic": "frigate/front/person/occupancy",
            "device_class": "occupancy",
            "payload_on": "ON",
            "payload_off": "OFF"
        }"#,
        true,
    );
    let bs_mounted = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(bs_mounted.payload["component"], json!("binary_sensor"));

    // Test inbound states
    broker.publish_str("tasmota/desk/stat/POWER", "ON", false);
    let sw_ev = next_event_matching(&sub, schemas::switch_state(), Duration::from_secs(2)).await;
    assert_eq!(sw_ev.payload["on"], json!(true));

    broker.publish_str("zwave/front_door/lock/state", r#"{"state":"LOCKED"}"#, false);
    let lock_ev = next_event_matching(&sub, schemas::lock_state(), Duration::from_secs(2)).await;
    assert_eq!(lock_ev.payload["locked"], json!(true));

    broker.publish_str("shellies/blinds/roller/0/pos", "65", false);
    let cover_ev = next_event_matching(&sub, schemas::cover_state(), Duration::from_secs(2)).await;
    assert_eq!(cover_ev.payload["position"], json!(65));

    broker.publish_str("esphome/hvac/curr_temp", "21.5", false);
    let clim_ev = next_event_matching(&sub, schemas::climate_state(), Duration::from_secs(2)).await;
    assert_eq!(clim_ev.payload["current_temperature"], json!(21.5));

    broker.publish_str("esphome/air/speed", "75", false);
    let fan_ev = next_event_matching(&sub, schemas::fan_state(), Duration::from_secs(2)).await;
    assert_eq!(fan_ev.payload["percentage"], json!(75));

    broker.publish_str("esphome/air/reboot/event", "PRESSED", false);
    let btn_ev = next_event_matching(&sub, schemas::button_event(), Duration::from_secs(2)).await;
    assert_eq!(btn_ev.payload["pressed"], json!(true));

    broker.publish_str("frigate/front/person/occupancy", "ON", false);
    let bs_ev = next_event_matching(&sub, schemas::binary_sensor_state(), Duration::from_secs(2)).await;
    assert_eq!(bs_ev.payload["active"], json!(true));

    // Test outbound commands
    let sw_resp = bus
        .request(Event::request(
            sw_mounted.thing_id,
            sw_mounted.path.clone(),
            schemas::switch_command_request(),
            json!({ "on": false }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(sw_resp.kind, EventKind::Response { .. }));
    assert_eq!(broker.published_on("tasmota/desk/cmnd/POWER")[0].payload, b"OFF");

    let lock_resp = bus
        .request(Event::request(
            lock_mounted.thing_id,
            lock_mounted.path.clone(),
            schemas::lock_command_request(),
            json!({ "action": "unlock" }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    // A lock and its legacy command schema are Critical: unpinned requests are rejected by the
    // bus before reaching the adapter, and nothing is sent.
    assert!(matches!(lock_resp.kind, EventKind::Rejection { .. }));
    assert!(broker.published_on("zwave/front_door/lock/set").is_empty());

    // Even after pinning, the older MQTT-only lock request is refused by the adapter, while
    // `lock@1` (SafetyClass::Critical) drives it.
    pin_for_requests(&bus, &observer, lock_mounted.thing_id);
    let legacy_lock_resp = bus
        .request(Event::request(
            lock_mounted.thing_id,
            lock_mounted.path.clone(),
            schemas::lock_command_request(),
            json!({ "action": "unlock" }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(legacy_lock_resp.kind, EventKind::Response { .. }));
    assert_eq!(legacy_lock_resp.payload["ok"], json!(false));
    assert!(broker.published_on("zwave/front_door/lock/set").is_empty());

    let lock_resp = bus
        .request(Event::request(
            lock_mounted.thing_id,
            lock_mounted.path.clone(),
            SchemaName::parse("lock@1").unwrap(),
            json!({ "locked": false }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert_eq!(lock_resp.payload["ok"], json!(true));
    assert_eq!(broker.published_on("zwave/front_door/lock/set")[0].payload, b"UNLOCK");

    let cover_resp = bus
        .request(Event::request(
            cover_mounted.thing_id,
            cover_mounted.path.clone(),
            schemas::cover_command_request(),
            json!({ "position": 30 }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(cover_resp.kind, EventKind::Rejection { .. }));
    assert!(broker.published_on("shellies/blinds/roller/0/command/pos").is_empty());

    pin_for_requests(&bus, &observer, cover_mounted.thing_id);
    let legacy_cover_resp = bus
        .request(Event::request(
            cover_mounted.thing_id,
            cover_mounted.path.clone(),
            schemas::cover_command_request(),
            json!({ "position": 30 }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(legacy_cover_resp.kind, EventKind::Response { .. }));
    assert_eq!(legacy_cover_resp.payload["ok"], json!(false));
    assert!(broker.published_on("shellies/blinds/roller/0/command/pos").is_empty());
    let cover_resp = bus
        .request(Event::request(
            cover_mounted.thing_id,
            cover_mounted.path.clone(),
            SchemaName::parse("cover@1").unwrap(),
            json!({ "position": 0.3 }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert_eq!(cover_resp.payload["ok"], json!(true));
    assert_eq!(broker.published_on("shellies/blinds/roller/0/command/pos")[0].payload, b"30");

    let clim_resp = bus
        .request(Event::request(
            climate_mounted.thing_id,
            climate_mounted.path.clone(),
            schemas::climate_command_request(),
            json!({ "mode": "heat", "target_temperature": 23.0 }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(clim_resp.kind, EventKind::Response { .. }));
    assert_eq!(broker.published_on("esphome/hvac/mode/set")[0].payload, b"heat");
    assert_eq!(broker.published_on("esphome/hvac/target_temp/set")[0].payload, b"23");

    let fan_resp = bus
        .request(Event::request(
            fan_mounted.thing_id,
            fan_mounted.path.clone(),
            schemas::fan_command_request(),
            json!({ "on": true, "percentage": 80 }),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(fan_resp.kind, EventKind::Response { .. }));
    assert_eq!(broker.published_on("esphome/air/set")[0].payload, b"ON");
    assert_eq!(broker.published_on("esphome/air/speed/set")[0].payload, b"80");

    let btn_resp = bus
        .request(Event::request(
            btn_mounted.thing_id,
            btn_mounted.path.clone(),
            schemas::button_command_request(),
            json!({}),
            2_000,
            observer.clone(),
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(btn_resp.kind, EventKind::Response { .. }));
    assert_eq!(broker.published_on("esphome/air/reboot/press")[0].payload, b"REBOOT");

    assert_eq!(adapter.mounted_things().len(), 7);
    sup.shutdown_all();
}

#[tokio::test]
async fn stable_thing_id_on_update_clean_unmount_and_hardware_replacement() {
    let (bus, sup, broker, _transport, adapter, observer) = setup_bus_and_adapter();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;

    let disc_topic = "homeassistant/switch/office/plug/config";
    broker.publish_str(
        disc_topic,
        r#"{"unique_id":"uid_plug_a","name":"Office Plug","state_topic":"office/plug/state"}"#,
        true,
    );
    let m1 = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    let first_tid = m1.thing_id;

    // Republishing updated config for the SAME unique_id preserves exact ThingId.
    broker.publish_str(
        disc_topic,
        r#"{"unique_id":"uid_plug_a","name":"Office Plug Renamed","state_topic":"office/plug/state_v2"}"#,
        true,
    );
    let m2 = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(m2.thing_id, first_tid);
    assert_eq!(
        adapter.thing_by_unique_id("uid_plug_a").unwrap().component,
        DiscoveryComponent::Switch
    );

    // Empty payload removes config -> unmounts cleanly & emits offline + unmounted.
    broker.publish_str(disc_topic, "", true);
    let avty_off = next_event_matching(&sub, schemas::availability(), Duration::from_secs(2)).await;
    assert_eq!(avty_off.thing_id, first_tid);
    assert_eq!(avty_off.payload["status"], json!("down"));

    let unmounted =
        next_event_matching(&sub, schemas::mqtt_thing_unmounted(), Duration::from_secs(2)).await;
    assert_eq!(unmounted.thing_id, first_tid);
    assert!(adapter.thing_by_unique_id("uid_plug_a").is_none());

    // Re-publishing SAME unique_id keeps the stable ThingId.
    broker.publish_str(
        disc_topic,
        r#"{"unique_id":"uid_plug_a","name":"Office Plug Back","state_topic":"office/plug/state"}"#,
        true,
    );
    let m3 = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(m3.thing_id, first_tid);

    // Unmount again, then mount a DIFFERENT unique_id at the same path -> mints NEW ThingId (Invariant 1)!
    broker.publish_str(disc_topic, "", true);
    let _ = next_event_matching(&sub, schemas::mqtt_thing_unmounted(), Duration::from_secs(2)).await;

    broker.publish_str(
        disc_topic,
        r#"{"unique_id":"uid_plug_replacement","name":"New Hardware Plug","state_topic":"office/plug/state"}"#,
        true,
    );
    let m4 = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_ne!(m4.thing_id, first_tid);
    assert_eq!(m4.thing_id.generation, first_tid.generation + 1);

    sup.shutdown_all();
}

#[tokio::test]
async fn reconnect_resubscribes_active_state_and_availability_topics() {
    let (bus, sup, broker, transport, _adapter, observer) = setup_bus_and_adapter();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;

    broker.publish_str(
        "homeassistant/sensor/garage/temp/config",
        r#"{
            "unique_id": "garage_temp_1",
            "state_topic": "garage/temp/state",
            "availability_topic": "garage/temp/lwt"
        }"#,
        true,
    );
    let _ = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // Simulate a clean-session MQTT broker disconnect + reconnect (drops all server subscriptions).
    broker.simulate_reconnect(transport.client_id());
    tokio::time::sleep(Duration::from_millis(40)).await;

    // State and availability publishes after reconnect MUST still be received!
    broker.publish_str("garage/temp/lwt", "online", false);
    let avty = next_event_matching(&sub, schemas::availability(), Duration::from_secs(2)).await;
    assert_eq!(avty.payload["status"], json!("up"));

    broker.publish_str("garage/temp/state", "19.5", false);
    let reading = next_event_matching(&sub, schemas::sensor_reading(), Duration::from_secs(2)).await;
    assert_eq!(reading.payload["value"], json!(19.5));

    sup.shutdown_all();
}

#[tokio::test]
async fn rejects_unique_id_takeover_wildcard_topics_and_enforces_entity_cap() {
    let bus = EventBus::new("mqtt-sec-bus");
    let sup = Supervisor::new(Arc::clone(&bus));
    let broker = MockMqttBroker::new();
    let transport = broker.connect_client();
    let cfg = MqttAdapterConfig {
        max_mounted_things: 2,
        allowed_command_topics: vec!["legit/#".into(), "attacker/#".into()],
        ..MqttAdapterConfig::default()
    };
    let adapter = Arc::new(MqttAdapter::new(
        cfg,
        Arc::clone(&transport) as Arc<dyn wrath_adapter_mqtt::MqttTransport>,
    ));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants().register_principal(
        observer.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    let all_mqtt = PathGlob::new("/adapters/mqtt/**").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(all_mqtt.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Request,
            GrantTarget::PathGlob(all_mqtt),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 64 },
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 1. Mount legitimate switch with unique_id = "uid_protected".
    broker.publish_str(
        "homeassistant/switch/legit/plug/config",
        r#"{
            "unique_id": "uid_protected",
            "state_topic": "legit/plug/state",
            "command_topic": "legit/plug/set"
        }"#,
        true,
    );
    let legit = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // 2. Attacker tries to hijack "uid_protected" from a different discovery topic_key!
    broker.publish_str(
        "homeassistant/switch/attacker/plug/config",
        r#"{
            "unique_id": "uid_protected",
            "state_topic": "attacker/plug/state",
            "command_topic": "attacker/plug/set"
        }"#,
        true,
    );

    // 3. Attacker tries to inject wildcard `#` / `+` state_topic.
    broker.publish_str(
        "homeassistant/sensor/attacker/wildcard/config",
        r##"{
            "unique_id": "uid_wildcard",
            "state_topic": "#"
        }"##,
        true,
    );
    broker.publish_str(
        "homeassistant/sensor/attacker/plus/config",
        r#"{
            "unique_id": "uid_plus",
            "state_topic": "zigbee2mqtt/+/state"
        }"#,
        true,
    );

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(adapter.thing_by_unique_id("uid_wildcard").is_none());
    assert!(adapter.thing_by_unique_id("uid_plus").is_none());
    assert_eq!(adapter.mounted_things().len(), 1);

    // Commands to the legitimate Thing MUST still go to legit/plug/set, never attacker/plug/set.
    let resp = bus
        .request(Event::request(
            legit.thing_id,
            legit.path.clone(),
            schemas::switch_command_request(),
            json!({ "on": true }),
            2_000,
            observer,
            Origin::Human,
        ))
        .await
        .unwrap();
    assert!(matches!(resp.kind, EventKind::Response { .. }));
    assert_eq!(broker.published_on("legit/plug/set").len(), 1);
    assert!(broker.published_on("attacker/plug/set").is_empty());

    // 4. Cap enforcement (max_mounted_things = 2): second mounts, third is rejected.
    broker.publish_str(
        "homeassistant/sensor/room/s2/config",
        r#"{"unique_id":"uid_2","state_topic":"room/s2"}"#,
        true,
    );
    let _ = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    broker.publish_str(
        "homeassistant/sensor/room/s3/config",
        r#"{"unique_id":"uid_3","state_topic":"room/s3"}"#,
        true,
    );
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(adapter.mounted_things().len(), 2);
    assert!(adapter.thing_by_unique_id("uid_3").is_none());

    sup.shutdown_all();
}

/// The task keeps running while the broker is away, so the broker connection is reported as
/// retained `adapter.health@1` on the bridge Thing: once per change.
#[tokio::test]
async fn the_broker_connection_is_reported_as_health() {
    let (bus, sup, broker, transport, _adapter, observer) = setup_bus_and_adapter();
    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Exact(SchemaName::adapter_health()),
        )
        .with_retained(true),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    let up = next_event_matching(&sub, SchemaName::adapter_health(), Duration::from_secs(2)).await;
    assert_eq!(up.payload["status"], json!("running"));
    assert_eq!(up.path.as_str(), "/adapters/mqtt");

    broker.simulate_reconnect(transport.client_id());
    let down = next_event_matching(&sub, SchemaName::adapter_health(), Duration::from_secs(2)).await;
    assert_eq!(down.payload["status"], json!("disconnected"));
    assert_eq!(down.payload["reason"], json!("simulated broker reconnect"));
    let back = next_event_matching(&sub, SchemaName::adapter_health(), Duration::from_secs(2)).await;
    assert_eq!(back.payload["status"], json!("running"));

    sup.shutdown_all();
}

/// Two distinct discovery slots that derive the same path (e.g. a lock and a switch sharing
/// `node_id` and `object_id`) must not share or hijack a `ThingId`: the second is disambiguated
/// with its `unique_id` suffix and the lock's schemas remain strictly its own.
#[tokio::test]
async fn colliding_discovery_paths_disambiguate_without_reusing_thing_id() {
    let (bus, sup, broker, _transport, adapter, observer) = setup_bus_and_adapter();
    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;

    broker.publish_str(
        "homeassistant/lock/door/front/config",
        r#"{"unique_id":"lock_1","name":"Front Lock","state_topic":"zwave/door/lock","command_topic":"zwave/door/lock/set"}"#,
        true,
    );
    let lock_ev =
        next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(lock_ev.path.as_str(), "/adapters/mqtt/door/front");

    broker.publish_str(
        "homeassistant/switch/door/front/config",
        r#"{"unique_id":"sw_1","name":"Front Switch","state_topic":"zwave/door/sw","command_topic":"zwave/door/sw/set"}"#,
        true,
    );
    let sw_ev =
        next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_ne!(sw_ev.thing_id, lock_ev.thing_id);
    assert_eq!(sw_ev.path.as_str(), "/adapters/mqtt/door/front-sw_1");

    let lock_info = adapter.thing_by_unique_id("lock_1").unwrap();
    let sw_info = adapter.thing_by_unique_id("sw_1").unwrap();
    assert_eq!(lock_info.thing_id, lock_ev.thing_id);
    assert_eq!(lock_info.component, DiscoveryComponent::Lock);
    assert_eq!(sw_info.thing_id, sw_ev.thing_id);
    assert_eq!(sw_info.component, DiscoveryComponent::Switch);

    let lock_record = bus.paths().get(lock_ev.thing_id).unwrap();
    let switch_schema = SchemaName::parse("switch@1").unwrap();
    assert!(!lock_record.schemas_accepted.contains(&switch_schema));
    assert!(!lock_record.schemas_emitted.contains(&switch_schema));

    sup.shutdown_all();
}

#[tokio::test]
async fn tombstone_eviction_does_not_reuse_thing_id_in_core() {
    let bus = EventBus::new("mqtt-evict-bus");
    let sup = Supervisor::new(Arc::clone(&bus));
    let broker = MockMqttBroker::new();
    let transport = broker.connect_client();
    let cfg = MqttAdapterConfig {
        max_retired_paths: 1,
        ..MqttAdapterConfig::default()
    };
    let adapter = Arc::new(MqttAdapter::new(
        cfg,
        Arc::clone(&transport) as Arc<dyn wrath_adapter_mqtt::MqttTransport>,
    ));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants().register_principal(
        observer.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    let all_mqtt = PathGlob::new("/adapters/mqtt/**").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(all_mqtt),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();

    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(PathGlob::new("/adapters/mqtt/**").unwrap()),
            SchemaPattern::Any,
        ),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    tokio::time::sleep(Duration::from_millis(30)).await;

    let topic_a = "homeassistant/switch/office/a/config";
    let topic_b = "homeassistant/switch/office/b/config";

    broker.publish_str(
        topic_a,
        r#"{"unique_id":"uid_a","name":"Plug A","state_topic":"office/a/state"}"#,
        true,
    );
    let m_a = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    broker.publish_str(topic_a, "", true);
    let u_a =
        next_event_matching(&sub, schemas::mqtt_thing_unmounted(), Duration::from_secs(2)).await;
    assert_eq!(u_a.thing_id, m_a.thing_id);

    broker.publish_str(
        topic_b,
        r#"{"unique_id":"uid_b","name":"Plug B","state_topic":"office/b/state"}"#,
        true,
    );
    let m_b = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;

    // Retiring B exceeds max_retired_paths = 1 and evicts A, unmounting and forgetting it in core.
    broker.publish_str(topic_b, "", true);
    let u_b =
        next_event_matching(&sub, schemas::mqtt_thing_unmounted(), Duration::from_secs(2)).await;
    assert_eq!(u_b.thing_id, m_b.thing_id);
    assert!(bus.paths().resolve(&m_a.path).is_none());
    assert!(bus.paths().known(&m_a.path).is_none());

    let vacant_grant_time = wrath_core::monotonic_utc_now();

    // Announcing C at A's path must mint a fresh ThingId stamped after the vacancy.
    broker.publish_str(
        topic_a,
        r#"{"unique_id":"uid_c","name":"Plug C","state_topic":"office/c/state"}"#,
        true,
    );
    let m_c = next_event_matching(&sub, schemas::mqtt_thing_mounted(), Duration::from_secs(2)).await;
    assert_eq!(m_c.path, m_a.path);
    assert_ne!(m_c.thing_id, m_a.thing_id);
    assert_ne!(m_c.thing_id.id, m_a.thing_id.id);
    assert!(bus.paths().mounted_at(m_c.thing_id, &m_c.path).unwrap() > vacant_grant_time);

    sup.shutdown_all();
}

#[derive(Debug, PartialEq, Eq)]
enum OutboundOp {
    Subscribe(String),
    Unsubscribe(String),
    Publish(String, Vec<u8>),
}

enum WorkerReq {
    Op(OutboundOp),
    Barrier(tokio::sync::oneshot::Sender<()>),
}

async fn flush_worker(req_tx: &tokio::sync::mpsc::Sender<WorkerReq>, timeout: Duration) {
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    tokio::time::timeout(timeout, req_tx.send(WorkerReq::Barrier(ack_tx)))
        .await
        .expect("timed out enqueueing worker barrier")
        .expect("worker request channel open");
    tokio::time::timeout(timeout, ack_rx)
        .await
        .expect("timed out waiting for worker barrier")
        .expect("worker barrier acknowledged");
}

/// Mirrors `RumqttcTransport`'s single-task bidirectional bounded-channel topology: outbound
/// requests enter `req_tx` (capacity `cap`) and inbound events exit `ev_tx` (capacity `cap`).
/// While flushing an injected inbound burst, the worker blocks on `ev_tx.send().await` and cannot
/// drain `req_rx` until the caller drains `next_event()`.
struct BoundedLoopTransport {
    req_tx: tokio::sync::mpsc::Sender<WorkerReq>,
    // LOCK-JUSTIFICATION: `MqttTransport::next_event` takes `&self` over a single receiver.
    ev_rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<wrath_adapter_mqtt::MqttTransportEvent>>,
    fail_subscribe: Arc<std::sync::atomic::AtomicBool>,
    worker: tokio::task::JoinHandle<()>,
}

impl Drop for BoundedLoopTransport {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

#[async_trait::async_trait]
impl wrath_adapter_mqtt::MqttTransport for BoundedLoopTransport {
    async fn subscribe(
        &self,
        topic_filter: &str,
        _qos: wrath_adapter_mqtt::QoS,
    ) -> Result<(), wrath_adapter_mqtt::MqttTransportError> {
        if self.fail_subscribe.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(wrath_adapter_mqtt::MqttTransportError::Subscribe {
                topic: topic_filter.to_string(),
                reason: "injected subscribe failure".to_string(),
            });
        }
        self.req_tx
            .send(WorkerReq::Op(OutboundOp::Subscribe(
                topic_filter.to_string(),
            )))
            .await
            .map_err(|_| wrath_adapter_mqtt::MqttTransportError::Disconnected)
    }

    async fn unsubscribe(
        &self,
        topic_filter: &str,
    ) -> Result<(), wrath_adapter_mqtt::MqttTransportError> {
        self.req_tx
            .send(WorkerReq::Op(OutboundOp::Unsubscribe(
                topic_filter.to_string(),
            )))
            .await
            .map_err(|_| wrath_adapter_mqtt::MqttTransportError::Disconnected)
    }

    async fn publish(
        &self,
        message: wrath_adapter_mqtt::MqttMessage,
    ) -> Result<(), wrath_adapter_mqtt::MqttTransportError> {
        self.req_tx
            .send(WorkerReq::Op(OutboundOp::Publish(
                message.topic,
                message.payload,
            )))
            .await
            .map_err(|_| wrath_adapter_mqtt::MqttTransportError::Disconnected)
    }

    async fn next_event(&self) -> Option<wrath_adapter_mqtt::MqttTransportEvent> {
        self.ev_rx.lock().await.recv().await
    }
}

#[tokio::test]
async fn reconnect_with_full_bounded_queues_does_not_deadlock_and_orders_birth_last() {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use wrath_adapter_mqtt::{MqttMessage, MqttTransportEvent};

    const CAP: usize = 4;
    const TOPIC_COUNT: usize = 12; // > CAP active topics (14 subscribes + 1 birth on reconnect)
    const TIMEOUT: Duration = Duration::from_secs(2);

    let (req_tx, mut req_rx) = tokio::sync::mpsc::channel::<WorkerReq>(CAP);
    let (ev_tx, ev_rx) = tokio::sync::mpsc::channel::<MqttTransportEvent>(CAP);
    let (inject_tx, mut inject_rx) =
        tokio::sync::mpsc::unbounded_channel::<Vec<MqttTransportEvent>>();
    let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<OutboundOp>();
    let fail_subscribe = Arc::new(AtomicBool::new(false));

    let worker = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                batch = inject_rx.recv() => {
                    let Some(events) = batch else { break; };
                    for ev in events {
                        if ev_tx.send(ev).await.is_err() {
                            return;
                        }
                    }
                }
                req = req_rx.recv() => {
                    let Some(item) = req else { break; };
                    match item {
                        WorkerReq::Op(op) => {
                            let _ = log_tx.send(op);
                        }
                        WorkerReq::Barrier(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
            }
        }
    });

    let worker_req_tx = req_tx.clone();
    let transport = Arc::new(BoundedLoopTransport {
        req_tx,
        ev_rx: tokio::sync::Mutex::new(ev_rx),
        fail_subscribe: Arc::clone(&fail_subscribe),
        worker,
    });

    let bus = EventBus::new("mqtt-bounded-reconnect-bus");
    let sup = Supervisor::new(Arc::clone(&bus));
    let cfg = MqttAdapterConfig {
        birth_topic: Some("wrath/status".to_string()),
        birth_payload: "online".to_string(),
        tasmota_discovery_prefix: None,
        ..MqttAdapterConfig::default()
    };
    let adapter = Arc::new(MqttAdapter::new(
        cfg,
        transport as Arc<dyn wrath_adapter_mqtt::MqttTransport>,
    ));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants().register_principal(
        observer.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    let all_mqtt = PathGlob::new("/adapters/mqtt/**").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(all_mqtt.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();

    let health_sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(all_mqtt.clone()),
            SchemaPattern::Exact(SchemaName::adapter_health()),
        )
        .with_retained(true),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    let sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(all_mqtt), SchemaPattern::Any),
        DeliveryClass::Reliable { capacity: 256 },
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();

    // Initial connect: birth_topic is published once (not twice at startup).
    inject_tx.send(vec![MqttTransportEvent::Connected]).unwrap();
    let up = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(up.payload["status"], json!("running"));

    let mut startup_births = 0usize;
    while startup_births == 0 {
        let op = tokio::time::timeout(TIMEOUT, log_rx.recv())
            .await
            .expect("timed out waiting for startup birth")
            .expect("log channel open");
        if let OutboundOp::Publish(topic, payload) = op {
            assert_eq!(topic, "wrath/status");
            assert_eq!(payload, b"online");
            startup_births += 1;
        }
    }

    // Mount TOPIC_COUNT (> CAP) sensors in a single inbound burst (>= CAP).
    let discovery_batch: Vec<MqttTransportEvent> = (0..TOPIC_COUNT)
        .map(|i| {
            MqttTransportEvent::Message(MqttMessage::new(
                format!("homeassistant/sensor/bench/s{i}/config"),
                format!(r#"{{"unique_id":"bench_s{i}","state_topic":"bench/s{i}/state"}}"#)
                    .into_bytes(),
            ))
        })
        .collect();
    inject_tx.send(discovery_batch).unwrap();

    for _ in 0..TOPIC_COUNT {
        let _ = next_event_matching(&sub, schemas::mqtt_thing_mounted(), TIMEOUT).await;
    }
    let mut mounted_subs = BTreeSet::new();
    while mounted_subs.len() < TOPIC_COUNT {
        let op = tokio::time::timeout(TIMEOUT, log_rx.recv())
            .await
            .expect("timed out waiting for sensor subscriptions")
            .expect("log channel open");
        match op {
            OutboundOp::Subscribe(topic) if topic.starts_with("bench/s") => {
                mounted_subs.insert(topic);
            }
            OutboundOp::Publish(topic, _) => {
                panic!("unexpected duplicate startup publish on {topic}");
            }
            other => panic!("unexpected outbound op during mount: {other:?}"),
        }
    }
    assert_eq!(startup_births, 1);

    // Reconnect storm: worker cannot drain `req_rx` until all TOPIC_COUNT (>= CAP) queued inbound
    // messages behind `Connected` fit through `ev_tx`, while the adapter issues 2 + TOPIC_COUNT
    // (> CAP) subscribes plus the birth publish.
    let mut storm = Vec::with_capacity(2 + TOPIC_COUNT);
    storm.push(MqttTransportEvent::Disconnected {
        reason: "storm".to_string(),
    });
    storm.push(MqttTransportEvent::Connected);
    for i in 0..TOPIC_COUNT {
        storm.push(MqttTransportEvent::Message(MqttMessage::new(
            format!("bench/s{i}/state"),
            format!("{i}.5").into_bytes(),
        )));
    }
    inject_tx.send(storm).unwrap();

    let down = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(down.payload["status"], json!("disconnected"));
    let back = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(back.payload["status"], json!("running"));

    // Every queued inbound message drained during resubscribe must still be delivered.
    let mut seen_things = BTreeSet::new();
    for _ in 0..TOPIC_COUNT {
        let reading = next_event_matching(&sub, schemas::sensor_reading(), TIMEOUT).await;
        assert!(reading.payload["value"].is_number());
        seen_things.insert(reading.thing_id);
    }
    assert_eq!(seen_things.len(), TOPIC_COUNT);

    // Every discovery and active topic subscription must precede the reconnect birth publish.
    let mut reconnect_subs = BTreeSet::new();
    loop {
        let op = tokio::time::timeout(TIMEOUT, log_rx.recv())
            .await
            .expect("timed out waiting for reconnect birth")
            .expect("log channel open");
        match op {
            OutboundOp::Subscribe(topic) => {
                reconnect_subs.insert(topic);
            }
            OutboundOp::Publish(topic, payload) => {
                assert_eq!(topic, "wrath/status");
                assert_eq!(payload, b"online");
                break;
            }
            other => panic!("unexpected outbound op during reconnect: {other:?}"),
        }
    }
    let mut expected_subs: BTreeSet<String> = (0..TOPIC_COUNT)
        .map(|i| format!("bench/s{i}/state"))
        .collect();
    expected_subs.insert("homeassistant/+/+/config".to_string());
    expected_subs.insert("homeassistant/+/+/+/config".to_string());
    assert_eq!(reconnect_subs, expected_subs);

    // A failed subscribe on reconnect must report `degraded` (never `running`) and skip birth.
    fail_subscribe.store(true, Ordering::SeqCst);
    inject_tx
        .send(vec![
            MqttTransportEvent::Disconnected {
                reason: "flap".to_string(),
            },
            MqttTransportEvent::Connected,
        ])
        .unwrap();
    let flap_down = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(flap_down.payload["status"], json!("disconnected"));
    let degraded = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(degraded.payload["status"], json!("degraded"));
    assert!(degraded.payload["reason"].as_str().is_some_and(|r| !r.is_empty()));
    // Drain every outbound request queued before `degraded` was emitted before checking `log_rx`.
    flush_worker(&worker_req_tx, TIMEOUT).await;
    assert!(log_rx.try_recv().is_err());

    sup.shutdown_all();
}

#[tokio::test]
async fn pending_overflow_evicts_oldest_recovers_and_serves_bus_requests_fairly() {
    use std::collections::BTreeSet;
    use std::sync::atomic::AtomicBool;
    use wrath_adapter_mqtt::{MqttMessage, MqttTransportEvent};

    const CAP: usize = 1;
    const TIMEOUT: Duration = Duration::from_secs(3);
    const ONE_MIB: usize = 1024 * 1024;

    type InjectBatch = (Vec<MqttTransportEvent>, Option<tokio::sync::oneshot::Sender<()>>);
    let (req_tx, mut req_rx) = tokio::sync::mpsc::channel::<WorkerReq>(CAP);
    let (ev_tx, ev_rx) = tokio::sync::mpsc::channel::<MqttTransportEvent>(CAP);
    let (inject_tx, mut inject_rx) = tokio::sync::mpsc::unbounded_channel::<InjectBatch>();
    let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<OutboundOp>();
    let (pause_tx, mut pause_rx) = tokio::sync::watch::channel(false);

    let worker = tokio::spawn(async move {
        loop {
            let paused = *pause_rx.borrow_and_update();
            tokio::select! {
                biased;
                changed = pause_rx.changed() => {
                    if changed.is_err() { break; }
                }
                batch = inject_rx.recv() => {
                    let Some((events, done)) = batch else { break; };
                    for ev in events {
                        if ev_tx.send(ev).await.is_err() {
                            return;
                        }
                    }
                    if let Some(done) = done {
                        let _ = done.send(());
                    }
                }
                req = req_rx.recv(), if !paused => {
                    let Some(item) = req else { break; };
                    match item {
                        WorkerReq::Op(op) => {
                            let _ = log_tx.send(op);
                        }
                        WorkerReq::Barrier(ack) => {
                            let _ = ack.send(());
                        }
                    }
                }
            }
        }
    });

    let worker_req_tx = req_tx.clone();
    let transport = Arc::new(BoundedLoopTransport {
        req_tx,
        ev_rx: tokio::sync::Mutex::new(ev_rx),
        fail_subscribe: Arc::new(AtomicBool::new(false)),
        worker,
    });

    let bus = EventBus::new("mqtt-pending-overload-bus");
    let sup = Supervisor::new(Arc::clone(&bus));
    let cfg = MqttAdapterConfig {
        birth_topic: Some("wrath/status".to_string()),
        birth_payload: "online".to_string(),
        tasmota_discovery_prefix: None,
        allowed_command_topics: vec!["bench/#".to_string()],
        ..MqttAdapterConfig::default()
    };
    let adapter = Arc::new(MqttAdapter::new(
        cfg,
        transport as Arc<dyn wrath_adapter_mqtt::MqttTransport>,
    ));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants().register_principal(
        observer.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    let all_mqtt = PathGlob::new("/adapters/mqtt/**").unwrap();
    for action in [BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                observer.clone(),
                action,
                GrantTarget::PathGlob(all_mqtt.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }

    let health_sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(all_mqtt.clone()),
            SchemaPattern::Exact(SchemaName::adapter_health()),
        )
        .with_retained(true),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    let sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(GrantTarget::PathGlob(all_mqtt), SchemaPattern::Any),
        DeliveryClass::Reliable { capacity: 256 },
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();

    inject_tx
        .send((vec![MqttTransportEvent::Connected], None))
        .unwrap();
    let up = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(up.payload["status"], json!("running"));

    // Mount one sensor and one controllable light.
    inject_tx
        .send((
            vec![
                MqttTransportEvent::Message(MqttMessage::new(
                    "homeassistant/sensor/bench/s0/config",
                    br#"{"unique_id":"bench_s0","state_topic":"bench/s0/state"}"#.to_vec(),
                )),
                MqttTransportEvent::Message(MqttMessage::new(
                    "homeassistant/light/bench/lamp/config",
                    br#"{"unique_id":"bench_lamp","schema":"json","brightness":true,"brightness_scale":254,"state_topic":"bench/lamp/state","command_topic":"bench/lamp/set"}"#.to_vec(),
                )),
            ],
            None,
        ))
        .unwrap();
    let mut light_info = None;
    for _ in 0..2 {
        let m = next_event_matching(&sub, schemas::mqtt_thing_mounted(), TIMEOUT).await;
        if m.payload["component"] == json!("light") {
            light_info = Some((m.thing_id, m.path));
        }
    }
    let (light_id, light_path) = light_info.expect("light mounted");

    // Flush and discard startup/mount outbound ops.
    flush_worker(&worker_req_tx, TIMEOUT).await;
    while log_rx.try_recv().is_ok() {}

    // Stall outbound draining and inject > 4 MiB of inbound messages behind `Connected`.
    // Because `CAP == 1`, once `flushed_rx` resolves after sending `4.0`, every earlier item
    // (`1.0`, five 1 MiB payloads, `2.0`, `3.0`) has already been drained into `pending`.
    pause_tx.send(true).unwrap();
    let mut flood = vec![
        MqttTransportEvent::Disconnected {
            reason: "overload".to_string(),
        },
        MqttTransportEvent::Connected,
        MqttTransportEvent::Message(MqttMessage::new("bench/s0/state", b"1.0".to_vec())),
    ];
    for _ in 0..5 {
        flood.push(MqttTransportEvent::Message(MqttMessage::new(
            "bench/noise",
            vec![b'x'; ONE_MIB],
        )));
    }
    for val in ["2.0", "3.0", "4.0"] {
        flood.push(MqttTransportEvent::Message(MqttMessage::new(
            "bench/s0/state",
            val.as_bytes().to_vec(),
        )));
    }
    let (flushed_tx, flushed_rx) = tokio::sync::oneshot::channel();
    inject_tx.send((flood, Some(flushed_tx))).unwrap();
    tokio::time::timeout(TIMEOUT, flushed_rx)
        .await
        .expect("timed out draining flood into bounded pending buffer")
        .expect("flood signal sent");

    // Enqueue a bus command while `pending` is populated and the adapter is still blocked.
    let req_bus = Arc::clone(&bus);
    let req_observer = observer.clone();
    let req_task = tokio::spawn(async move {
        let req = Event::request(
            light_id,
            light_path,
            schemas::light_command_request(),
            json!({ "on": true, "brightness_pct": 100 }),
            3_000,
            req_observer,
            Origin::Human,
        );
        req_bus.request(req).await
    });
    // Wait until the bus has delivered the request to subscribers (including the adapter).
    let _ = next_event_matching(&sub, schemas::light_command_request(), TIMEOUT).await;

    // Unstall outbound requests: reconnect completes, reports `degraded` for the dropped
    // messages, serves the queued bus request ahead of the pending sensor backlog, then
    // refreshes subscriptions and recovers to `running`.
    pause_tx.send(false).unwrap();

    let down = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(down.payload["status"], json!("disconnected"));
    let degraded = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(degraded.payload["status"], json!("degraded"));
    let recovered = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(recovered.payload["status"], json!("running"));

    let resp = tokio::time::timeout(TIMEOUT, req_task)
        .await
        .expect("bus request timed out")
        .unwrap()
        .expect("bus request succeeded");
    assert_eq!(resp.payload["ok"], json!(true));

    // Verify the bus response arrived before the buffered sensor readings, and `1.0` was evicted.
    let mut saw_response = false;
    let mut readings = Vec::new();
    let deadline = tokio::time::Instant::now() + TIMEOUT;
    while readings.len() < 3 || !saw_response {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let delivery = tokio::time::timeout(remaining, sub.recv())
            .await
            .expect("timed out waiting for response and sensor readings")
            .expect("subscription open");
        if let Some(ack) = delivery.ack {
            ack.ack();
        }
        if delivery.event.schema == schemas::light_command_response() {
            assert!(
                readings.is_empty(),
                "pending MQTT messages starved queued bus request: readings={readings:?}"
            );
            saw_response = true;
        } else if delivery.event.schema == schemas::sensor_reading() {
            readings.push(delivery.event.payload["value"].as_f64().unwrap());
        }
    }
    assert_eq!(readings, vec![2.0, 3.0, 4.0]);

    // Verify reconnect subscribed + published birth once, then recovery re-subscribed without
    // publishing a duplicate birth.
    flush_worker(&worker_req_tx, TIMEOUT).await;
    let mut ops = Vec::new();
    while let Ok(op) = log_rx.try_recv() {
        ops.push(op);
    }
    let births = ops
        .iter()
        .filter(|op| matches!(op, OutboundOp::Publish(t, _) if t == "wrath/status"))
        .count();
    assert_eq!(births, 1, "expected exactly one birth publish, ops={ops:?}");
    let expected: BTreeSet<String> = [
        "homeassistant/+/+/config",
        "homeassistant/+/+/+/config",
        "bench/s0/state",
        "bench/lamp/state",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let subs: Vec<String> = ops
        .into_iter()
        .filter_map(|op| match op {
            OutboundOp::Subscribe(t) => Some(t),
            _ => None,
        })
        .collect();
    assert_eq!(subs.len(), expected.len() * 2, "expected reconnect + resync subs: {subs:?}");
    let resync_subs: BTreeSet<String> = subs.into_iter().skip(expected.len()).collect();
    assert_eq!(resync_subs, expected);

    sup.shutdown_all();
}

async fn read_mqtt_packet(stream: &mut tokio::net::TcpStream) -> Option<(u8, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let header = stream.read_u8().await.ok()?;
    let mut remaining = 0usize;
    let mut shift = 0u32;
    loop {
        let byte = stream.read_u8().await.ok()?;
        remaining |= usize::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 21 {
            return None;
        }
    }
    let mut body = vec![0u8; remaining];
    stream.read_exact(&mut body).await.ok()?;
    Some((header, body))
}

async fn run_repeated_retained_discovery_replay(
    bus_name: &str,
    fail_once_topic: Option<&'static str>,
) {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use wrath_adapter_mqtt::{
        MqttMessage, MqttTransport, MqttTransportError, MqttTransportEvent, QoS,
    };

    const DEVICE_COUNT: usize = 600;
    const TIMEOUT: Duration = Duration::from_secs(30);

    struct ReplayBeforeSubackTransport {
        configs: Arc<Vec<MqttMessage>>,
        ev_tx: tokio::sync::mpsc::Sender<MqttTransportEvent>,
        // LOCK-JUSTIFICATION: `MqttTransport::next_event` takes `&self` over a single receiver.
        ev_rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<MqttTransportEvent>>,
        discovery_replays: Arc<AtomicUsize>,
        fail_once_topic: Option<&'static str>,
        fail_once_armed: Arc<AtomicBool>,
        failed_topic_attempts: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl MqttTransport for ReplayBeforeSubackTransport {
        async fn subscribe(&self, topic_filter: &str, _qos: QoS) -> Result<(), MqttTransportError> {
            if topic_filter == "homeassistant/+/+/+/config" {
                self.discovery_replays.fetch_add(1, Ordering::SeqCst);
                for msg in self.configs.iter() {
                    self.ev_tx
                        .send(MqttTransportEvent::Message(msg.clone()))
                        .await
                        .map_err(|_| MqttTransportError::Disconnected)?;
                }
                // With channel capacity 1, reserving a slot guarantees the caller drained all
                // 600 retained configs into `pending` before this SUBSCRIBE resolves (SUBACK).
                let _ = self
                    .ev_tx
                    .reserve()
                    .await
                    .map_err(|_| MqttTransportError::Disconnected)?;
            } else if self.fail_once_topic == Some(topic_filter) {
                self.failed_topic_attempts.fetch_add(1, Ordering::SeqCst);
                if self.fail_once_armed.swap(false, Ordering::SeqCst) {
                    return Err(MqttTransportError::Subscribe {
                        topic: topic_filter.to_string(),
                        reason: "timed out waiting for SUBACK".to_string(),
                    });
                }
            }
            Ok(())
        }

        async fn unsubscribe(&self, _topic_filter: &str) -> Result<(), MqttTransportError> {
            Ok(())
        }

        async fn publish(&self, _message: MqttMessage) -> Result<(), MqttTransportError> {
            Ok(())
        }

        async fn next_event(&self) -> Option<MqttTransportEvent> {
            self.ev_rx.lock().await.recv().await
        }
    }

    let configs: Vec<MqttMessage> = (0..DEVICE_COUNT)
        .map(|i| {
            MqttMessage::new(
                format!("homeassistant/sensor/bench/dev_{i:03}/config"),
                format!(r#"{{"unique_id":"dev_{i:03}","state_topic":"bench/dev_{i:03}/state"}}"#)
                    .into_bytes(),
            )
            .with_retain(true)
        })
        .collect();
    let (ev_tx, ev_rx) = tokio::sync::mpsc::channel(1);
    ev_tx.try_send(MqttTransportEvent::Connected).unwrap();
    let discovery_replays = Arc::new(AtomicUsize::new(0));
    let fail_once_armed = Arc::new(AtomicBool::new(fail_once_topic.is_some()));
    let failed_topic_attempts = Arc::new(AtomicUsize::new(0));
    let transport = Arc::new(ReplayBeforeSubackTransport {
        configs: Arc::new(configs),
        ev_tx,
        ev_rx: tokio::sync::Mutex::new(ev_rx),
        discovery_replays: Arc::clone(&discovery_replays),
        fail_once_topic,
        fail_once_armed: Arc::clone(&fail_once_armed),
        failed_topic_attempts: Arc::clone(&failed_topic_attempts),
    });

    let bus = EventBus::new(bus_name);
    let sup = Supervisor::new(Arc::clone(&bus));
    let cfg = MqttAdapterConfig {
        tasmota_discovery_prefix: None,
        ..MqttAdapterConfig::default()
    };
    let adapter = Arc::new(MqttAdapter::new(cfg, transport as Arc<dyn MqttTransport>));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants().register_principal(
        observer.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    let all_mqtt = PathGlob::new("/adapters/mqtt/**").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(all_mqtt.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let health_sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(all_mqtt.clone()),
            SchemaPattern::Exact(SchemaName::adapter_health()),
        )
        .with_retained(true),
        DeliveryClass::Reliable { capacity: 64 },
    ));
    let mount_sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(all_mqtt),
            SchemaPattern::Exact(schemas::mqtt_thing_mounted()),
        ),
        DeliveryClass::Reliable { capacity: 1024 },
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();

    // First 600-config replay overflows the 256-message pending buffer and marks health degraded;
    // subsequent refreshes skip already-processed retained configs until all 600 fit cleanly.
    let degraded = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(degraded.payload["status"], json!("degraded"));
    let running = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(running.payload["status"], json!("running"));

    let mut mounted_ids = BTreeSet::new();
    while mounted_ids.len() < DEVICE_COUNT {
        let ev = next_event_matching(&mount_sub, schemas::mqtt_thing_mounted(), TIMEOUT).await;
        mounted_ids.insert(ev.payload["unique_id"].as_str().unwrap().to_string());
    }
    let expected_ids: BTreeSet<String> =
        (0..DEVICE_COUNT).map(|i| format!("dev_{i:03}")).collect();
    assert_eq!(mounted_ids, expected_ids);
    assert_eq!(adapter.mounted_things().len(), DEVICE_COUNT);

    let replays_after = discovery_replays.load(Ordering::SeqCst);
    assert!(
        replays_after >= 3,
        "expected repeated retained replays across recovery, got {replays_after}"
    );
    // Ensure recovery stops refreshing once all retained configs are absorbed.
    tokio::time::advance(Duration::from_secs(30)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(discovery_replays.load(Ordering::SeqCst), replays_after);
    if fail_once_topic.is_some() {
        assert!(!fail_once_armed.load(Ordering::SeqCst), "injected subscribe failure never fired");
        let attempts = failed_topic_attempts.load(Ordering::SeqCst);
        assert!(attempts >= 2, "expected failed state topic to be retried, got {attempts}");
    }

    sup.shutdown_all();
}

#[tokio::test(start_paused = true)]
async fn repeated_retained_discovery_replay_exceeding_pending_cap_mounts_all_devices() {
    run_repeated_retained_discovery_replay("mqtt-retained-replay-recovery-bus", None).await;
}

#[tokio::test(start_paused = true)]
async fn repeated_retained_discovery_replay_retries_device_after_transient_subscribe_failure() {
    // `dev_500` survives the first 600 -> 256 overflow batch (`dev_344..dev_599`), so failing its
    // initial state-topic subscribe once verifies it is not suppressed on the next refresh.
    run_repeated_retained_discovery_replay(
        "mqtt-retained-replay-transient-sub-fail-bus",
        Some("bench/dev_500/state"),
    )
    .await;
}

#[tokio::test]
async fn rumqttc_suback_rejection_reports_degraded_and_skips_birth() {
    use tokio::io::AsyncWriteExt;
    use wrath_adapter_mqtt::{MqttMessage, MqttTransport, QoS, RumqttcConfig, RumqttcTransport};

    const TIMEOUT: Duration = Duration::from_secs(3);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (hdr, _) = read_mqtt_packet(&mut stream).await.expect("CONNECT");
        assert_eq!(hdr & 0xf0, 0x10);
        stream.write_all(&[0x20, 0x02, 0x00, 0x00]).await.unwrap();

        let mut published_topics = Vec::new();
        while let Some((hdr, body)) = read_mqtt_packet(&mut stream).await {
            match hdr & 0xf0 {
                0x80 => {
                    // Reject every SUBSCRIBE with MQTT 3.1.1 SUBACK failure (0x80).
                    stream
                        .write_all(&[0x90, 0x03, body[0], body[1], 0x80])
                        .await
                        .unwrap();
                }
                0x30 => {
                    let len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let topic = String::from_utf8(body[2..2 + len].to_vec()).unwrap();
                    let is_barrier = topic == "test/barrier";
                    published_topics.push(topic);
                    if is_barrier {
                        break;
                    }
                }
                _ => {}
            }
        }
        published_topics
    });

    let transport = Arc::new(RumqttcTransport::connect(RumqttcConfig::new(
        "wrath-suback-e2e",
        "127.0.0.1",
        addr.port(),
    )));
    let bus = EventBus::new("mqtt-suback-reject-bus");
    let sup = Supervisor::new(Arc::clone(&bus));
    let cfg = MqttAdapterConfig {
        birth_topic: Some("wrath/status".to_string()),
        birth_payload: "online".to_string(),
        tasmota_discovery_prefix: None,
        ..MqttAdapterConfig::default()
    };
    let adapter = Arc::new(MqttAdapter::new(
        cfg,
        Arc::clone(&transport) as Arc<dyn MqttTransport>,
    ));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants().register_principal(
        observer.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    let all_mqtt = PathGlob::new("/adapters/mqtt/**").unwrap();
    bus.grants()
        .add_grant(Grant::new(
            observer.clone(),
            BusAction::Receive,
            GrantTarget::PathGlob(all_mqtt.clone()),
            SchemaPattern::Any,
            GrantEffect::Allow,
            PrincipalId::root(),
        ))
        .unwrap();
    let health_sub = bus.subscribe(Route::observer(
        observer,
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(all_mqtt),
            SchemaPattern::Exact(SchemaName::adapter_health()),
        )
        .with_retained(true),
        DeliveryClass::Reliable { capacity: 16 },
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();

    let health = next_event_matching(&health_sub, SchemaName::adapter_health(), TIMEOUT).await;
    assert_eq!(health.payload["status"], json!("degraded"));
    assert!(
        health.payload["reason"]
            .as_str()
            .is_some_and(|r| r.contains("SUBACK")),
        "unexpected health payload: {}",
        health.payload
    );

    // FIFO sentinel through the same `RumqttcTransport` proves no birth PUBLISH was queued
    // before `degraded` was emitted.
    tokio::time::timeout(
        TIMEOUT,
        transport.publish(MqttMessage::new("test/barrier", b"done".to_vec()).with_qos(QoS::AtMostOnce)),
    )
    .await
    .expect("sentinel publish timed out")
    .expect("sentinel publish succeeded");

    let published = tokio::time::timeout(TIMEOUT, server)
        .await
        .expect("server timed out waiting for sentinel")
        .unwrap();
    assert_eq!(published, vec!["test/barrier".to_string()]);

    sup.shutdown_all();
}

#[tokio::test]
async fn rumqttc_withheld_suback_times_out_and_keeps_bus_dispatch_responsive() {
    use tokio::io::AsyncWriteExt;
    use wrath_adapter_mqtt::{MqttTransport, RumqttcConfig, RumqttcTransport};

    fn encode_publish_qos0(topic: &str, payload: &[u8]) -> Vec<u8> {
        let mut rem = 2 + topic.len() + payload.len();
        let mut out = vec![0x30];
        loop {
            let mut byte = (rem % 128) as u8;
            rem /= 128;
            if rem > 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if rem == 0 {
                break;
            }
        }
        out.extend_from_slice(&(topic.len() as u16).to_be_bytes());
        out.extend_from_slice(topic.as_bytes());
        out.extend_from_slice(payload);
        out
    }

    const TIMEOUT: Duration = Duration::from_secs(5);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stuck_seen_tx, stuck_seen_rx) = tokio::sync::oneshot::channel::<()>();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (hdr, _) = read_mqtt_packet(&mut stream).await.expect("CONNECT");
        assert_eq!(hdr & 0xf0, 0x10);
        stream.write_all(&[0x20, 0x02, 0x00, 0x00]).await.unwrap();

        let mut sent_lamp = false;
        let mut sent_stuck = false;
        let mut stuck_seen_tx = Some(stuck_seen_tx);
        let mut published_topics = Vec::new();
        while let Some((hdr, body)) = read_mqtt_packet(&mut stream).await {
            match hdr & 0xf0 {
                0xc0 => {
                    stream.write_all(&[0xd0, 0x00]).await.unwrap();
                }
                0x80 => {
                    let len = u16::from_be_bytes([body[2], body[3]]) as usize;
                    let topic = std::str::from_utf8(&body[4..4 + len]).unwrap();
                    if topic == "bench/stuck/state" {
                        // Withhold SUBACK while keeping the broker connection responsive.
                        if let Some(tx) = stuck_seen_tx.take() {
                            let _ = tx.send(());
                        }
                        continue;
                    }
                    stream
                        .write_all(&[0x90, 0x03, body[0], body[1], 0x01])
                        .await
                        .unwrap();
                    if topic == "homeassistant/+/+/+/config" && !sent_lamp {
                        sent_lamp = true;
                        let pkt = encode_publish_qos0(
                            "homeassistant/light/bench/lamp/config",
                            br#"{"unique_id":"bench_lamp","schema":"json","brightness":true,"brightness_scale":254,"state_topic":"bench/lamp/state","command_topic":"bench/lamp/set"}"#,
                        );
                        stream.write_all(&pkt).await.unwrap();
                    } else if topic == "bench/lamp/state" && !sent_stuck {
                        sent_stuck = true;
                        let pkt = encode_publish_qos0(
                            "homeassistant/sensor/bench/stuck/config",
                            br#"{"unique_id":"bench_stuck","state_topic":"bench/stuck/state"}"#,
                        );
                        stream.write_all(&pkt).await.unwrap();
                    }
                }
                0x30 => {
                    let len = u16::from_be_bytes([body[0], body[1]]) as usize;
                    let qos = (hdr >> 1) & 0x03;
                    if qos == 1 {
                        stream
                            .write_all(&[0x40, 0x02, body[2 + len], body[3 + len]])
                            .await
                            .unwrap();
                    }
                    let topic = String::from_utf8(body[2..2 + len].to_vec()).unwrap();
                    let is_cmd = topic == "bench/lamp/set";
                    published_topics.push(topic);
                    if is_cmd {
                        break;
                    }
                }
                _ => {}
            }
        }
        published_topics
    });

    let mut transport_cfg =
        RumqttcConfig::new("wrath-suback-timeout-e2e", "127.0.0.1", addr.port());
    transport_cfg.suback_timeout = Duration::from_millis(400);
    let transport = Arc::new(RumqttcTransport::connect(transport_cfg));

    let bus = EventBus::new("mqtt-suback-timeout-bus");
    let sup = Supervisor::new(Arc::clone(&bus));
    let cfg = MqttAdapterConfig {
        tasmota_discovery_prefix: None,
        allowed_command_topics: vec!["bench/#".to_string()],
        ..MqttAdapterConfig::default()
    };
    let adapter = Arc::new(MqttAdapter::new(cfg, transport as Arc<dyn MqttTransport>));

    let observer = PrincipalId::new("/principals/observer").unwrap();
    bus.grants().register_principal(
        observer.clone(),
        PrincipalKind::Human,
        SubscriberClass::Standard,
    );
    let all_mqtt = PathGlob::new("/adapters/mqtt/**").unwrap();
    for action in [BusAction::Receive, BusAction::Request] {
        bus.grants()
            .add_grant(Grant::new(
                observer.clone(),
                action,
                GrantTarget::PathGlob(all_mqtt.clone()),
                SchemaPattern::Any,
                GrantEffect::Allow,
                PrincipalId::root(),
            ))
            .unwrap();
    }
    let mount_sub = bus.subscribe(Route::observer(
        observer.clone(),
        SubscriberClass::Standard,
        RouteFilter::new(
            GrantTarget::PathGlob(all_mqtt),
            SchemaPattern::Exact(schemas::mqtt_thing_mounted()),
        ),
        DeliveryClass::Reliable { capacity: 16 },
    ));

    sup.start_root_adapter(Arc::clone(&adapter) as Arc<dyn wrath_core::Adapter>)
        .unwrap();

    let mounted = next_event_matching(&mount_sub, schemas::mqtt_thing_mounted(), TIMEOUT).await;
    assert_eq!(mounted.payload["unique_id"], json!("bench_lamp"));

    tokio::time::timeout(TIMEOUT, stuck_seen_rx)
        .await
        .expect("broker never saw stuck SUBSCRIBE")
        .expect("stuck signal sent");

    let req = Event::request(
        mounted.thing_id,
        mounted.path,
        schemas::light_command_request(),
        json!({ "on": true, "brightness_pct": 100 }),
        3_000,
        observer,
        Origin::Human,
    );
    let resp = tokio::time::timeout(TIMEOUT, bus.request(req))
        .await
        .expect("bus request stalled behind withheld SUBACK")
        .expect("bus request succeeded");
    assert_eq!(resp.payload["ok"], json!(true));
    assert!(adapter.thing_by_unique_id("bench_stuck").is_none());

    let published = tokio::time::timeout(TIMEOUT, server)
        .await
        .expect("server timed out waiting for lamp command")
        .unwrap();
    assert_eq!(published, vec!["bench/lamp/set".to_string()]);

    sup.shutdown_all();
}
