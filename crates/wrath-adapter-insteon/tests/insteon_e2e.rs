//! End-to-end tests for `wrath-adapter-insteon` using `wrath-adapter-sdk`'s
//! `TestHarness` and an in-memory duplex Mock 2413S Serial PLM byte stream (`ByteChannel`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use parking_lot::Mutex;
use serde_json::json;
use tokio::sync::mpsc;
use wrath_adapter_insteon::protocol::{
    CMD_ID_REQUEST, CMD_LIGHT_OFF, CMD_LIGHT_ON, CMD_STATUS_REQUEST, CMD_THERMOSTAT_CONTROL,
    CMD_THERMOSTAT_COOL_SETPOINT, CMD_THERMOSTAT_HEAT_SETPOINT, CMD_THERMOSTAT_HUMIDITY_CHANGE,
    CMD_THERMOSTAT_MODE_CHANGE, CMD_THERMOSTAT_STATUS, CMD_THERMOSTAT_TEMP_CHANGE,
    PLM_CMD_ALL_LINK_RECORD_RESPONSE, PLM_CMD_EXTENDED_RECEIVED, PLM_CMD_GET_FIRST_ALL_LINK_RECORD,
    PLM_CMD_GET_IM_INFO, PLM_CMD_GET_NEXT_ALL_LINK_RECORD, PLM_CMD_SEND_INSTEON_MESSAGE,
    PLM_CMD_STANDARD_RECEIVED,
};
use wrath_adapter_insteon::{
    compute_i2cs_checksum, AllLinkRecord, DeviceCategory, InsteonAdapter, InsteonAddress,
    InsteonConfig, InsteonPlmCodec, InsteonPlmSession, ModemInfo, PlmFrame, PlmSessionConfig,
    SerialPortConfig, SerialPortTransport, DEVCAT_DIMMER, DEVCAT_SWITCH, DEVCAT_THERMOSTAT,
    DEFAULT_PLM_BAUD_RATE, PLM_ACK, PLM_NAK, STX,
};
use wrath_adapter_sdk::schemas::{
    self, AdapterErrorPayload, BrightnessState, HumidityReading, SwitchState, TemperatureReading,
    ThermostatState,
};
use wrath_adapter_sdk::names;
use wrath_adapter_sdk::{
    ByteChannel, ByteTransport, FrameCodec, HealthReport, HealthStatus, SdkError, SdkResult,
    SerialFrameConfig, TestHarness,
};
use wrath_core::{
    Adapter, EventKind, Path, PrincipalKind, RejectionReason, SandboxCapability, SchemaName,
    SubscriberClass,
};

const MODEM_ADDR: InsteonAddress = InsteonAddress::new(0xAA, 0xBB, 0xCC);
const DIMMER_ADDR: InsteonAddress = InsteonAddress::new(0x11, 0x22, 0x33);
const SWITCH_ADDR: InsteonAddress = InsteonAddress::new(0x22, 0x33, 0x44);
const MODULE_ADDR: InsteonAddress = InsteonAddress::new(0x22, 0x33, 0x55);
const THERMOSTAT_ADDR: InsteonAddress = InsteonAddress::new(0x33, 0x44, 0x55);

type DeviceIdMap = Arc<Mutex<std::collections::HashMap<InsteonAddress, (u8, u8, u8)>>>;
type FollowUps = Arc<Mutex<VecDeque<(InsteonAddress, u8, Vec<u8>)>>>;

#[derive(Clone)]
struct MockPlmState {
    modem: ModemInfo,
    aldb: Vec<AllLinkRecord>,
    /// Exact raw bytes received from the adapter for every parsed outbound PLM command.
    recorded_tx: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Number of `0x15` NAKs to inject for upcoming matching `(to, cmd1)` `0x62` commands.
    scripted_naks: Arc<Mutex<VecDeque<(InsteonAddress, u8)>>>,
    /// Simulated device levels for `0x19` status queries.
    status_levels: Arc<Mutex<std::collections::HashMap<InsteonAddress, u8>>>,
    /// Simulated thermostat extended `0x6A` payload (`[temp_half_f, humidity, mode, cool, heat, action, ...]`).
    thermostat_ext_status: Arc<Mutex<[u8; 14]>>,
    standard_status: bool,
    /// Simulated ID Request (`0x10`) broadcast response `(devcat, subcat, fw)`.
    id_responses: DeviceIdMap,
    /// Bytes written right after the Direct ACK of the next matching `(to, cmd1)` command:
    /// what the device does next, for example someone pressing its paddle.
    follow_ups: FollowUps,
    /// When true, the mock keeps the serial channel open and records outbound commands without
    /// sending any replies (simulating a hung PLM).
    silent: Arc<AtomicBool>,
    /// When true, ACKs the next `0x69` Get First ALL-Link Record without sending its `0x57`
    /// record (cleared after firing once) to simulate a transient ALDB walk timeout.
    drop_first_aldb_record: Arc<AtomicBool>,
}

impl MockPlmState {
    fn standard_fixture() -> Self {
        let mut status_levels = std::collections::HashMap::new();
        status_levels.insert(DIMMER_ADDR, 0x99); // ~60%
        status_levels.insert(SWITCH_ADDR, 0xFF);
        status_levels.insert(MODULE_ADDR, 0x00);

        let mut ext = [0u8; 14];
        ext[0] = 144; // 72.0 F -> 22.222... C
        ext[1] = 48; // 48% humidity
        ext[2] = 0x05; // cool
        ext[3] = 140; // cool setpoint 70.0 F -> 21.111... C
        ext[4] = 136; // heat setpoint 68.0 F -> 20.0 C
        ext[5] = 0x01; // cooling

        Self {
            modem: ModemInfo {
                address: MODEM_ADDR,
                devcat: 0x03,
                subcat: 0x15, // 2413S Serial PLM
                firmware: 0x9E,
            },
            aldb: vec![
                // 1. Wall dimmer (responder record)
                AllLinkRecord {
                    record_flags: 0xA2,
                    group: 0x01,
                    address: DIMMER_ADDR,
                    link_data: [DEVCAT_DIMMER, 0x20, 0x41],
                },
                // 2. Wall switch (responder record)
                AllLinkRecord {
                    record_flags: 0xA2,
                    group: 0x01,
                    address: SWITCH_ADDR,
                    link_data: [DEVCAT_SWITCH, 0x2A, 0x43],
                },
                // 3. On/off plug-in module: controller link first with non-devcat link_data,
                //    followed by responder link carrying true devcat/subcat/fw (tests dedup!)
                AllLinkRecord {
                    record_flags: 0xE2,
                    group: 0x01,
                    address: MODULE_ADDR,
                    link_data: [0xFF, 0x1C, 0x01],
                },
                AllLinkRecord {
                    record_flags: 0xA2,
                    group: 0x01,
                    address: MODULE_ADDR,
                    link_data: [DEVCAT_SWITCH, 0x37, 0x45],
                },
                // 4. Deleted/inactive ALDB entry (in-use bit 0x80 cleared -> must be skipped!)
                AllLinkRecord {
                    record_flags: 0x22,
                    group: 0x01,
                    address: InsteonAddress::new(0x99, 0x88, 0x77),
                    link_data: [DEVCAT_SWITCH, 0x2A, 0x41],
                },
                // 5. Thermostat (responder record)
                AllLinkRecord {
                    record_flags: 0xA2,
                    group: 0x01,
                    address: THERMOSTAT_ADDR,
                    link_data: [DEVCAT_THERMOSTAT, 0x0B, 0x0D],
                },
            ],
            recorded_tx: Arc::new(Mutex::new(Vec::new())),
            scripted_naks: Arc::new(Mutex::new(VecDeque::new())),
            status_levels: Arc::new(Mutex::new(status_levels)),
            thermostat_ext_status: Arc::new(Mutex::new(ext)),
            standard_status: false,
            id_responses: Arc::new(Mutex::new(std::collections::HashMap::new())),
            follow_ups: Arc::new(Mutex::new(VecDeque::new())),
            silent: Arc::new(AtomicBool::new(false)),
            drop_first_aldb_record: Arc::new(AtomicBool::new(false)),
        }
    }
}

struct MockPlmHandle {
    state: MockPlmState,
    inject_tx: mpsc::Sender<Vec<u8>>,
}

impl MockPlmHandle {
    /// Injects arbitrary raw bytes into the PLM -> Adapter serial byte stream.
    async fn send_raw(&self, bytes: Vec<u8>) {
        self.inject_tx.send(bytes).await.expect("mock PLM running");
    }

    fn recorded_tx(&self) -> Vec<Vec<u8>> {
        self.state.recorded_tx.lock().clone()
    }

    fn clear_recorded_tx(&self) {
        self.state.recorded_tx.lock().clear();
    }

    fn script_nak(&self, addr: InsteonAddress, cmd1: u8) {
        self.state.scripted_naks.lock().push_back((addr, cmd1));
    }
}

/// Spawns an in-memory Mock 2413S Serial PLM speaking raw Insteon PLM binary wire bytes.
fn spawn_mock_2413s_plm(peer: ByteChannel, state: MockPlmState) -> MockPlmHandle {
    let (inject_tx, mut inject_rx) = mpsc::channel::<Vec<u8>>(64);
    let task_state = state.clone();

    tokio::spawn(async move {
        let mut rx_buf: Vec<u8> = Vec::new();
        let mut aldb_cursor: Option<usize> = None;

        loop {
            tokio::select! {
                maybe_inject = inject_rx.recv() => {
                    let Some(raw) = maybe_inject else { break };
                    if peer.write_bytes(&raw).await.is_err() {
                        break;
                    }
                }
                chunk_res = peer.read_chunk(256) => {
                    let Ok(chunk) = chunk_res else { break };
                    if chunk.is_empty() {
                        break;
                    }
                    rx_buf.extend_from_slice(&chunk);

                    while let Some(frame_len) = next_host_frame_len(&rx_buf) {
                        let cmd_bytes: Vec<u8> = rx_buf.drain(..frame_len).collect();
                        task_state.recorded_tx.lock().push(cmd_bytes.clone());
                        if task_state.silent.load(Ordering::SeqCst) {
                            continue;
                        }
                        let responses =
                            build_mock_plm_responses(&task_state, &cmd_bytes, &mut aldb_cursor);
                        for resp in responses {
                            if peer.write_bytes(&resp).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        }
    });

    MockPlmHandle { state, inject_tx }
}

fn next_host_frame_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 2 {
        return None;
    }
    assert_eq!(buf[0], STX, "host must send STX 0x02");
    match buf[1] {
        PLM_CMD_GET_IM_INFO
        | PLM_CMD_GET_FIRST_ALL_LINK_RECORD
        | PLM_CMD_GET_NEXT_ALL_LINK_RECORD => Some(2),
        PLM_CMD_SEND_INSTEON_MESSAGE => {
            if buf.len() < 6 {
                return None;
            }
            let extended = (buf[5] & 0x10) != 0;
            let needed = if extended { 22 } else { 8 };
            (buf.len() >= needed).then_some(needed)
        }
        other => panic!("unexpected host PLM command 0x{other:02X}"),
    }
}

fn build_mock_plm_responses(
    state: &MockPlmState,
    cmd_bytes: &[u8],
    aldb_cursor: &mut Option<usize>,
) -> Vec<Vec<u8>> {
    match cmd_bytes[1] {
        PLM_CMD_GET_IM_INFO => {
            let m = state.modem;
            vec![vec![
                STX,
                PLM_CMD_GET_IM_INFO,
                m.address.0[0],
                m.address.0[1],
                m.address.0[2],
                m.devcat,
                m.subcat,
                m.firmware,
                PLM_ACK,
            ]]
        }
        PLM_CMD_GET_FIRST_ALL_LINK_RECORD => {
            if state.aldb.is_empty() {
                *aldb_cursor = None;
                vec![vec![STX, PLM_CMD_GET_FIRST_ALL_LINK_RECORD, PLM_NAK]]
            } else {
                if state.drop_first_aldb_record.swap(false, Ordering::SeqCst) {
                    *aldb_cursor = None;
                    vec![vec![STX, PLM_CMD_GET_FIRST_ALL_LINK_RECORD, PLM_ACK]]
                } else {
                    *aldb_cursor = Some(0);
                    let rec = state.aldb[0];
                    vec![
                        vec![STX, PLM_CMD_GET_FIRST_ALL_LINK_RECORD, PLM_ACK],
                        encode_aldb_record(rec),
                    ]
                }
            }
        }
        PLM_CMD_GET_NEXT_ALL_LINK_RECORD => {
            let next_idx = aldb_cursor.map(|i| i + 1).unwrap_or(usize::MAX);
            if let Some(&rec) = state.aldb.get(next_idx) {
                *aldb_cursor = Some(next_idx);
                vec![
                    vec![STX, PLM_CMD_GET_NEXT_ALL_LINK_RECORD, PLM_ACK],
                    encode_aldb_record(rec),
                ]
            } else {
                *aldb_cursor = None;
                vec![vec![STX, PLM_CMD_GET_NEXT_ALL_LINK_RECORD, PLM_NAK]]
            }
        }
        PLM_CMD_SEND_INSTEON_MESSAGE => {
            let to = InsteonAddress([cmd_bytes[2], cmd_bytes[3], cmd_bytes[4]]);
            let cmd1 = cmd_bytes[6];
            let cmd2 = cmd_bytes[7];

            // Check scripted 0x15 NAK injection for retry verification.
            let should_nak = {
                let mut naks = state.scripted_naks.lock();
                if naks.front().copied() == Some((to, cmd1)) {
                    naks.pop_front();
                    true
                } else {
                    false
                }
            };

            let mut echo = cmd_bytes.to_vec();
            echo.push(if should_nak { PLM_NAK } else { PLM_ACK });
            if should_nak {
                return vec![echo];
            }

            let mut out = vec![echo];
            match cmd1 {
                CMD_ID_REQUEST => {
                    // Direct ACK followed by Broadcast carrying [devcat, subcat, fw] in `to`.
                    out.push(encode_standard_rx(to, state.modem.address, 0x2F, cmd1, cmd2));
                    if let Some(&(devcat, subcat, fw)) = state.id_responses.lock().get(&to) {
                        out.push(encode_standard_rx(
                            to,
                            InsteonAddress::new(devcat, subcat, fw),
                            0x8F,
                            0x01,
                            0x00,
                        ));
                    }
                }
                CMD_STATUS_REQUEST => {
                    if let Some(&level) = state.status_levels.lock().get(&to) {
                        out.push(encode_standard_rx(to, state.modem.address, 0x2F, 0x01, level));
                    }
                }
                CMD_THERMOSTAT_STATUS | CMD_THERMOSTAT_CONTROL if state.standard_status => {
                    let value = match (cmd1, cmd2) {
                        (CMD_THERMOSTAT_STATUS, 0x00) => 144,
                        (CMD_THERMOSTAT_STATUS, 0x20) => 136,
                        (CMD_THERMOSTAT_STATUS, 0x60) => 48,
                        (CMD_THERMOSTAT_CONTROL, 0x02) => 1,
                        _ => panic!("unexpected thermostat query"),
                    };
                    out.push(encode_standard_rx(to, state.modem.address, 0x2F, cmd1, value));
                }
                CMD_THERMOSTAT_STATUS => {
                    let ext_data = *state.thermostat_ext_status.lock();
                    out.push(encode_extended_rx(
                        to,
                        state.modem.address,
                        0x3F,
                        CMD_THERMOSTAT_STATUS,
                        0x00,
                        ext_data,
                    ));
                }
                _ => {
                    // Standard Direct ACK echoing cmd1/cmd2.
                    if cmd1 == CMD_LIGHT_ON {
                        state.status_levels.lock().insert(to, cmd2);
                    } else if cmd1 == CMD_LIGHT_OFF {
                        state.status_levels.lock().insert(to, 0x00);
                    }
                    out.push(encode_standard_rx(to, state.modem.address, 0x2F, cmd1, cmd2));
                    let mut follow_ups = state.follow_ups.lock();
                    if let Some(index) = follow_ups
                        .iter()
                        .position(|(addr, cmd, _)| *addr == to && *cmd == cmd1)
                    {
                        if let Some((_, _, bytes)) = follow_ups.remove(index) {
                            out.push(bytes);
                        }
                    }
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

fn encode_aldb_record(rec: AllLinkRecord) -> Vec<u8> {
    vec![
        STX,
        PLM_CMD_ALL_LINK_RECORD_RESPONSE,
        rec.record_flags,
        rec.group,
        rec.address.0[0],
        rec.address.0[1],
        rec.address.0[2],
        rec.link_data[0],
        rec.link_data[1],
        rec.link_data[2],
    ]
}

fn encode_standard_rx(
    from: InsteonAddress,
    to: InsteonAddress,
    flags: u8,
    cmd1: u8,
    cmd2: u8,
) -> Vec<u8> {
    vec![
        STX,
        PLM_CMD_STANDARD_RECEIVED,
        from.0[0],
        from.0[1],
        from.0[2],
        to.0[0],
        to.0[1],
        to.0[2],
        flags,
        cmd1,
        cmd2,
    ]
}

fn encode_extended_rx(
    from: InsteonAddress,
    to: InsteonAddress,
    flags: u8,
    cmd1: u8,
    cmd2: u8,
    user_data: [u8; 14],
) -> Vec<u8> {
    let mut out = vec![
        STX,
        PLM_CMD_EXTENDED_RECEIVED,
        from.0[0],
        from.0[1],
        from.0[2],
        to.0[0],
        to.0[1],
        to.0[2],
        flags,
        cmd1,
        cmd2,
    ];
    out.extend_from_slice(&user_data);
    out
}

fn fast_test_config() -> InsteonConfig {
    InsteonConfig {
        // Tests that assert exact command and event sequences opt into polling explicitly.
        poll_initial_status: false,
        session: PlmSessionConfig {
            serial: SerialFrameConfig::default().with_timeout_and_retries(
                Duration::from_millis(250),
                2,
                Duration::from_millis(15),
            ),
            nak_retries: 3,
            nak_retry_delay: Duration::from_millis(10),
            device_ack_timeout: Duration::from_secs(2),
            aldb_record_timeout: Duration::from_secs(2),
        },
        ..InsteonConfig::default()
    }
}

async fn boot_standard_insteon_fixture() -> (TestHarness, InsteonAdapter, MockPlmHandle) {
    let harness = TestHarness::new();
    let (adapter_chan, peer_chan) = ByteChannel::pair(4096);
    let mock = spawn_mock_2413s_plm(peer_chan, MockPlmState::standard_fixture());
    let adapter = InsteonAdapter::build(adapter_chan, fast_test_config()).unwrap();
    harness.mount_app(adapter.app()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), adapter.wait_discovered())
        .await
        .expect("discovery should finish within 3s")
        .expect("discovery should succeed");
    (harness, adapter, mock)
}

#[tokio::test]
async fn discovery_skips_ignored_links_and_can_hide_silent_devices() {
    let harness = TestHarness::new();
    let (transport, peer) = ByteChannel::pair(4096);
    let fixture = MockPlmState::standard_fixture();
    fixture.status_levels.lock().remove(&SWITCH_ADDR);
    let mock = spawn_mock_2413s_plm(peer, fixture);
    let mut config = fast_test_config();
    config.session.device_ack_timeout = Duration::from_millis(100);
    config.ignore_addresses = vec!["223355".into(), "AA.BB.CC".into()];
    config.hide_unresponsive = true;
    config.poll_initial_status = true;
    let adapter = InsteonAdapter::build(transport, config).unwrap();
    harness.mount_app(adapter.app()).await.unwrap();
    let found = tokio::time::timeout(Duration::from_secs(3), adapter.wait_discovered())
        .await.unwrap().unwrap();
    let addresses: Vec<_> = found.devices.iter().map(|device| device.address).collect();
    assert_eq!(addresses, [DIMMER_ADDR, THERMOSTAT_ADDR]);
    assert!(!mock.recorded_tx().iter().any(|frame| frame.get(2..5) == Some(MODULE_ADDR.as_bytes())));
    assert_eq!("AAbbCC".parse::<InsteonAddress>().unwrap(), "aa.bb.cc".parse().unwrap());
    assert!("aa.bbcc".parse::<InsteonAddress>().is_err());
}

#[tokio::test]
async fn aldb_discovery_mounts_dimmer_switch_module_and_thermostat_things() {
    let harness = TestHarness::new();
    let (adapter_chan, peer_chan) = ByteChannel::pair(4096);

    // Also include a device with zeroed link_data to verify `0x10` ID Request fallback!
    let mut plm_state = MockPlmState::standard_fixture();
    let id_fallback_addr = InsteonAddress::new(0x44, 0x55, 0x66);
    plm_state.aldb.push(AllLinkRecord {
        record_flags: 0xE2,
        group: 0x01,
        address: id_fallback_addr,
        link_data: [0x00, 0x00, 0x00],
    });
    plm_state
        .id_responses
        .lock()
        .insert(id_fallback_addr, (DEVCAT_DIMMER, 0x1E, 0x42));

    let mock = spawn_mock_2413s_plm(peer_chan, plm_state);
    let adapter = InsteonAdapter::build(adapter_chan, fast_test_config()).unwrap();
    harness.mount_app(adapter.app()).await.unwrap();

    let summary = tokio::time::timeout(Duration::from_secs(3), adapter.wait_discovered())
        .await
        .unwrap()
        .unwrap();

    // 1. Verify 0x60 Get IM Info captured exact 2413S modem metadata.
    assert_eq!(summary.modem.address, MODEM_ADDR);
    assert_eq!(summary.modem.devcat, 0x03);
    assert_eq!(summary.modem.subcat, 0x15);
    assert_eq!(summary.modem.firmware, 0x9E);

    // 2. Verify exact wire commands for Get IM Info + ALDB walk (0x60, 0x69, 0x6A...).
    let tx = mock.recorded_tx();
    assert_eq!(tx[0], vec![STX, PLM_CMD_GET_IM_INFO]);
    assert_eq!(tx[1], vec![STX, PLM_CMD_GET_FIRST_ALL_LINK_RECORD]);
    assert!(tx.iter().any(|f| *f == vec![STX, PLM_CMD_GET_NEXT_ALL_LINK_RECORD]));
    assert!(tx
        .iter()
        .any(|f| *f == vec![STX, PLM_CMD_SEND_INSTEON_MESSAGE, 0x44, 0x55, 0x66, 0x0F, CMD_ID_REQUEST, 0x00]));

    // 3. Verify deduplication & inactive record filtering: 5 valid Things mounted.
    assert_eq!(summary.devices.len(), 5);
    let paths: Vec<&str> = summary.devices.iter().map(|d| d.path.as_str()).collect();
    assert!(paths.contains(&"/insteon/dimmer/11.22.33"));
    assert!(paths.contains(&"/insteon/switch/22.33.44"));
    assert!(paths.contains(&"/insteon/switch/22.33.55"));
    assert!(paths.contains(&"/insteon/thermostat/33.44.55"));
    assert!(paths.contains(&"/insteon/dimmer/44.55.66"));

    // Verify dimmer, switch, on/off module, and thermostat Things exist in wrath-core PathTree.
    let bus_paths = harness.bus().paths();
    for expected_path in [
        "/insteon/dimmer/11.22.33",
        "/insteon/switch/22.33.44",
        "/insteon/switch/22.33.55",
        "/insteon/thermostat/33.44.55",
        "/insteon/dimmer/44.55.66",
    ] {
        assert!(
            bus_paths.resolve(&Path::new(expected_path).unwrap()).is_some(),
            "Thing not mounted at {expected_path}"
        );
    }

    // Verify responder metadata won over controller record for on/off module 22.33.55.
    let module = summary
        .devices
        .iter()
        .find(|d| d.address == MODULE_ADDR)
        .unwrap();
    assert_eq!(module.category, DeviceCategory::Switch);
    assert_eq!(module.subcat, 0x37);

    harness.shutdown();
}

#[tokio::test]
async fn every_discovered_device_publishes_a_retained_name() {
    let harness = TestHarness::new();
    let (adapter_chan, peer_chan) = ByteChannel::pair(4096);
    let _mock = spawn_mock_2413s_plm(peer_chan, MockPlmState::standard_fixture());
    let mut config = fast_test_config();
    config.device_names = [
        ("11.22.33".to_string(), " Hall\nDimmer ".to_string()),
        ("22.33.44".to_string(), "Porch".to_string()),
        ("22.33.55".to_string(), "porch".to_string()),
    ]
    .into_iter()
    .collect();
    let adapter = InsteonAdapter::build(adapter_chan, config).unwrap();
    harness.mount_app(adapter.app()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), adapter.wait_discovered())
        .await
        .unwrap()
        .unwrap();

    let bus = harness.bus();
    let shown = |path: &str| {
        let id = bus.paths().resolve(&Path::new(path).unwrap()).unwrap();
        let record = bus.paths().get(id).unwrap();
        assert!(record.schemas_emitted.contains(&names::name()), "{path}");
        bus.retained_event(id, &names::name()).unwrap().payload["name"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let all = [
        (shown("/insteon/dimmer/11.22.33"), "HallDimmer"),
        (shown("/insteon/switch/22.33.44"), "Porch (22.33.44)"),
        (shown("/insteon/switch/22.33.55"), "porch (22.33.55)"),
        (shown("/insteon/thermostat/33.44.55"), "Insteon 33.44.55"),
    ];
    for (index, (name, expected)) in all.iter().enumerate() {
        assert_eq!(name, expected);
        assert!(name.len() <= names::MAX_NAME_LEN);
        assert!(all.iter().skip(index + 1).all(|(other, _)| other != name));
    }
    harness.shutdown();
}

#[tokio::test]
async fn physical_paddle_press_emits_switch_and_brightness_facts_immediately() {
    let (harness, _adapter, mock) = boot_standard_insteon_fixture().await;
    harness.drain_events();

    // 1. Physical dimmer paddle press ON at ~50% (0x80) via 0x50 Group Broadcast (flags = 0xC7).
    mock.send_raw(encode_standard_rx(
        DIMMER_ADDR,
        InsteonAddress::new(0x00, 0x00, 0x01),
        0xC7,
        CMD_LIGHT_ON,
        0x80,
    ))
    .await;

    let sw_ev = harness
        .next_fact_matching(
            "/insteon/dimmer/11.22.33",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(sw_ev.payload, json!({ "on": true }));

    let br_ev = harness
        .next_fact_matching(
            "/insteon/dimmer/11.22.33",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let parsed_br: BrightnessState = serde_json::from_value(br_ev.payload).unwrap();
    assert!((parsed_br.level - (128.0 / 255.0)).abs() < 1e-6);

    // 2. The matching Group Cleanup carries group 1 and must not repeat the press.
    harness.drain_events();
    mock.send_raw(encode_standard_rx(
        DIMMER_ADDR,
        MODEM_ADDR,
        0x45,
        CMD_LIGHT_ON,
        0x01,
    ))
    .await;

    // The next facts must be the OFF press, with no duplicate ON from cleanup.
    mock.send_raw(encode_standard_rx(
        DIMMER_ADDR,
        InsteonAddress::new(0x00, 0x00, 0x01),
        0xC7,
        CMD_LIGHT_OFF,
        0x00,
    ))
    .await;
    let off_sw = harness
        .next_fact_matching(
            "/insteon/dimmer/11.22.33",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(off_sw.payload, json!({ "on": false }));
    let off_br = harness
        .next_fact_matching(
            "/insteon/dimmer/11.22.33",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(off_br.payload, json!({ "level": 0.0 }));

    // 4. Physical wall switch paddle press ON (0x50 Group Broadcast cmd1 = 0x11, cmd2 = 0x00).
    mock.send_raw(encode_standard_rx(
        SWITCH_ADDR,
        InsteonAddress::new(0x00, 0x00, 0x01),
        0xC7,
        CMD_LIGHT_ON,
        0x00,
    ))
    .await;
    let wall_sw = harness
        .next_fact_matching(
            "/insteon/switch/22.33.44",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(wall_sw.payload, json!({ "on": true }));
    use wrath_core::{safety::{ActionGate, PolicyRefusal}, BusAction, Grant, GrantEffect,
        GrantTarget, Origin, PrincipalId, PrincipalKind, SchemaPattern, SubscriberClass};
    assert_eq!(wall_sw.provenance().origin, Origin::PhysicalControl);
    let bus = harness.bus();
    for kind in [PrincipalKind::LlmAgent, PrincipalKind::Adapter] {
        let actor = PrincipalId::new("/principals/automation").unwrap();
        bus.grants().register_principal(actor.clone(), kind, SubscriberClass::Standard);
        bus.grants().add_grant(Grant::new(actor.clone(), BusAction::Request,
            GrantTarget::Thing(wall_sw.thing_id), SchemaPattern::Any, GrantEffect::Allow,
            PrincipalId::root())).unwrap();
        let change = wrath_core::Event::request(wall_sw.thing_id, wall_sw.path.clone(),
            schemas::switch(), json!({"on":false,"emergency":true}), 1000, actor, Origin::Human);
        let plan = bus.preview(change.clone()).unwrap();
        assert_eq!(plan.gate, ActionGate::Refuse { refusal: PolicyRefusal::BlockedByOverride });
        assert_eq!(plan.active_override.unwrap().anchor_rev, plan.revision.state_rev);
        assert!(matches!(bus.request(change).await.unwrap().kind, wrath_core::EventKind::Rejection { .. }));
        assert_eq!(bus.state_revision(wall_sw.thing_id), plan.revision);
    }

    // 5. Unsolicited 0x51 Extended Thermostat Status Report emits temperature@1, humidity@1, thermostat@1!
    let mut ext = [0u8; 14];
    ext[0] = 140; // 70.0 F -> 21.111... C
    ext[1] = 52; // 52% humidity
    ext[2] = 0x04; // heat
    ext[3] = 150; // cool 75 F
    ext[4] = 136; // heat 68 F -> 20.0 C
    ext[5] = 0x02; // heating
    mock.send_raw(encode_extended_rx(
        THERMOSTAT_ADDR,
        MODEM_ADDR,
        0x1F,
        CMD_THERMOSTAT_STATUS,
        0x00,
        ext,
    ))
    .await;

    let temp_ev = harness
        .next_fact_matching(
            "/insteon/thermostat/33.44.55",
            schemas::temperature(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let temp: TemperatureReading = serde_json::from_value(temp_ev.payload).unwrap();
    assert!((temp.celsius - ((70.0 - 32.0) * 5.0 / 9.0)).abs() < 1e-6);

    let hum_ev = harness
        .next_fact_matching(
            "/insteon/thermostat/33.44.55",
            schemas::humidity(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let hum: HumidityReading = serde_json::from_value(hum_ev.payload).unwrap();
    assert!((hum.percent - 52.0).abs() < 1e-6);

    let therm_ev = harness
        .next_fact_matching(
            "/insteon/thermostat/33.44.55",
            schemas::thermostat(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let therm: ThermostatState = serde_json::from_value(therm_ev.payload).unwrap();
    assert_eq!(therm.mode.as_deref(), Some("heat"));
    assert_eq!(therm.hvac_action.as_deref(), Some("heating"));
    assert!((therm.target_celsius.unwrap() - 20.0).abs() < 1e-6);

    harness.shutdown();
}

#[tokio::test]
async fn requests_send_exact_0x62_frames_handle_ack_direct_ack_and_retry_on_0x15_nak() {
    let (harness, adapter, mock) = boot_standard_insteon_fixture().await;
    mock.clear_recorded_tx();
    harness.drain_events();

    // 1. Dimmer brightness@1 Request with scripted 0x15 NAK on first attempt -> automatic retry!
    mock.script_nak(DIMMER_ADDR, CMD_LIGHT_ON);
    let br_resp = harness
        .request(
            "/insteon/dimmer/11.22.33",
            schemas::brightness(),
            json!({ "level": 0.5 }),
        )
        .await
        .unwrap();
    assert!(matches!(br_resp.kind, EventKind::Response { .. }));
    assert_eq!(br_resp.schema, schemas::brightness());
    assert!(br_resp.causality.caused_by.is_some());
    let confirmed_br: BrightnessState = serde_json::from_value(br_resp.payload).unwrap();
    assert!((confirmed_br.level - (128.0 / 255.0)).abs() < 1e-6);

    // Exact 0x62 frame [0x02, 0x62, 0x11, 0x22, 0x33, 0x0F, 0x11, 0x80] sent twice due to 0x15 NAK!
    let expected_dimmer_frame = vec![
        STX,
        PLM_CMD_SEND_INSTEON_MESSAGE,
        0x11,
        0x22,
        0x33,
        0x0F,
        CMD_LIGHT_ON,
        0x80,
    ];
    let tx = mock.recorded_tx();
    assert_eq!(tx, vec![expected_dimmer_frame.clone(), expected_dimmer_frame]);

    let br_fact = harness
        .next_fact_matching(
            "/insteon/dimmer/11.22.33",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(br_fact.causality.caused_by.is_some());

    // 2. Dimmer switch@1 OFF sends exact 0x13 OFF frame.
    mock.clear_recorded_tx();
    let off_resp = harness
        .request(
            "/insteon/dimmer/11.22.33",
            schemas::switch(),
            json!({ "on": false }),
        )
        .await
        .unwrap();
    assert!(matches!(off_resp.kind, EventKind::Response { .. }));
    assert_eq!(off_resp.payload, json!({ "on": false }));
    assert_eq!(
        mock.recorded_tx(),
        vec![vec![
            STX,
            PLM_CMD_SEND_INSTEON_MESSAGE,
            0x11,
            0x22,
            0x33,
            0x0F,
            CMD_LIGHT_OFF,
            0x00,
        ]]
    );

    // 3. On/off module switch@1 ON sends exact 0x11 0xFF frame.
    mock.clear_recorded_tx();
    let mod_resp = harness
        .request(
            "/insteon/switch/22.33.55",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await
        .unwrap();
    assert!(matches!(mod_resp.kind, EventKind::Response { .. }));
    let mod_sw: SwitchState = serde_json::from_value(mod_resp.payload).unwrap();
    assert!(mod_sw.on);
    assert_eq!(
        mock.recorded_tx(),
        vec![vec![
            STX,
            PLM_CMD_SEND_INSTEON_MESSAGE,
            0x22,
            0x33,
            0x55,
            0x0F,
            CMD_LIGHT_ON,
            0xFF,
        ]]
    );

    // 4. Dimmer 0x19 status request emits normalized switch@1 + brightness@1 Facts.
    mock.clear_recorded_tx();
    harness.drain_events();
    mock.state.status_levels.lock().insert(DIMMER_ADDR, 0xCC);
    adapter.refresh_device_status(DIMMER_ADDR).await.unwrap();
    assert_eq!(
        mock.recorded_tx(),
        vec![vec![
            STX,
            PLM_CMD_SEND_INSTEON_MESSAGE,
            0x11,
            0x22,
            0x33,
            0x0F,
            CMD_STATUS_REQUEST,
            0x00,
        ]]
    );
    let polled_br = harness
        .next_fact_matching(
            "/insteon/dimmer/11.22.33",
            schemas::brightness(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let polled_br: BrightnessState = serde_json::from_value(polled_br.payload).unwrap();
    assert!((polled_br.level - (204.0 / 255.0)).abs() < 1e-6);

    // 5. Thermostat cool mode (0x6B 0x05) + cool setpoint (0x6C 0x8F) with scripted 0x15 NAK retry!
    mock.clear_recorded_tx();
    mock.script_nak(THERMOSTAT_ADDR, CMD_THERMOSTAT_COOL_SETPOINT);
    let cool_resp = harness
        .request(
            "/insteon/thermostat/33.44.55",
            schemas::thermostat(),
            json!({ "mode": "cool", "target_celsius": 22.0 }),
        )
        .await
        .unwrap();
    assert!(matches!(cool_resp.kind, EventKind::Response { .. }));
    let cool_state: ThermostatState = serde_json::from_value(cool_resp.payload).unwrap();
    assert_eq!(cool_state.mode.as_deref(), Some("cool"));
    assert!((cool_state.target_celsius.unwrap() - 21.944444).abs() < 0.01);

    let expected_cool_mode = vec![
        STX,
        PLM_CMD_SEND_INSTEON_MESSAGE,
        0x33,
        0x44,
        0x55,
        0x0F,
        CMD_THERMOSTAT_CONTROL,
        0x05,
    ];
    let expected_cool_sp = vec![
        STX,
        PLM_CMD_SEND_INSTEON_MESSAGE,
        0x33,
        0x44,
        0x55,
        0x0F,
        CMD_THERMOSTAT_COOL_SETPOINT,
        0x8F, // 22.0 C = 71.6 F -> 143 (0x8F) in 0.5 F increments
    ];
    assert_eq!(
        mock.recorded_tx(),
        vec![
            expected_cool_mode,
            expected_cool_sp.clone(),
            expected_cool_sp,
        ]
    );

    // 6. Thermostat heat mode (0x6B 0x04) + heat setpoint (0x6D 0x88 = 68.0 F = 20.0 C).
    mock.clear_recorded_tx();
    let heat_resp = harness
        .request(
            "/insteon/thermostat/33.44.55",
            schemas::thermostat(),
            json!({ "mode": "heat", "target_celsius": 20.0 }),
        )
        .await
        .unwrap();
    assert!(matches!(heat_resp.kind, EventKind::Response { .. }));
    let heat_state: ThermostatState = serde_json::from_value(heat_resp.payload).unwrap();
    assert_eq!(heat_state.mode.as_deref(), Some("heat"));
    assert!((heat_state.target_celsius.unwrap() - 20.0).abs() < 1e-6);
    assert_eq!(
        mock.recorded_tx(),
        vec![
            vec![
                STX,
                PLM_CMD_SEND_INSTEON_MESSAGE,
                0x33,
                0x44,
                0x55,
                0x0F,
                CMD_THERMOSTAT_CONTROL,
                0x04,
            ],
            vec![
                STX,
                PLM_CMD_SEND_INSTEON_MESSAGE,
                0x33,
                0x44,
                0x55,
                0x0F,
                CMD_THERMOSTAT_HEAT_SETPOINT,
                0x88, // 20.0 C = 68.0 F -> 136 (0x88)
            ],
        ]
    );

    mock.clear_recorded_tx();
    let thresholds = harness
        .request(
            "/insteon/thermostat/33.44.55",
            schemas::thermostat(),
            json!({"heat_setpoint_celsius":20.0,"cool_setpoint_celsius":25.0}),
        )
        .await
        .unwrap();
    assert_eq!(thresholds.payload["heat_setpoint_celsius"], 20.0);
    assert_eq!(thresholds.payload["cool_setpoint_celsius"], 25.0);
    let writes = mock.recorded_tx();
    assert_eq!(&writes[0][6..], &[CMD_THERMOSTAT_HEAT_SETPOINT, 136]);
    assert_eq!(&writes[1][6..], &[CMD_THERMOSTAT_COOL_SETPOINT, 154]);

    // 7. Thermostat empty Request polls status via 0x6A and returns correlated thermostat@1 + emits temp/humidity!
    mock.clear_recorded_tx();
    harness.drain_events();
    let status_resp = harness
        .request("/insteon/thermostat/33.44.55", schemas::thermostat(), json!({}))
        .await
        .unwrap();
    assert!(matches!(status_resp.kind, EventKind::Response { .. }));
    let st: ThermostatState = serde_json::from_value(status_resp.payload).unwrap();
    assert_eq!(st.mode.as_deref(), Some("cool"));
    assert_eq!(st.hvac_action.as_deref(), Some("cooling"));
    assert_eq!(
        mock.recorded_tx(),
        vec![vec![
            STX,
            PLM_CMD_SEND_INSTEON_MESSAGE,
            0x33,
            0x44,
            0x55,
            0x0F,
            CMD_THERMOSTAT_STATUS,
            0x00,
        ]]
    );
    let polled_hum = harness
        .next_fact_matching(
            "/insteon/thermostat/33.44.55",
            schemas::humidity(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(polled_hum.payload, json!({ "percent": 48.0 }));

    // 8. Core Grant & routing enforcement: unauthorized caller is Denied; brightness@1 on a switch is NoRoute.
    let stranger = harness
        .register_principal(
            "/principals/unauthorized",
            PrincipalKind::Adapter,
            SubscriberClass::Standard,
        )
        .unwrap();
    harness
        .assert_request_denied(
            &stranger,
            "/insteon/dimmer/11.22.33",
            schemas::switch(),
            json!({ "on": true }),
        )
        .await;

    let no_route = harness
        .request(
            "/insteon/switch/22.33.44",
            schemas::brightness(),
            json!({ "level": 0.5 }),
        )
        .await
        .unwrap();
    assert!(matches!(
        no_route.kind,
        EventKind::Rejection {
            reason: RejectionReason::NoRoute,
            ..
        }
    ));

    harness.shutdown();
}

#[tokio::test]
async fn malformed_and_truncated_serial_bytes_resync_cleanly_on_next_0x02() {
    // Part A: Direct codec torture test with noise, unknown commands, and truncated frames.
    let mut codec = InsteonPlmCodec::new();
    let valid_paddle = encode_standard_rx(
        DIMMER_ADDR,
        InsteonAddress::new(0x00, 0x00, 0x01),
        0xC7,
        CMD_LIGHT_ON,
        0xFF,
    );

    let mut stream = BytesMut::new();
    // 1. Random leading noise
    stream.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00]);
    // 2. Bogus command byte after 0x02
    stream.extend_from_slice(&[STX, 0xFE, 0x99]);
    // 3. Truncated 0x60 Get IM Info (only 4 bytes instead of 9)
    stream.extend_from_slice(&[STX, PLM_CMD_GET_IM_INFO, 0x11, 0x22]);
    // 4. Truncated 0x62 Send Message (only 4 bytes instead of 9)
    stream.extend_from_slice(&[STX, PLM_CMD_SEND_INSTEON_MESSAGE, 0x11, 0x22]);
    // 5. Truncated 0x50 Standard Received (only 4 bytes instead of 11)
    stream.extend_from_slice(&[STX, PLM_CMD_STANDARD_RECEIVED, 0x11, 0x22]);
    // 6. Valid 11-byte 0x50 paddle press immediately following all the junk!
    stream.extend_from_slice(&valid_paddle);

    let decoded = codec.decode(&mut stream).unwrap().expect("must resync to valid 0x50");
    match decoded {
        PlmFrame::StandardMessageReceived(msg) => {
            assert_eq!(msg.from, DIMMER_ADDR);
            assert_eq!(msg.cmd1, CMD_LIGHT_ON);
            assert_eq!(msg.cmd2, 0xFF);
        }
        other => panic!("expected StandardMessageReceived, got {other:?}"),
    }
    assert!(stream.is_empty(), "all bytes should be cleanly consumed");

    // Part B: Live end-to-end stream resynchronization + byte-by-byte fragmentation through TestHarness!
    let (harness, _adapter, mock) = boot_standard_insteon_fixture().await;
    harness.drain_events();

    let mut corrupted_burst = Vec::new();
    corrupted_burst.extend_from_slice(&[0xFF, 0x00, STX, 0xFE, STX, PLM_CMD_GET_IM_INFO, 0xAA, 0xBB]);
    corrupted_burst.extend_from_slice(&[STX, PLM_CMD_SEND_INSTEON_MESSAGE, 0x11, 0x22]);
    corrupted_burst.extend_from_slice(&encode_standard_rx(
        SWITCH_ADDR,
        InsteonAddress::new(0x00, 0x00, 0x01),
        0xC7,
        CMD_LIGHT_ON,
        0x00,
    ));
    mock.send_raw(corrupted_burst).await;

    let resynced_ev = harness
        .next_fact_matching(
            "/insteon/switch/22.33.44",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(resynced_ev.payload, json!({ "on": true }));

    // Send a fragmented 0x50 OFF frame one byte at a time after trailing noise.
    harness.drain_events();
    let fragmented = encode_standard_rx(
        SWITCH_ADDR,
        InsteonAddress::new(0x00, 0x00, 0x01),
        0xC7,
        CMD_LIGHT_OFF,
        0x00,
    );
    mock.send_raw(vec![0x77, 0x88, STX, 0xDD]).await;
    for b in fragmented {
        mock.send_raw(vec![b]).await;
    }

    let frag_ev = harness
        .next_fact_matching(
            "/insteon/switch/22.33.44",
            schemas::switch(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(frag_ev.payload, json!({ "on": false }));

    harness.shutdown();
}

#[tokio::test]
async fn extended_0x62_send_nak_exhaustion_empty_aldb_and_standard_thermostat_reports() {
    // 1. Empty ALDB (0x69 -> 0x15 NAK) completes discovery cleanly with 0 devices.
    {
        let harness = TestHarness::new();
        let (adapter_chan, peer_chan) = ByteChannel::pair(2048);
        let mut empty_state = MockPlmState::standard_fixture();
        empty_state.aldb.clear();
        let _mock = spawn_mock_2413s_plm(peer_chan, empty_state);
        let adapter = InsteonAdapter::build(adapter_chan, fast_test_config()).unwrap();
        harness.mount_app(adapter.app()).await.unwrap();
        let summary = tokio::time::timeout(Duration::from_secs(2), adapter.wait_discovered())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(summary.modem.address, MODEM_ADDR);
        assert!(summary.devices.is_empty());
        harness.shutdown();
    }

    // 2. Direct extended 0x62 command (22 wire bytes) retries on 0x15 NAK and succeeds on 0x06 + 0x50 Direct ACK.
    {
        let (adapter_chan, peer_chan) = ByteChannel::pair(4096);
        let mock = spawn_mock_2413s_plm(peer_chan, MockPlmState::standard_fixture());
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (session, _unsolicited) =
            InsteonPlmSession::spawn(adapter_chan, fast_test_config().session, shutdown_rx);

        let mut user_data = [0u8; 14];
        user_data[0] = 0x01;
        user_data[1] = 0x20;
        let prefix13: [u8; 13] = user_data[..13].try_into().unwrap();
        user_data[13] = compute_i2cs_checksum(0x2E, 0x00, &prefix13);

        mock.script_nak(DIMMER_ADDR, 0x2E);
        let ack = session
            .send_direct_extended(DIMMER_ADDR, 0x2E, 0x00, user_data)
            .await
            .unwrap();
        assert_eq!(ack.from, DIMMER_ADDR);
        assert_eq!(ack.cmd1, 0x2E);

        let tx = mock.recorded_tx();
        assert_eq!(tx.len(), 2, "extended 0x62 should retry once after 0x15 NAK");
        assert_eq!(tx[0].len(), 22);
        assert_eq!(tx[0][0], STX);
        assert_eq!(tx[0][1], PLM_CMD_SEND_INSTEON_MESSAGE);
        assert_eq!(tx[0][5], 0x1F); // Extended Direct flags
        assert_eq!(&tx[0][8..22], &user_data);
        assert_eq!(tx[0], tx[1]);
        let _ = shutdown_tx.send(true);
    }

    // 3. Exhausted 0x15 NAKs return a correlated adapter.error@1 Response cleanly,
    //    and unsolicited standard 0x50 thermostat reports (0x6E/0x6F/0x70) emit Facts.
    {
        let (harness, _adapter, mock) = boot_standard_insteon_fixture().await;
        // nak_retries = 3 => 4 total attempts, all NAKed -> correlated adapter.error@1
        for _ in 0..4 {
            mock.script_nak(SWITCH_ADDR, CMD_LIGHT_ON);
        }
        let err_resp = harness
            .request(
                "/insteon/switch/22.33.44",
                schemas::switch(),
                json!({ "on": true }),
            )
            .await
            .unwrap();
        assert!(matches!(err_resp.kind, EventKind::Response { .. }));
        assert_eq!(err_resp.schema, schemas::adapter_error());
        let err_payload: AdapterErrorPayload = serde_json::from_value(err_resp.payload).unwrap();
        assert!(!err_payload.ok);
        assert_eq!(err_payload.code, "plm_nak");

        // Standard 0x50 thermostat unsolicited change reports (0x6E temp, 0x6F humidity, 0x70 mode).
        harness.drain_events();
        mock.send_raw(encode_standard_rx(
            THERMOSTAT_ADDR,
            MODEM_ADDR,
            0x0F,
            CMD_THERMOSTAT_TEMP_CHANGE,
            136, // 68.0 F = 20.0 C
        ))
        .await;
        mock.send_raw(encode_standard_rx(
            THERMOSTAT_ADDR,
            MODEM_ADDR,
            0x0F,
            CMD_THERMOSTAT_HUMIDITY_CHANGE,
            45,
        ))
        .await;
        mock.send_raw(encode_standard_rx(
            THERMOSTAT_ADDR,
            MODEM_ADDR,
            0x0F,
            CMD_THERMOSTAT_MODE_CHANGE,
            0x06, // auto
        ))
        .await;

        let t_ev = harness
            .next_fact_matching(
                "/insteon/thermostat/33.44.55",
                schemas::temperature(),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let t: TemperatureReading = serde_json::from_value(t_ev.payload).unwrap();
        assert!((t.celsius - 20.0).abs() < 1e-6);

        let snapshot = harness
            .next_fact_matching(
                t_ev.path.as_str(),
                schemas::thermostat(),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(snapshot.payload["current_celsius"], 20.0);
        assert!(snapshot.payload.get("mode").is_none());

        let h_ev = harness
            .next_fact_matching(
                "/insteon/thermostat/33.44.55",
                schemas::humidity(),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        assert_eq!(h_ev.payload, json!({ "percent": 45.0 }));

        let m_ev = harness
            .next_fact_matching(
                "/insteon/thermostat/33.44.55",
                schemas::thermostat(),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        let m: ThermostatState = serde_json::from_value(m_ev.payload).unwrap();
        assert_eq!(m.mode.as_deref(), Some("auto"));

        harness.shutdown();
    }
}

#[test]
fn open_serial_binds_the_default_hardware_spec_to_the_serial_path() {
    let adapter = InsteonAdapter::open_serial("/dev/ttyUSB0", InsteonConfig::default())
        .expect("a valid serial path must not be opened during construction");

    assert_eq!(
        adapter.app().manifest().sandbox,
        vec![SandboxCapability::Hardware(
            "serial:/dev/ttyUSB0".to_string()
        )]
    );
}

#[test]
fn open_serial_accepts_an_explicit_hardware_spec_for_the_same_path() {
    let config = InsteonConfig {
        hardware_spec: "serial:/dev/ttyUSB0".to_string(),
        ..InsteonConfig::default()
    };

    let adapter = InsteonAdapter::open_serial("/dev/ttyUSB0", config)
        .expect("a hardware_spec naming the same port must be accepted");
    assert_eq!(
        adapter.app().manifest().sandbox,
        vec![SandboxCapability::Hardware(
            "serial:/dev/ttyUSB0".to_string()
        )]
    );
}

#[test]
fn open_serial_rejects_a_hardware_spec_that_names_a_different_port() {
    let config = InsteonConfig {
        hardware_spec: "serial:/dev/ttyS0".to_string(),
        ..InsteonConfig::default()
    };

    let err = match InsteonAdapter::open_serial("/dev/ttyUSB0", config) {
        Ok(_) => panic!("a mismatched hardware_spec must not produce an adapter"),
        Err(err) => err,
    };
    match err {
        SdkError::Protocol(message) => {
            assert!(
                message.contains("does not match serial path"),
                "unexpected message: {message}"
            );
        }
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

#[test]
fn open_serial_validates_the_manifest_before_any_os_open() {
    // The path does not exist, so any premature `open(2)` would surface as an I/O error.
    // An invalid adapter name must win, proving `AdapterManifest::validate()` runs first.
    let config = InsteonConfig {
        name: "invalid/name".to_string(),
        ..InsteonConfig::default()
    };

    let err = match InsteonAdapter::open_serial("/dev/wrath-nonexistent-serial-port-xyz", config) {
        Ok(_) => panic!("an invalid adapter name must fail manifest validation"),
        Err(err) => err,
    };
    assert!(matches!(err, SdkError::Manifest(_)), "unexpected error: {err:?}");
}

#[test]
fn open_serial_rejects_invalid_serial_paths_eagerly() {
    for path in [
        "ttyUSB0",
        "/dev/../etc/passwd",
        "/dev/console",
        "/dev/ptmx",
        "/dev/pts/0",
        "/dev/null",
    ] {
        let err = match InsteonAdapter::open_serial(path, InsteonConfig::default()) {
            Ok(_) => panic!("serial path {path:?} must be rejected"),
            Err(err) => err,
        };
        assert!(
            matches!(err, SdkError::Protocol(_)),
            "expected a protocol error for {path:?}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn open_serial_opens_the_device_lazily_and_fails_cleanly_at_mount() {
    let missing = "/dev/wrath-nonexistent-serial-port-xyz";

    // Lazy open: building the adapter over a missing node succeeds because no OS open happens
    // until the Supervisor starts it.
    let adapter = InsteonAdapter::open_serial(missing, InsteonConfig::default())
        .expect("adapter construction must not open the serial device");

    let harness = TestHarness::new();
    let err = harness
        .mount_app(adapter.app())
        .await
        .expect_err("mounting onto a missing serial device must fail");
    match err {
        SdkError::Protocol(message) => assert!(
            message.contains("i/o error") || message.contains("No such file"),
            "unexpected startup failure: {message}"
        ),
        other => panic!("expected a protocol startup failure, got {other:?}"),
    }
    harness.shutdown();

    // A direct transport open still reports the missing device as an I/O error.
    let err = SerialPortTransport::open_plm(missing)
        .expect_err("a nonexistent serial device must not open");
    assert!(matches!(err, SdkError::Io(_)), "unexpected error: {err:?}");

    // The PLM line speed is fixed: 19200 8N1 with no flow control.
    let config = SerialPortConfig::new(missing);
    assert_eq!(config.baud_rate, DEFAULT_PLM_BAUD_RATE);
    assert!(config.validate().is_ok());
}

/// Every switch state still queued for `path`, oldest first.
async fn queued_switch_states(harness: &TestHarness, path: &str) -> Vec<serde_json::Value> {
    let mut states = Vec::new();
    while let Ok(fact) = harness
        .next_fact_matching(path, schemas::switch(), Duration::ZERO)
        .await
    {
        states.push(fact.payload["on"].clone());
    }
    states
}

/// The switch acknowledges an ON command, and right after it someone turns it off at the wall:
/// the modem passes on the acknowledgement and then the paddle broadcast. The paddle press is
/// the newer word; whichever task gets there first, the switch must end up published as off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_push_after_a_command_is_never_overwritten_by_its_confirmation() {
    const SWITCH_PATH: &str = "/insteon/switch/22.33.44";
    let (harness, _adapter, mock) = boot_standard_insteon_fixture().await;

    for round in 0..100 {
        harness.drain_events();
        mock.state.follow_ups.lock().push_back((
            SWITCH_ADDR,
            CMD_LIGHT_ON,
            encode_standard_rx(
                SWITCH_ADDR,
                InsteonAddress::new(0x00, 0x00, 0x01),
                0xC7,
                CMD_LIGHT_OFF,
                0x00,
            ),
        ));
        let response = harness
            .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
            .await
            .expect("the command is answered");
        assert_eq!(response.payload, json!({ "on": true }), "round {round}");

        // The paddle's OFF is published at some point; nothing older may follow it.
        let mut states = Vec::new();
        loop {
            let fact = harness
                .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(2))
                .await
                .unwrap_or_else(|_| {
                    panic!("round {round}: the paddle press was never published: {states:?}")
                });
            states.push(fact.payload["on"].clone());
            if fact.payload["on"] == json!(false) {
                break;
            }
        }
        states.extend(queued_switch_states(&harness, SWITCH_PATH).await);
        assert_eq!(
            states.last(),
            Some(&json!(false)),
            "round {round}: the switch was turned off at the wall, yet it was published as {states:?}"
        );
    }
}

#[tokio::test]
async fn startup_reads_the_remaining_fields_after_a_standard_temperature_ack() {
    let harness = TestHarness::new();
    let (transport, peer) = ByteChannel::pair(4096);
    let mut fixture = MockPlmState::standard_fixture();
    fixture.standard_status = true;
    fixture.aldb.retain(|record| record.address == THERMOSTAT_ADDR);
    let _mock = spawn_mock_2413s_plm(peer, fixture);
    let mut config = fast_test_config();
    config.poll_initial_status = true;
    let adapter = InsteonAdapter::build(transport, config).unwrap();
    harness.mount_app(adapter.app()).await.unwrap();
    let summary = adapter.wait_discovered().await.unwrap();
    let path = summary.devices[0].path.as_str();
    let humidity = harness.next_fact_matching(path, schemas::humidity(), Duration::from_secs(2))
        .await.unwrap();
    assert_eq!(humidity.payload["percent"], 48.0);
    let report = harness.next_fact_matching(path, schemas::thermostat(), Duration::from_secs(2))
        .await.unwrap();
    let state: ThermostatState = serde_json::from_value(report.payload).unwrap();
    assert_eq!(state.mode.as_deref(), Some("heat"));
    assert_eq!(state.target_celsius, Some(20.0));
    assert!(state.current_celsius.is_some());
    harness.shutdown();
}

struct TrackedTransport {
    inner: ByteChannel,
    dropped: Arc<AtomicBool>,
}

impl TrackedTransport {
    fn new(inner: ByteChannel) -> (Self, Arc<AtomicBool>) {
        let dropped = Arc::new(AtomicBool::new(false));
        (
            Self {
                inner,
                dropped: Arc::clone(&dropped),
            },
            dropped,
        )
    }
}

impl Drop for TrackedTransport {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl ByteTransport for TrackedTransport {
    async fn read(&self, buf: &mut [u8]) -> SdkResult<usize> {
        self.inner.read(buf).await
    }

    async fn write_all(&self, data: &[u8]) -> SdkResult<()> {
        self.inner.write_all(data).await
    }

    async fn flush(&self) -> SdkResult<()> {
        self.inner.flush().await
    }
}

async fn wait_health(harness: &TestHarness, expected: HealthStatus) -> HealthReport {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = harness
            .next_fact_matching("/insteon/connection", SchemaName::adapter_health(), remaining)
            .await
            .unwrap_or_else(|err| panic!("timed out waiting for health {expected:?}: {err}"));
        let report: HealthReport = serde_json::from_value(ev.payload).unwrap();
        if report.status == expected {
            return report;
        }
    }
}

async fn wait_availability(harness: &TestHarness, path: &str, expected: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let ev = harness
            .next_fact_matching(path, schemas::availability(), remaining)
            .await
            .unwrap_or_else(|err| {
                panic!("timed out waiting for {path} availability '{expected}': {err}")
            });
        if ev.payload["status"] == expected {
            return;
        }
    }
}

#[tokio::test]
async fn eof_disconnect_marks_down_drops_old_transport_retries_and_reconnects() {
    const SWITCH_PATH: &str = "/insteon/switch/22.33.44";
    let dir = std::env::temp_dir().join(format!(
        "wrath-insteon-e2e-reconnect-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let catalog_path = dir.join("insteon-catalog.json");

    let (chan1, peer1) = ByteChannel::pair(4096);
    let (chan2, peer2) = ByteChannel::pair(4096);
    let (tracked1, dropped1) = TrackedTransport::new(chan1);
    let (tracked2, _dropped2) = TrackedTransport::new(chan2);
    let mock1 = spawn_mock_2413s_plm(peer1, MockPlmState::standard_fixture());
    let mock2 = spawn_mock_2413s_plm(peer2, MockPlmState::standard_fixture());

    let allow_reconnect = Arc::new(AtomicBool::new(false));
    let failed_opens = Arc::new(AtomicUsize::new(0));
    let dropped_before_every_reopen = Arc::new(AtomicBool::new(true));
    // LOCK-JUSTIFICATION: synchronous opener Fn callback pops staged test transports.
    let first_slot = Arc::new(Mutex::new(Some(tracked1)));
    // LOCK-JUSTIFICATION: synchronous opener Fn callback pops the replacement test transport.
    let second_slot = Arc::new(Mutex::new(Some(tracked2)));
    // LOCK-JUSTIFICATION: synchronous opener Fn callback records retry timestamps for backoff check.
    let retry_times = Arc::new(Mutex::new(Vec::<Instant>::new()));

    let opener = {
        let first_slot = Arc::clone(&first_slot);
        let second_slot = Arc::clone(&second_slot);
        let dropped1 = Arc::clone(&dropped1);
        let allow_reconnect = Arc::clone(&allow_reconnect);
        let failed_opens = Arc::clone(&failed_opens);
        let dropped_before_every_reopen = Arc::clone(&dropped_before_every_reopen);
        let retry_times = Arc::clone(&retry_times);
        move || -> SdkResult<TrackedTransport> {
            if let Some(first) = first_slot.lock().take() {
                return Ok(first);
            }
            if !dropped1.load(Ordering::SeqCst) {
                dropped_before_every_reopen.store(false, Ordering::SeqCst);
            }
            retry_times.lock().push(Instant::now());
            if !allow_reconnect.load(Ordering::SeqCst) {
                failed_opens.fetch_add(1, Ordering::SeqCst);
                return Err(SdkError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "serial device unplugged",
                )));
            }
            second_slot.lock().take().ok_or_else(|| {
                SdkError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no more staged transports",
                ))
            })
        }
    };

    let mut config = fast_test_config();
    config.catalog_path = Some(catalog_path);
    config.keepalive_interval = None;
    config.reconnect_min_delay = Duration::from_millis(30);
    config.reconnect_max_delay = Duration::from_millis(120);

    let harness = TestHarness::new();
    let adapter = InsteonAdapter::build_with_opener(opener, config).unwrap();
    harness.mount_app(adapter.app()).await.unwrap();
    let summary = tokio::time::timeout(Duration::from_secs(3), adapter.wait_discovered())
        .await
        .unwrap()
        .unwrap();
    let device_paths: Vec<String> = summary.devices.iter().map(|d| d.path.clone()).collect();
    assert_eq!(device_paths.len(), 4);
    wait_health(&harness, HealthStatus::Running).await;

    // Advance LastWord / router positions before disconnecting.
    let resp = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(resp.payload, json!({ "on": true }));
    mock1
        .send_raw(encode_standard_rx(
            SWITCH_ADDR,
            InsteonAddress::new(0, 0, 1),
            0xC7,
            CMD_LIGHT_OFF,
            0x00,
        ))
        .await;
    loop {
        let ev = harness
            .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(2))
            .await
            .unwrap();
        if ev.payload["on"] == false {
            break;
        }
    }
    harness.drain_events();

    // Simulate USB disconnect (EOF on the serial stream).
    drop(mock1);

    wait_health(&harness, HealthStatus::Disconnected).await;
    for path in &device_paths {
        wait_availability(&harness, path, "down").await;
    }
    assert!(
        dropped1.load(Ordering::SeqCst),
        "old serial transport must be dropped when transitioning to disconnected"
    );

    // Commands must fail fast with `disconnected` while the session is cleared.
    let err_resp = tokio::time::timeout(
        Duration::from_secs(1),
        harness.request(SWITCH_PATH, schemas::switch(), json!({ "on": true })),
    )
    .await
    .expect("command while disconnected must fail fast")
    .unwrap();
    assert_eq!(err_resp.schema, schemas::adapter_error());
    let err_payload: AdapterErrorPayload = serde_json::from_value(err_resp.payload).unwrap();
    assert_eq!(err_payload.code, "disconnected");
    assert!(matches!(
        adapter.refresh_device_status(SWITCH_ADDR).await,
        Err(SdkError::Disconnected(_))
    ));

    // Wait for at least two failed reopen attempts and verify backoff occurred.
    tokio::time::timeout(Duration::from_secs(3), async {
        while failed_opens.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("adapter should retry reopening with backoff");
    assert!(
        dropped_before_every_reopen.load(Ordering::SeqCst),
        "old transport must be dropped before the first reopen attempt"
    );
    {
        let times = retry_times.lock();
        assert!(times.len() >= 2);
        // Second retry waits 2 * min_delay (60ms); allow small timer slack.
        assert!(
            times[1].duration_since(times[0]) >= Duration::from_millis(45),
            "expected exponential backoff between retries, got {:?}",
            times[1].duration_since(times[0])
        );
    }
    // Failed reopen retries must not re-emit `down`.
    assert!(harness
        .next_fact_matching(SWITCH_PATH, schemas::availability(), Duration::ZERO)
        .await
        .is_err());

    // Replug the PLM: cached-catalog reconnect must restore health and availability.
    allow_reconnect.store(true, Ordering::SeqCst);
    wait_health(&harness, HealthStatus::Running).await;
    for path in &device_paths {
        wait_availability(&harness, path, "up").await;
    }

    // Commands and unsolicited frames work again (positions stayed monotonic for LastWord).
    let resp = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(resp.payload, json!({ "on": true }));
    let on_ev = harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(on_ev.payload["on"], true);

    mock2
        .send_raw(encode_standard_rx(
            SWITCH_ADDR,
            InsteonAddress::new(0, 0, 1),
            0xC7,
            CMD_LIGHT_OFF,
            0x00,
        ))
        .await;
    let off_ev = harness
        .next_fact_matching(SWITCH_PATH, schemas::switch(), Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(off_ev.payload["on"], false);

    harness.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn silent_plm_triggers_keepalive_disconnect_and_reconnects() {
    const SWITCH_PATH: &str = "/insteon/switch/22.33.44";
    let (chan1, peer1) = ByteChannel::pair(4096);
    let (chan2, peer2) = ByteChannel::pair(4096);
    let (tracked1, dropped1) = TrackedTransport::new(chan1);
    let (tracked2, _dropped2) = TrackedTransport::new(chan2);
    let mock1 = spawn_mock_2413s_plm(peer1, MockPlmState::standard_fixture());
    let _mock2 = spawn_mock_2413s_plm(peer2, MockPlmState::standard_fixture());

    let dropped_before_reopen = Arc::new(AtomicBool::new(false));
    // LOCK-JUSTIFICATION: synchronous opener Fn callback pops staged test transports.
    let queue = Arc::new(Mutex::new(VecDeque::from([tracked1, tracked2])));
    let opener = {
        let queue = Arc::clone(&queue);
        let dropped1 = Arc::clone(&dropped1);
        let dropped_before_reopen = Arc::clone(&dropped_before_reopen);
        move || -> SdkResult<TrackedTransport> {
            let mut guard = queue.lock();
            if guard.len() == 1 {
                dropped_before_reopen.store(dropped1.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            guard.pop_front().ok_or_else(|| {
                SdkError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no more staged transports",
                ))
            })
        }
    };

    let mut config = fast_test_config();
    config.session.serial = SerialFrameConfig::default().with_timeout_and_retries(
        Duration::from_millis(50),
        0,
        Duration::ZERO,
    );
    config.keepalive_interval = Some(Duration::from_millis(40));
    config.keepalive_failures = 2;
    config.reconnect_min_delay = Duration::from_millis(20);
    config.reconnect_max_delay = Duration::from_millis(40);

    let harness = TestHarness::new();
    let adapter = InsteonAdapter::build_with_opener(opener, config).unwrap();
    harness.mount_app(adapter.app()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), adapter.wait_discovered())
        .await
        .unwrap()
        .unwrap();
    wait_health(&harness, HealthStatus::Running).await;
    harness.drain_events();

    // Keep the channel open, but stop answering 0x60 keepalive probes.
    mock1.clear_recorded_tx();
    mock1.state.silent.store(true, Ordering::SeqCst);

    wait_health(&harness, HealthStatus::Disconnected).await;
    wait_availability(&harness, SWITCH_PATH, "down").await;

    let probes = mock1
        .recorded_tx()
        .into_iter()
        .filter(|frame| frame.as_slice() == [STX, PLM_CMD_GET_IM_INFO])
        .count();
    assert!(
        probes >= 2,
        "expected at least 2 missed keepalive probes before disconnect, saw {probes}"
    );

    wait_health(&harness, HealthStatus::Running).await;
    wait_availability(&harness, SWITCH_PATH, "up").await;
    assert!(
        dropped_before_reopen.load(Ordering::SeqCst),
        "hung transport must be dropped before reopening"
    );

    let resp = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(resp.payload, json!({ "on": true }));

    drop(mock1);
    harness.shutdown();
}

#[tokio::test]
async fn shutdown_during_reconnect_backoff_exits_promptly() {
    let (chan, peer) = ByteChannel::pair(4096);
    let mock = spawn_mock_2413s_plm(peer, MockPlmState::standard_fixture());
    let opens = Arc::new(AtomicUsize::new(0));
    // LOCK-JUSTIFICATION: synchronous opener Fn callback hands out the initial test transport once.
    let slot = Arc::new(Mutex::new(Some(chan)));
    let opener = {
        let opens = Arc::clone(&opens);
        let slot = Arc::clone(&slot);
        move || -> SdkResult<ByteChannel> {
            opens.fetch_add(1, Ordering::SeqCst);
            slot.lock().take().ok_or_else(|| {
                SdkError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "unplugged",
                ))
            })
        }
    };

    let mut config = fast_test_config();
    config.keepalive_interval = None;
    config.reconnect_min_delay = Duration::from_secs(60);
    config.reconnect_max_delay = Duration::from_secs(60);

    let harness = TestHarness::new();
    let adapter = InsteonAdapter::build_with_opener(opener, config).unwrap();
    let app = adapter.app();
    harness.mount_app(Arc::clone(&app)).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), adapter.wait_discovered())
        .await
        .unwrap()
        .unwrap();
    wait_health(&harness, HealthStatus::Running).await;
    harness.drain_events();

    drop(mock);
    wait_health(&harness, HealthStatus::Disconnected).await;

    let started = Instant::now();
    harness.shutdown();
    tokio::time::timeout(Duration::from_secs(2), async {
        while app.wait_ready().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("adapter must stop promptly during reconnect backoff");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(opens.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn one_shot_build_disconnect_marks_down_and_clears_session() {
    let (chan, peer) = ByteChannel::pair(4096);
    let (tracked, dropped) = TrackedTransport::new(chan);
    let mock = spawn_mock_2413s_plm(peer, MockPlmState::standard_fixture());

    let mut config = fast_test_config();
    config.keepalive_interval = None;

    let harness = TestHarness::new();
    let adapter = InsteonAdapter::build(tracked, config).unwrap();
    harness.mount_app(adapter.app()).await.unwrap();
    let summary = tokio::time::timeout(Duration::from_secs(3), adapter.wait_discovered())
        .await
        .unwrap()
        .unwrap();
    wait_health(&harness, HealthStatus::Running).await;
    harness.drain_events();

    drop(mock);

    wait_health(&harness, HealthStatus::Disconnected).await;
    for device in &summary.devices {
        wait_availability(&harness, &device.path, "down").await;
    }
    assert!(dropped.load(Ordering::SeqCst));
    assert!(matches!(
        adapter.refresh_device_status(SWITCH_ADDR).await,
        Err(SdkError::Disconnected(_))
    ));

    harness.shutdown();
}

#[tokio::test]
async fn silent_plm_reconnects_even_under_rapid_failing_commands() {
    const SWITCH_PATH: &str = "/insteon/switch/22.33.44";
    let (chan1, peer1) = ByteChannel::pair(4096);
    let (chan2, peer2) = ByteChannel::pair(4096);
    let (tracked1, dropped1) = TrackedTransport::new(chan1);
    let (tracked2, _dropped2) = TrackedTransport::new(chan2);
    let mock1 = spawn_mock_2413s_plm(peer1, MockPlmState::standard_fixture());
    let _mock2 = spawn_mock_2413s_plm(peer2, MockPlmState::standard_fixture());

    let dropped_before_reopen = Arc::new(AtomicBool::new(false));
    // LOCK-JUSTIFICATION: synchronous opener Fn callback pops staged test transports.
    let queue = Arc::new(Mutex::new(VecDeque::from([tracked1, tracked2])));
    let opener = {
        let queue = Arc::clone(&queue);
        let dropped1 = Arc::clone(&dropped1);
        let dropped_before_reopen = Arc::clone(&dropped_before_reopen);
        move || -> SdkResult<TrackedTransport> {
            let mut guard = queue.lock();
            if guard.len() == 1 {
                dropped_before_reopen.store(dropped1.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            guard.pop_front().ok_or_else(|| {
                SdkError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no more staged transports",
                ))
            })
        }
    };

    let mut config = fast_test_config();
    config.session.serial = SerialFrameConfig::default().with_timeout_and_retries(
        Duration::from_millis(25),
        0,
        Duration::ZERO,
    );
    config.keepalive_interval = Some(Duration::from_millis(80));
    config.keepalive_failures = 2;
    config.reconnect_min_delay = Duration::from_millis(20);
    config.reconnect_max_delay = Duration::from_millis(40);

    let harness = TestHarness::new();
    let adapter = Arc::new(InsteonAdapter::build_with_opener(opener, config).unwrap());
    harness.mount_app(adapter.app()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), adapter.wait_discovered())
        .await
        .unwrap()
        .unwrap();
    wait_health(&harness, HealthStatus::Running).await;
    harness.drain_events();

    mock1.clear_recorded_tx();
    mock1.state.silent.store(true, Ordering::SeqCst);

    // Send unanswered commands faster than `keepalive_interval` (~30ms < 80ms).
    let stop_spam = Arc::new(AtomicBool::new(false));
    let failed_cmds = Arc::new(AtomicUsize::new(0));
    let spam_task = {
        let adapter = Arc::clone(&adapter);
        let stop_spam = Arc::clone(&stop_spam);
        let failed_cmds = Arc::clone(&failed_cmds);
        tokio::spawn(async move {
            while !stop_spam.load(Ordering::SeqCst) {
                if adapter.refresh_device_status(SWITCH_ADDR).await.is_err() {
                    failed_cmds.fetch_add(1, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };

    wait_health(&harness, HealthStatus::Disconnected).await;
    stop_spam.store(true, Ordering::SeqCst);
    let _ = spam_task.await;
    assert!(
        failed_cmds.load(Ordering::SeqCst) >= 2,
        "expected repeated failing commands while PLM was hung"
    );
    wait_availability(&harness, SWITCH_PATH, "down").await;

    wait_health(&harness, HealthStatus::Running).await;
    wait_availability(&harness, SWITCH_PATH, "up").await;
    assert!(
        dropped_before_reopen.load(Ordering::SeqCst),
        "hung transport must be dropped before reopening"
    );

    let resp = harness
        .request(SWITCH_PATH, schemas::switch(), json!({ "on": true }))
        .await
        .unwrap();
    assert_eq!(resp.payload, json!({ "on": true }));

    drop(mock1);
    harness.shutdown();
}

#[tokio::test]
async fn cached_reconnect_retries_aldb_timeout_and_keeps_absent_link_down() {
    const SWITCH_PATH: &str = "/insteon/switch/22.33.44";
    let dir = std::env::temp_dir().join(format!(
        "wrath-insteon-e2e-aldb-retry-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let catalog_path = dir.join("insteon-catalog.json");

    let (chan1, peer1) = ByteChannel::pair(4096);
    let (chan2, peer2) = ByteChannel::pair(4096);
    let mock1 = spawn_mock_2413s_plm(peer1, MockPlmState::standard_fixture());

    let mut fixture2 = MockPlmState::standard_fixture();
    fixture2.aldb.retain(|rec| rec.address != SWITCH_ADDR);
    fixture2.drop_first_aldb_record.store(true, Ordering::SeqCst);
    let mock2 = spawn_mock_2413s_plm(peer2, fixture2);

    // LOCK-JUSTIFICATION: synchronous opener Fn callback pops staged test transports.
    let queue = Arc::new(Mutex::new(VecDeque::from([chan1, chan2])));
    let opener = move || -> SdkResult<ByteChannel> {
        queue.lock().pop_front().ok_or_else(|| {
            SdkError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no more staged transports",
            ))
        })
    };

    let mut config = fast_test_config();
    config.catalog_path = Some(catalog_path);
    config.session.aldb_record_timeout = Duration::from_millis(50);
    config.keepalive_interval = None;
    config.reconnect_min_delay = Duration::from_millis(20);
    config.reconnect_max_delay = Duration::from_millis(40);

    let harness = TestHarness::new();
    let adapter = InsteonAdapter::build_with_opener(opener, config).unwrap();
    harness.mount_app(adapter.app()).await.unwrap();
    let summary = tokio::time::timeout(Duration::from_secs(3), adapter.wait_discovered())
        .await
        .unwrap()
        .unwrap();
    let device_paths: Vec<String> = summary.devices.iter().map(|d| d.path.clone()).collect();
    assert_eq!(device_paths.len(), 4);
    wait_health(&harness, HealthStatus::Running).await;
    harness.drain_events();

    drop(mock1);
    wait_health(&harness, HealthStatus::Disconnected).await;
    for path in &device_paths {
        wait_availability(&harness, path, "down").await;
    }

    // Reconnect succeeds via catalog, first ALDB walk times out, and the retry restores found
    // links to `up` while keeping the removed link `down`.
    wait_health(&harness, HealthStatus::Running).await;
    for path in &device_paths {
        if path != SWITCH_PATH {
            wait_availability(&harness, path, "up").await;
        }
    }
    wait_availability(&harness, SWITCH_PATH, "down").await;
    assert!(
        harness
            .next_fact_matching(SWITCH_PATH, schemas::availability(), Duration::ZERO)
            .await
            .is_err(),
        "absent link must not be resurrected to up"
    );

    let walks = mock2
        .recorded_tx()
        .into_iter()
        .filter(|frame| frame.as_slice() == [STX, PLM_CMD_GET_FIRST_ALL_LINK_RECORD])
        .count();
    assert!(walks >= 2, "expected ALDB walk retry after timeout, saw {walks}");

    harness.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
