//! `wrath plugins` end to end: the real binary on the nine example plugins and on broken
//! copies of them. Offline: no hub, no network.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

const EXAMPLES: [&str; 10] = [
    "wiz",
    "shelly",
    "govee-cloud",
    "kasa",
    "nuki",
    "yeelight",
    "somfy-tahoma",
    "ecobee",
    "came-connect",
    "ring",
];

fn example(id: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/plugins")
        .join(id)
}

fn wrath(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wrath"))
        .args(args)
        .env_remove("WRATH_CONFIG")
        .output()
        .expect("spawn wrath")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// A copy of an example plugin, with `edit` applied to one of its files.
fn copy(id: &str, into: &Path, edit: Option<(&str, &str, &str)>) -> PathBuf {
    let dir = into.join(id);
    fs::create_dir_all(dir.join("tests")).unwrap();
    for file in ["plugin.toml", "codec.js", "tests/replies.toml"] {
        fs::copy(example(id).join(file), dir.join(file)).unwrap();
    }
    if let Some((file, from, to)) = edit {
        let path = dir.join(file);
        let body = fs::read_to_string(&path).unwrap();
        assert!(body.contains(from), "{file} of {id} has {from:?}");
        fs::write(&path, body.replacen(from, to, 1)).unwrap();
    }
    dir
}

fn s(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn every_example_passes_test_with_its_capabilities_lint_and_replay() {
    for id in EXAMPLES {
        let dir = example(id);
        let output = wrath(&["plugins", "test", s(&dir)]);
        let printed = text(&output);
        assert!(output.status.success(), "{id}: {printed}");
        assert!(
            printed.contains("Capabilities, derived from plugin.toml:"),
            "{id}: {printed}"
        );
        assert!(
            printed.contains("Lint: the codec fits its profiles."),
            "{id}: {printed}"
        );
        assert!(
            printed.contains(
                "Replayed tests/replies.toml with a test clock at 1700000000000 and seed 42:"
            ),
            "{id}: {printed}"
        );
        assert!(
            printed.contains("Each device is read every"),
            "{id}: {printed}"
        );
        if id == "yeelight" {
            assert!(
                printed.contains("TCP port 55443"),
                "yeelight should report TCP port 55443: {printed}"
            );
        }

        let output = wrath(&["--json", "plugins", "test", s(&dir)]);
        assert!(output.status.success(), "{id}: {}", text(&output));
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(document["id"], Value::from(id));
        assert!(document["lint"].as_array().unwrap().is_empty());
        assert!(document["replay"]["failures"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(
            document["replay"]["passed"].as_u64().unwrap() >= 5,
            "{id}: {document}"
        );
        assert!(!document["capabilities"].as_array().unwrap().is_empty());
        if id == "yeelight" {
            let reaches = document["reaches"].as_str().unwrap_or_default();
            assert!(
                reaches.contains("TCP port 55443"),
                "yeelight json reaches should report TCP port 55443: {document}"
            );
        }
    }
}

#[test]
fn the_same_files_replay_to_the_same_output_every_time() {
    let first = wrath(&["--json", "plugins", "test", s(&example("govee-cloud"))]);
    let second = wrath(&["--json", "plugins", "test", s(&example("govee-cloud"))]);
    assert_eq!(first.stdout, second.stdout);
}

#[test]
fn a_failing_fixture_names_the_case_and_the_difference() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = copy(
        "wiz",
        tmp.path(),
        Some((
            "tests/replies.toml",
            "\"dimming\":10}}'",
            "\"dimming\":11}}'",
        )),
    );
    let output = wrath(&["plugins", "test", s(&dir)]);
    let printed = text(&output);
    assert_eq!(output.status.code(), Some(1), "{printed}");
    assert!(printed.contains("[[command]] 2 (color brightness@1): sent '{\"method\":\"setPilot\",\"params\":{\"state\":true,\"dimming\":10}}', expected"), "{printed}");
}

#[test]
fn a_profile_identify_invents_fails_test() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = copy(
        "wiz",
        tmp.path(),
        Some(("codec.js", "return \"plug\";", "return \"socket\";")),
    );
    let output = wrath(&["plugins", "test", s(&dir)]);
    let printed = text(&output);
    assert_eq!(output.status.code(), Some(1), "{printed}");
    assert!(
        printed.contains(
            "identify gave profile 'socket', which plugin.toml does not declare in [profiles]"
        ),
        "{printed}"
    );
}

#[test]
fn a_missing_encode_arm_fails_test() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = copy(
        "shelly",
        tmp.path(),
        Some((
            "codec.js",
            "if (cmd.trait === \"switch\")",
            "if (cmd.trait === \"swtich\")",
        )),
    );
    let output = wrath(&["plugins", "test", s(&dir)]);
    let printed = text(&output);
    assert_eq!(output.status.code(), Some(1), "{printed}");
    assert!(
        printed.contains("profile 'relay' takes switch@1, but encodeCommand gives null for it"),
        "{printed}"
    );
}

#[test]
fn install_refuses_what_the_hub_would_refuse_in_the_same_words() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let cases: Vec<(PathBuf, &str)> = vec![
        (
            copy(
                "nuki",
                &tmp.path().join("a"),
                Some((
                    "plugin.toml",
                    "id = \"nuki\"",
                    "id = \"nuki\"\nversion = \"1.0.0\"",
                )),
            ),
            "plugin.toml: remove version from plugin.toml",
        ),
        (
            copy(
                "nuki",
                &tmp.path().join("b"),
                Some(("plugin.toml", "cleartext = true\n", "")),
            ),
            "crosses the LAN unencrypted",
        ),
        (
            copy(
                "kasa",
                &tmp.path().join("c"),
                Some((
                    "codec.js",
                    "function probe() { return encrypt(SYSINFO); }",
                    "",
                )),
            ),
            "Give [discovery] probe in plugin.toml, or function probe() in codec.js",
        ),
        (
            copy(
                "wiz",
                &tmp.path().join("d"),
                Some((
                    "codec.js",
                    "function identify(reply) {",
                    "function identify(reply) { return [;",
                )),
            ),
            "codec.js does not compile at line 16",
        ),
        (
            copy(
                "wiz",
                &tmp.path().join("e"),
                Some(("plugin.toml", "id = \"wiz\"", "id = \"discovery\"")),
            ),
            "'discovery' is a part of the hub",
        ),
    ];
    for (dir, words) in cases {
        let tested = wrath(&["plugins", "test", s(&dir)]);
        let installed = wrath(&["plugins", "install", s(&dir), "--data-dir", s(&data)]);
        assert_eq!(installed.status.code(), Some(1), "{}", text(&installed));
        assert!(
            text(&installed).contains(words),
            "{words:?} in {}",
            text(&installed)
        );
        if words != "'discovery' is a part of the hub" {
            assert!(
                text(&tested).contains(words),
                "test says it too: {}",
                text(&tested)
            );
        }
    }
    #[cfg(unix)]
    {
        let dir = copy("wiz", &tmp.path().join("f"), None);
        fs::remove_file(dir.join("codec.js")).unwrap();
        std::os::unix::fs::symlink(example("wiz").join("codec.js"), dir.join("codec.js")).unwrap();
        let installed = wrath(&["plugins", "install", s(&dir), "--data-dir", s(&data)]);
        assert!(
            text(&installed).contains("codec.js is a symbolic link"),
            "{}",
            text(&installed)
        );
        assert_eq!(installed.status.code(), Some(1));

        // A symlinked intermediate directory (`tests -> /outside/dir`) is refused by both test and install.
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::copy(
            example("wiz").join("tests/replies.toml"),
            outside.join("replies.toml"),
        )
        .unwrap();
        let dir = copy("wiz", &tmp.path().join("g"), None);
        fs::remove_dir_all(dir.join("tests")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("tests")).unwrap();
        let tested = wrath(&["plugins", "test", s(&dir)]);
        assert_eq!(tested.status.code(), Some(1), "{}", text(&tested));
        assert!(
            text(&tested).contains("tests/replies.toml is a symbolic link"),
            "{}",
            text(&tested)
        );
        let installed = wrath(&["plugins", "install", s(&dir), "--data-dir", s(&data)]);
        assert_eq!(installed.status.code(), Some(1), "{}", text(&installed));
        assert!(
            text(&installed).contains("tests/replies.toml is a symbolic link"),
            "{}",
            text(&installed)
        );
    }
    assert!(
        !data.join("plugins/nuki").exists() && !data.join("plugins/wiz").exists(),
        "nothing was installed"
    );
}

#[test]
fn install_list_and_remove_a_plugin_and_ask_before_it_reaches_more() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let output = wrath(&[
        "plugins",
        "install",
        s(&example("nuki")),
        "--data-dir",
        s(&data),
    ]);
    assert!(output.status.success(), "{}", text(&output));
    assert!(text(&output).contains("Installed Nuki (nuki)"));
    for file in ["plugin.toml", "codec.js", "tests/replies.toml"] {
        assert_eq!(
            fs::read(data.join("plugins/nuki").join(file)).unwrap(),
            fs::read(example("nuki").join(file)).unwrap()
        );
    }
    let leftovers: Vec<String> = fs::read_dir(data.join("plugins"))
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(
        leftovers,
        vec!["nuki".to_string()],
        "nothing half-made is left beside it"
    );

    let listed = wrath(&["--json", "plugins", "list", "--data-dir", s(&data)]);
    let document: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(document["plugins"][0]["id"], Value::from("nuki"));
    assert_eq!(document["plugins"][0]["problem"], Value::Null);

    // An update that narrows what it reaches goes in; one that widens it waits for --yes.
    let narrow = copy(
        "nuki",
        &tmp.path().join("narrow"),
        Some((
            "plugin.toml",
            "port = 8080\n",
            "port = 8080\ncidrs = [\"192.168.1.0/24\"]\n",
        )),
    );
    let output = wrath(&["plugins", "install", s(&narrow), "--data-dir", s(&data)]);
    assert!(output.status.success(), "{}", text(&output));
    let output = wrath(&[
        "plugins",
        "install",
        s(&example("nuki")),
        "--data-dir",
        s(&data),
    ]);
    assert_eq!(output.status.code(), Some(2), "{}", text(&output));
    assert!(text(&output).contains("Run it again with --yes"));
    assert!(
        fs::read_to_string(data.join("plugins/nuki/plugin.toml"))
            .unwrap()
            .contains("192.168.1.0/24"),
        "unchanged without --yes"
    );
    let output = wrath(&[
        "plugins",
        "install",
        s(&example("nuki")),
        "--data-dir",
        s(&data),
        "--yes",
    ]);
    assert!(output.status.success(), "{}", text(&output));
    assert!(text(&output).contains("Updated Nuki (nuki)"));

    // Still added on the hub: removed from the app first.
    fs::create_dir_all(data.join("plugin-settings")).unwrap();
    fs::write(data.join("plugin-settings/nuki.json"), "{\"enabled\":true}").unwrap();
    let output = wrath(&["plugins", "remove", "nuki", "--data-dir", s(&data)]);
    assert_eq!(output.status.code(), Some(1));
    assert!(text(&output).contains("wrath integrations remove nuki"));
    fs::remove_file(data.join("plugin-settings/nuki.json")).unwrap();
    let output = wrath(&["plugins", "remove", "nuki", "--data-dir", s(&data)]);
    assert!(output.status.success(), "{}", text(&output));
    assert!(!data.join("plugins/nuki").exists());
    let output = wrath(&["plugins", "remove", "../etc", "--data-dir", s(&data)]);
    assert_eq!(output.status.code(), Some(2), "a path is never an id");
    let output = wrath(&["plugins", "remove", "nuki", "--data-dir", s(&data)]);
    assert_eq!(output.status.code(), Some(5));
}

#[test]
fn test_and_list_refuse_reserved_and_builtin_hub_ids_matching_install() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    fs::create_dir_all(data.join("plugins")).unwrap();

    for (bad_id, expected_phrase) in [
        ("system", "'system' is a name the hub keeps for itself"),
        ("discovery", "'discovery' is a part of the hub"),
    ] {
        let replacement = format!("id = \"{bad_id}\"");
        let staged = copy(
            "kasa",
            &tmp.path().join(format!("stage-{bad_id}")),
            Some(("plugin.toml", "id = \"kasa\"", &replacement)),
        );
        let dir = data.join("plugins").join(bad_id);
        fs::rename(&staged, &dir).unwrap();
        let out = wrath(&["plugins", "test", s(&dir)]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "wrath plugins test must refuse {bad_id}: {}",
            text(&out)
        );
        assert!(
            text(&out).contains(expected_phrase),
            "test output for {bad_id}: {}",
            text(&out)
        );
    }

    let listed = wrath(&["plugins", "list", "--data-dir", s(&data)]);
    assert!(listed.status.success(), "{}", text(&listed));
    let words = text(&listed);
    assert!(
        words.contains("system  not loaded: 'system' is a name the hub keeps for itself"),
        "{words}"
    );
    assert!(
        words.contains("discovery  not loaded: 'discovery' is a part of the hub"),
        "{words}"
    );

    let listed_json = wrath(&["--json", "plugins", "list", "--data-dir", s(&data)]);
    assert!(listed_json.status.success(), "{}", text(&listed_json));
    let doc: Value = serde_json::from_slice(&listed_json.stdout).unwrap();
    let plugins = doc["plugins"].as_array().unwrap();
    assert_eq!(plugins.len(), 2, "{doc}");
    for row in plugins {
        assert!(
            row["problem"].as_str().is_some_and(|p| !p.is_empty()),
            "problem must be reported in --json list: {row}"
        );
    }
}

#[test]
fn question_mark_in_plugin_error_never_gets_a_trailing_dot() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = copy(
        "wiz",
        &tmp.path().join("colour"),
        Some(("plugin.toml", "\"color\"", "\"colour\"")),
    );
    let out = wrath(&["plugins", "test", s(&dir)]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("did you mean 'color'?"), "{err}");
    assert!(!err.contains("?."), "must not double punctuation: {err}");
}

#[test]
fn tcp_plugin_test_reports_tcp_port_not_http() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("tcp-strip");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.toml"),
        r#"
id = "tcp-strip"
name = "TCP Strip"
category = "lights"
summary = "Newline JSON-over-TCP strip"

[tcp]
port = 18919
framing = "newline"

[discovery]
probe = '{"id":0,"method":"identify"}'
targets = "strips"

[poll]
every_secs = 30

[profiles]
bulb = ["switch"]
"#,
    )
    .unwrap();
    fs::write(
        dir.join("codec.js"),
        r#"
function identify(reply) {
  const m = reply.json();
  return [{ id: m.id, profile: "bulb", name: m.name }];
}
function poll(dev) {
  return { id: 1, method: "get_state" };
}
function decodeState(dev, reply) {
  const m = reply.json();
  return { switch: { on: !!m.on } };
}
function encodeCommand(dev, cmd) {
  if (cmd.trait === "switch") {
    return { id: 2, method: "set_power", params: { on: !!cmd.payload.on } };
  }
  return null;
}
"#,
    )
    .unwrap();

    let out = wrath(&["plugins", "test", s(&dir)]);
    let printed = text(&out);
    assert!(out.status.success(), "{printed}");
    assert!(
        printed.contains("Reaches TCP port 18919 on your own network"),
        "expected TCP port wording, got: {printed}"
    );
    assert!(
        !printed.contains("HTTP port"),
        "must not describe a [tcp] plugin as HTTP port: {printed}"
    );

    let out_json = wrath(&["--json", "plugins", "test", s(&dir)]);
    assert!(out_json.status.success(), "{}", text(&out_json));
    let doc: Value = serde_json::from_slice(&out_json.stdout).unwrap();
    let reaches = doc["reaches"].as_str().unwrap_or_default();
    assert!(reaches.contains("TCP port 18919"), "{doc}");
    assert!(!reaches.contains("HTTP port"), "{doc}");
}

#[test]
fn list_reports_added_plugin_whose_folder_is_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");

    // Install nuki normally, and leave saved settings for wiz whose plugins/wiz folder is missing.
    let installed = wrath(&[
        "plugins",
        "install",
        s(&example("nuki")),
        "--data-dir",
        s(&data),
    ]);
    assert!(installed.status.success(), "{}", text(&installed));
    fs::create_dir_all(data.join("plugin-settings")).unwrap();
    fs::write(
        data.join("plugin-settings/wiz.json"),
        r#"{"enabled":true,"values":{},"secrets":[]}"#,
    )
    .unwrap();

    let listed = wrath(&["plugins", "list", "--data-dir", s(&data)]);
    assert!(listed.status.success(), "{}", text(&listed));
    let words = text(&listed);
    assert!(
        words.contains("wiz  not loaded: Added, but its plugin folder is missing: install wiz again."),
        "expected missing-folder problem line for wiz, got: {words}"
    );
    assert!(words.contains("nuki  Nuki"), "{words}");

    let listed_json = wrath(&["--json", "plugins", "list", "--data-dir", s(&data)]);
    assert!(listed_json.status.success(), "{}", text(&listed_json));
    let doc: Value = serde_json::from_slice(&listed_json.stdout).unwrap();
    let plugins = doc["plugins"].as_array().unwrap();
    let wiz = plugins
        .iter()
        .find(|row| row["id"] == "wiz")
        .expect("wiz row present in --json list");
    assert_eq!(wiz["added"], Value::from(true), "{wiz}");
    assert_eq!(
        wiz["problem"],
        Value::from("added, but its plugin folder is missing: install wiz again"),
        "{wiz}"
    );

    // Also works when the plugins/ directory itself is absent and only plugin-settings/wiz.json exists.
    let data2 = tmp.path().join("data-only-settings");
    fs::create_dir_all(data2.join("plugin-settings")).unwrap();
    fs::write(
        data2.join("plugin-settings/wiz.json"),
        r#"{"enabled":true,"values":{},"secrets":[]}"#,
    )
    .unwrap();
    let listed2 = wrath(&["plugins", "list", "--data-dir", s(&data2)]);
    assert!(listed2.status.success(), "{}", text(&listed2));
    let words2 = text(&listed2);
    assert!(
        words2.contains("wiz  not loaded: Added, but its plugin folder is missing: install wiz again."),
        "expected missing-folder line even without plugins/ dir, got: {words2}"
    );
}


/// The single-file example in docs/plugins.md, written to `<into>/<id>/index.js`.
fn script_plugin(into: &Path, id: &str) -> PathBuf {
    let doc = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("docs/plugins.md"),
    )
    .unwrap();
    let example = doc
        .split("```js\n")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .expect("a js example in docs/plugins.md")
        .replacen("id: \"p1-meter\"", &format!("id: \"{id}\""), 1);
    let dir = into.join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("index.js"), example).unwrap();
    dir
}

#[test]
fn a_single_file_index_js_plugin_tests_installs_and_lists() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let dir = script_plugin(&tmp.path().join("src"), "p1-meter");

    let tested = wrath(&["plugins", "test", s(&dir)]);
    assert!(tested.status.success(), "{}", text(&tested));
    let words = text(&tested);
    assert!(words.contains("Capabilities, derived from index.js:"), "{words}");
    assert!(words.contains("receive only"), "{words}");
    assert!(words.contains("compiled; no frames executed"), "{words}");
    assert!(words.contains("MQTT subscribe (read-only, field 'topic')"), "{words}");
    let tested = wrath(&["--json", "plugins", "test", s(&dir)]);
    assert!(tested.status.success(), "{}", text(&tested));
    let doc: Value = serde_json::from_slice(&tested.stdout).unwrap();
    assert_eq!(doc["format"], "index.js");
    assert_eq!(doc["mqtt_topic_field"], "topic");
    assert_eq!(doc["connection"], "local");
    assert_eq!(doc["compiled"], true);
    assert_eq!(doc["executed"], false);

    let installed = wrath(&["plugins", "install", s(&dir), "--data-dir", s(&data)]);
    assert!(installed.status.success(), "{}", text(&installed));
    let target = data.join("plugins/p1-meter");
    assert!(target.join("index.js").is_file());
    assert!(!target.join("plugin.toml").exists() && !target.join("codec.js").exists());
    // The same plugin again reaches nothing new, so it updates without --yes.
    let again = wrath(&["plugins", "install", s(&dir), "--data-dir", s(&data)]);
    assert!(again.status.success(), "{}", text(&again));
    // Moving the topic to another setting is a change the owner must see and accept.
    let source = fs::read_to_string(dir.join("index.js")).unwrap();
    fs::write(
        dir.join("index.js"),
        source
            .replacen("topicField: \"topic\"", "topicField: \"meter_topic\"", 1)
            .replacen("key: \"topic\"", "key: \"meter_topic\"", 1),
    )
    .unwrap();
    let moved = wrath(&["plugins", "install", s(&dir), "--data-dir", s(&data)]);
    assert!(!moved.status.success(), "{}", text(&moved));
    assert!(
        text(&moved).contains("MQTT subscribe (read-only, field 'meter_topic')"),
        "{}",
        text(&moved)
    );
    let moved = wrath(&["plugins", "install", s(&dir), "--data-dir", s(&data), "--yes"]);
    assert!(moved.status.success(), "{}", text(&moved));

    // A legacy plugin is listed beside it.
    let legacy = wrath(&[
        "plugins",
        "install",
        s(&example("nuki")),
        "--data-dir",
        s(&data),
    ]);
    assert!(legacy.status.success(), "{}", text(&legacy));
    let listed = wrath(&["--json", "plugins", "list", "--data-dir", s(&data)]);
    assert!(listed.status.success(), "{}", text(&listed));
    let doc: Value = serde_json::from_slice(&listed.stdout).unwrap();
    let rows = doc["plugins"].as_array().unwrap();
    let row = |id: &str| rows.iter().find(|r| r["id"] == id).unwrap().clone();
    assert_eq!(row("p1-meter")["problem"], Value::Null, "{doc}");
    assert_eq!(row("p1-meter")["format"], "index.js");
    assert_eq!(row("p1-meter")["name"], "P1 meter");
    assert_eq!(row("nuki")["problem"], Value::Null, "{doc}");
    assert_eq!(row("nuki")["format"], "plugin.toml");

    // Saved settings in the managed integrations/<id>.toml keep the plugin in use.
    fs::create_dir_all(data.join("integrations")).unwrap();
    fs::write(
        data.join("integrations/p1-meter.toml"),
        "[integrations.p1-meter]\nenabled = true\ntopic = \"meters/p1\"\n",
    )
    .unwrap();
    let refused = wrath(&["plugins", "remove", "p1-meter", "--data-dir", s(&data)]);
    assert_eq!(refused.status.code(), Some(1), "{}", text(&refused));
    assert!(text(&refused).contains("still added"), "{}", text(&refused));
    assert!(target.join("index.js").is_file());
    fs::remove_file(data.join("integrations/p1-meter.toml")).unwrap();

    let removed = wrath(&["plugins", "remove", "p1-meter", "--data-dir", s(&data)]);
    assert!(removed.status.success(), "{}", text(&removed));
    assert!(!target.exists());
}

#[test]
fn a_single_file_plugin_is_refused_in_the_same_words_by_test_and_install() {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let bundled = script_plugin(&tmp.path().join("a"), "solar");
    let mixed = script_plugin(&tmp.path().join("b"), "mixed-meter");
    let source = fs::read_to_string(mixed.join("index.js")).unwrap();
    fs::write(
        mixed.join("index.js"),
        source.replacen(
            "mqtt: { topicField: \"topic\" }",
            "mqtt: { topicField: \"topic\" }, egressHosts: [\"api.example.com\"]",
            1,
        ),
    )
    .unwrap();
    let wildcard = script_plugin(&tmp.path().join("c"), "odd-meter");
    let source = fs::read_to_string(wildcard.join("index.js")).unwrap();
    fs::write(
        wildcard.join("index.js"),
        source.replacen("topicField: \"topic\"", "topicField: \"topic\", host: \"192.0.2.2\"", 1),
    )
    .unwrap();
    for (dir, words) in [
        (&bundled, "is the id of a bundled integration"),
        (&mixed, "local and internet access cannot mix"),
        (&wildcard, "unknown mqtt option"),
    ] {
        for args in [
            vec!["plugins", "test", s(dir)],
            vec!["plugins", "install", s(dir), "--data-dir", s(&data)],
        ] {
            let output = wrath(&args);
            assert_eq!(output.status.code(), Some(1), "{}", text(&output));
            assert!(text(&output).contains(words), "{words:?} in {}", text(&output));
        }
    }
    assert!(!data.join("plugins").exists() || fs::read_dir(data.join("plugins")).unwrap().next().is_none());
}

/// The first `lang` code block of docs/plugins.md.
fn doc_block(lang: &str) -> String {
    let doc = fs::read_to_string(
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

#[test]
fn a_fixture_runs_index_js_offline_and_a_wrong_reading_fails() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = script_plugin(&tmp.path().join("src"), "p1-meter");

    // Without a fixture the run stays compile-only.
    let compiled = wrath(&["--json", "plugins", "test", s(&dir)]);
    assert!(compiled.status.success(), "{}", text(&compiled));
    let doc: Value = serde_json::from_slice(&compiled.stdout).unwrap();
    assert_eq!((doc["compiled"].clone(), doc["executed"].clone()), (Value::Bool(true), Value::Bool(false)));

    // The documented fixture passes, and the compile and the run are reported apart.
    let fixture = doc_block("json");
    fs::create_dir_all(dir.join("tests")).unwrap();
    fs::write(dir.join("tests/fixture.json"), &fixture).unwrap();
    let passed = wrath(&["plugins", "test", s(&dir)]);
    let words = text(&passed);
    assert!(passed.status.success(), "{words}");
    assert!(words.contains("Compile: index.js compiled."), "{words}");
    assert!(words.contains("Run: run(ctx) against tests/fixture.json: passed."), "{words}");
    assert!(words.contains("Mounted: grid"), "{words}");
    assert!(!words.contains("no frames executed") && !words.contains("Failure:"), "{words}");
    let passed = wrath(&["--json", "plugins", "test", s(&dir)]);
    assert!(passed.status.success(), "{}", text(&passed));
    let doc: Value = serde_json::from_slice(&passed.stdout).unwrap();
    assert_eq!(doc["compiled"], true);
    assert_eq!(doc["executed"], true);
    assert_eq!(doc["passed"], true, "{doc}");
    assert_eq!(doc["fixture"], "tests/fixture.json");
    assert!(doc["failures"].as_array().unwrap().is_empty(), "{doc}");
    assert!(doc["mounts"].as_array().unwrap().contains(&Value::from("grid")), "{doc}");
    assert!(
        doc["facts"].as_array().unwrap().iter().any(|f| f["device"] == "grid"
            && f["schema"] == "power@1"
            && f["payload"]["watts"].as_f64() == Some(1230.0)),
        "{doc}"
    );

    // The same plugin with a wrong expected wattage fails, and says what it saw.
    let mut wrong: Value = serde_json::from_str(&fixture).unwrap();
    wrong["expectFacts"][0]["contains"]["watts"] = Value::from(9999);
    wrong["deadlineMs"] = Value::from(500);
    let wrong_path = tmp.path().join("wrong.json");
    fs::write(&wrong_path, wrong.to_string()).unwrap();
    let failed = wrath(&["plugins", "test", s(&dir), "--fixture", s(&wrong_path)]);
    let words = text(&failed);
    assert_eq!(failed.status.code(), Some(1), "{words}");
    assert!(words.contains("Compile: index.js compiled."), "{words}");
    assert!(words.contains(": failed."), "{words}");
    assert!(
        words.contains("Failure: expected a power@1 fact on grid containing {\"watts\":9999}"),
        "{words}"
    );
    assert!(words.contains("1230") && words.contains("did not pass"), "{words}");
    let failed = wrath(&["--json", "plugins", "test", s(&dir), "--fixture", s(&wrong_path)]);
    assert_eq!(failed.status.code(), Some(1), "{}", text(&failed));
    let doc: Value = serde_json::from_slice(&failed.stdout).unwrap();
    assert_eq!(doc["executed"], true);
    assert_eq!(doc["passed"], false, "{doc}");
    assert_eq!(doc["ok"], false, "{doc}");
    let failures = doc["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1, "{doc}");
    assert!(failures[0].as_str().unwrap().contains("9999"), "{doc}");

    // A misspelled field is refused by name; a missing fixture is a usage error.
    fs::write(&wrong_path, r#"{"expectFact": []}"#).unwrap();
    let refused = wrath(&["plugins", "test", s(&dir), "--fixture", s(&wrong_path)]);
    assert_eq!(refused.status.code(), Some(1), "{}", text(&refused));
    assert!(text(&refused).contains("expectFact"), "{}", text(&refused));
    let missing = tmp.path().join("nowhere.json");
    let missing = wrath(&["plugins", "test", s(&dir), "--fixture", s(&missing)]);
    assert_eq!(missing.status.code(), Some(2), "{}", text(&missing));
}

const CLOUD_PLUGIN: &str = r#"
export const spec = {
  id: "cloud-meter", name: "Cloud meter", category: "energy",
  summary: "Reads grid power from a cloud API.",
  capabilities: { cloudHttp: { baseUrl: "https://api.example.com" } },
  profiles: { meter: ["power"] },
};

export async function run(ctx) {
  const grid = wrath.deviceId("grid");
  await ctx.bus.mount({ id: grid, name: "Grid", profile: "meter" });
  for (;;) {
    const reply = await ctx.http.fetch({ path: "/v1/meter" });
    if (reply.ok) await ctx.bus.emit(grid, "power", { watts: reply.json().watts });
    await ctx.bus.nextCommand(50);
  }
}
"#;

#[test]
fn an_http_plugin_fixture_answers_fetch_offline_and_ends_at_its_deadline() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("cloud-meter");
    fs::create_dir_all(dir.join("tests")).unwrap();
    fs::write(dir.join("index.js"), CLOUD_PLUGIN).unwrap();
    let fixture = |watts: u32| {
        serde_json::json!({
            "httpReplies": [{ "method": "GET", "pathContains": "/v1/meter", "body": { "watts": 1230 } }],
            "deadlineMs": 400,
            "expectMounts": ["grid"],
            "expectFacts": [{ "device": "grid", "schema": "power", "contains": { "watts": watts } }]
        })
        .to_string()
    };
    fs::write(dir.join("tests/fixture.json"), fixture(1230)).unwrap();
    let passed = wrath(&["--json", "plugins", "test", s(&dir)]);
    assert!(passed.status.success(), "{}", text(&passed));
    let doc: Value = serde_json::from_slice(&passed.stdout).unwrap();
    assert_eq!(doc["executed"], true);
    assert_eq!(doc["passed"], true, "{doc}");

    // A reading that never arrives ends at the deadline rather than hanging.
    fs::write(dir.join("tests/fixture.json"), fixture(1)).unwrap();
    let started = std::time::Instant::now();
    let failed = wrath(&["plugins", "test", s(&dir)]);
    assert!(started.elapsed() < std::time::Duration::from_secs(10));
    assert_eq!(failed.status.code(), Some(1), "{}", text(&failed));
    assert!(
        text(&failed).contains("Failure: expected a power@1 fact on grid containing {\"watts\":1}"),
        "{}",
        text(&failed)
    );
}

#[test]
fn new_scaffolds_a_plugin_for_every_kind_that_passes_test() {
    let tmp = tempfile::tempdir().unwrap();
    for (kind, fixture) in [
        ("lan-http", true),
        ("cloud-http", true),
        ("tcp", true),
        ("mqtt", true),
        ("udp", false),
    ] {
        let id = format!("my-{kind}");
        let made = wrath(&["plugins", "new", &id, "--kind", kind, "--out", s(tmp.path())]);
        assert!(made.status.success(), "{kind}: {}", text(&made));
        let dir = tmp.path().join(&id);
        assert!(dir.join("index.js").is_file(), "{kind}");
        assert_eq!(dir.join("tests/fixture.json").is_file(), fixture, "{kind}");
        assert!(text(&made).contains("wrath plugins test"), "{kind}: {}", text(&made));
        if !fixture {
            assert!(text(&made).contains("without opening a socket"), "{}", text(&made));
        }

        let tested = wrath(&["--json", "plugins", "test", s(&dir)]);
        assert!(tested.status.success(), "{kind}: {}", text(&tested));
        let doc: Value = serde_json::from_slice(&tested.stdout).unwrap();
        assert_eq!(doc["id"], Value::from(id.as_str()), "{kind}: {doc}");
        assert_eq!(doc["compiled"], true, "{kind}: {doc}");
        assert_eq!(doc["executed"], fixture, "{kind}: {doc}");
        if fixture {
            assert_eq!(doc["passed"], true, "{kind}: {doc}");
            assert!(doc["failures"].as_array().unwrap().is_empty(), "{kind}: {doc}");
        }
    }

    // The JSON form names the files it wrote.
    let made = wrath(&["--json", "plugins", "new", "json-meter", "--kind", "mqtt", "--out", s(tmp.path())]);
    assert!(made.status.success(), "{}", text(&made));
    let doc: Value = serde_json::from_slice(&made.stdout).unwrap();
    assert_eq!(doc["kind"], "mqtt");
    assert_eq!(doc["fixture"], true);
    assert!(doc["files"].as_array().unwrap().contains(&Value::from("tests/fixture.json")));
}

#[test]
fn new_refuses_bundled_ids_bad_ids_and_existing_folders() {
    let tmp = tempfile::tempdir().unwrap();
    let refused = wrath(&["plugins", "new", "solar", "--kind", "mqtt", "--out", s(tmp.path())]);
    assert!(!refused.status.success(), "{}", text(&refused));
    assert!(text(&refused).contains("bundled integration"), "{}", text(&refused));
    assert!(!tmp.path().join("solar").exists());

    let refused = wrath(&["plugins", "new", "Bad_Id", "--kind", "tcp", "--out", s(tmp.path())]);
    assert!(!refused.status.success(), "{}", text(&refused));
    assert!(!tmp.path().join("Bad_Id").exists());

    let dir = tmp.path().join("taken");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("index.js"), "keep me").unwrap();
    let refused = wrath(&["plugins", "new", "taken", "--kind", "lan-http", "--out", s(tmp.path())]);
    assert!(!refused.status.success(), "{}", text(&refused));
    assert!(text(&refused).contains("already exists"), "{}", text(&refused));
    assert_eq!(fs::read_to_string(dir.join("index.js")).unwrap(), "keep me");
    assert!(!dir.join("tests").exists());
}

#[test]
fn spec_prints_the_contract_as_json_and_markdown() {
    let output = wrath(&["--json", "plugins", "spec"]);
    assert!(output.status.success(), "{}", text(&output));
    let doc: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["schemaVersion"], 1);
    let transports: Vec<&str> = doc["transports"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for name in ["lanHttp", "cloudHttp", "tcp", "udp", "mqtt"] {
        assert!(transports.contains(&name), "{name}: {transports:?}");
    }
    let traits: Vec<&str> = doc["traits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for name in ["power", "switch", "energy_daily"] {
        assert!(traits.contains(&name), "{name}: {traits:?}");
    }

    let output = wrath(&["plugins", "spec"]);
    assert!(output.status.success(), "{}", text(&output));
    let words = String::from_utf8_lossy(&output.stdout);
    assert!(words.starts_with("# "), "{words}");
    assert!(words.contains("wrath plugins new"), "{words}");
    assert!(!words.contains('\u{2014}') && !words.contains('\u{00B7}'));
}