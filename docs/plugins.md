# Plugins

A plugin adds a device or service that Wrath does not support yet. It is one JavaScript file,
`index.js`, that the hub runs in a sandbox. The bundled integrations in
[integrations/](../integrations/) use the same format, and some of them make good starting
points (see [Starting from a bundled integration](#starting-from-a-bundled-integration)).

## Start here

Two commands give a person or a coding agent everything needed to write a plugin:

```sh
wrath plugins spec
wrath plugins new my-sensor --kind lan-http
```

`wrath plugins spec` prints the live authoring contract, generated from the hub's own checks:
every trait and its fields, the five transports, setup field kinds, `ctx` and `wrath` helpers,
limits and the fixture format. `wrath --json plugins spec` prints the same as JSON, and the
Markdown works as a skill file for a coding agent.

`wrath plugins new <id> --kind <kind>` writes `<id>/index.js` and a `tests/fixture.json` that
passes `wrath plugins test` as it is. The kinds are `lan-http`, `cloud-http`, `tcp`, `udp` and
`mqtt`; a `udp` plugin gets no fixture, because UDP plugins cannot run offline yet. Add
`--out <dir>` to create it somewhere other than this folder. Then change the template to match
your device and its fixture to a real, redacted message or reply.

## What a plugin is

`index.js` exports two things:

- `spec`: a plain object that says who the plugin is, what it may reach, its device
  profiles and its setup form. The hub reads it without running any other code.
  `spec` may instead be a function that takes one options object and returns that plain
  object, as in `({ port = 80 } = {}) => ({ ... })`. The hub calls it with `{}`, so the
  defaults apply; bundled integrations receive checked per-device values such as a port, never
  rewritten source. `run(ctx)` sees the returned object as `spec`.
- `async function run(ctx)`: the program. It mounts devices, reports their state and answers
  commands through `ctx`.

A plugin folder holds `index.js` or the older `plugin.toml` and `codec.js` pair, never both. A
folder with both is refused with a message that says to keep only one format.

## What the sandbox restricts

The sandbox limits what a plugin can do. It does not make running unreviewed code risk free:
a plugin you install can still read and report whatever its one transport reaches, so read a
plugin before you install it, as you would any program.

- No files, shell, environment variables, modules or system clock beyond what `ctx` gives.
- A CPU time budget and a heap limit per plugin. A plugin that spins or grows too large is
  stopped. Network calls are rate limited.
- One transport per plugin, declared in `spec.capabilities`. Local network access and internet
  access never mix: a local plugin cannot reach the internet, and a cloud plugin reaches only
  the exact hosts it declares.
- An `mqtt` plugin receives messages on one exact topic and cannot publish. It gets no socket.
- Secrets live in the hub's vault. A plugin names a secret field; the hub adds it to the
  request and the script never sees its value.
- An `index.js` cannot take the id of a bundled integration, and never gets the host-owned
  sessions or settings that some bundled integrations use.

## Transports

Declare exactly one under `capabilities`:

| Capability | Reaches | Example |
| --- | --- | --- |
| `cloudHttp` | HTTPS to the exact hosts in `egressHosts` | `egressHosts: ["api.example.com"]` |
| `lanHttp` | HTTP or HTTPS to devices on your own network | `lanHttp: { port: 80 }` |
| `tcp` | TCP to devices on your own network | `tcp: { port: 1502, framing: "newline" }` |
| `udp` | UDP to devices on your own network | `udp: { port: 38899 }` |
| `mqtt` | Messages on one exact topic from the hub's MQTT broker, receive only | `mqtt: { topicField: "topic" }` |

An `mqtt` plugin names a top-level text field in `fields` (`topicField`, `topic` when left
out). The person setting it up enters one exact topic there; the hub refuses `#` and `+`
wildcards, subscribes through the broker in the `[mqtt]` section of `wrath.toml` with its own
client, and hands each message to `ctx.mqtt.recv()`. Messages larger than 8,192 bytes are
dropped. The hub owns the broker connection, its credentials and reconnecting; `ctx.mqtt.recv()`
throws while the broker is unreachable, so a plugin should wait and call it again.

## An example

A DSMR P1 smart meter that publishes its telegrams to MQTT. Save it as `p1-meter/index.js`:

```js
export const spec = {
  id: "p1-meter",
  name: "P1 meter",
  category: "energy",
  summary: "Reads grid power and energy from a DSMR P1 meter over MQTT.",
  capabilities: { mqtt: { topicField: "topic" } },
  profiles: { meter: ["power", "energy"] },
  fields: [{ key: "topic", label: "MQTT topic", kind: "text", required: true }],
};

export async function run(ctx) {
  const id = wrath.deviceId("grid");
  await ctx.bus.mount({ id, name: "Grid", profile: "meter" });
  for (;;) {
    let reading;
    try {
      reading = wrath.dsmr.telegram(await ctx.mqtt.recv());
    } catch {
      await ctx.bus.emit(id, "availability", { status: "down" });
      await ctx.clock.sleep(5000);
      continue;
    }
    if (reading.import_w !== undefined) {
      await ctx.bus.emit(id, "power", { watts: reading.import_w });
    }
    if (reading.import_wh !== undefined) {
      await ctx.bus.emit(id, "energy", { kwh: reading.import_wh / 1000, cumulative: true });
    }
    await ctx.bus.emit(id, "availability", { status: "up" });
  }
}
```

## What `ctx` gives a plugin

| Name | What it does |
| --- | --- |
| `ctx.settings` | The plugin's settings from its form, without secrets |
| `ctx.targets` | The devices entered in the form, as `{ name, host }` |
| `ctx.bus.mount(record)` | Adds a device: `{ id, name, profile, host, data }` |
| `ctx.bus.emit(id, trait, payload)` | Reports a reading, such as `power` or `switch` |
| `ctx.bus.nextCommand(ms)` | Waits for a command for one of the plugin's devices |
| `ctx.bus.refuse()` | Says the last command could not be done |
| `ctx.http.fetch(request)` | `cloudHttp` and `lanHttp` only: `{ host, path, method, query, headers, body }` |
| `ctx.tcp.connect`, `send`, `recv`, `close` | `tcp` only: one connection to a device on your network |
| `ctx.udp.send`, `recv`, `broadcast` | `udp` only: datagrams to devices on your network |
| `ctx.mqtt.recv()` | `mqtt` only: the next message on the topic, as bytes |
| `ctx.clock.now()`, `ctx.clock.sleep(ms)` | Time, from the hub |
| `ctx.kv.get`, `set`, `delete` | A small private store (64 KiB) |
| `ctx.crypto` | `sha256`, `md5`, `crc32`, base64, hex and random bytes |
| `ctx.log.warn`, `info`, `debug` | One line in the hub's log: at most 256 bytes and 16 lines a second, credentials redacted |

Only the namespace for the declared transport exists: an `mqtt` plugin has `ctx.mqtt` and no
`ctx.http`, `ctx.tcp` or `ctx.udp`.

`ctx.kv` is kept in `<data_dir>/plugin-state/<id>.json`, so it survives a restart and is part of
a backup. The exception is a few bundled integrations that run one instance per configured
device; their per-device instances keep `ctx.kv` in memory only, and it starts empty after a
restart.

The global `wrath` object has shared helpers:

| Name | What it does |
| --- | --- |
| `wrath.definePollingIntegration(options)` | Builds `run` for a device that is polled |
| `wrath.deviceId(raw)` | A stable device id from any name or serial number |
| `wrath.backoff(attempt)` | A retry delay that grows with each failure |
| `wrath.dsmr.telegram(input)` | Checks a DSMR P1 telegram's framing and CRC and returns `import_w`, `export_w`, `import_wh`, `export_wh` (undefined when the telegram does not carry the reading) |
| `wrath.lightReadings`, `rgbToHs`, `hsToRgb` | Light state conversions |
| `wrath.udpRequest`, `wrath.discoverUdp` | Request and discovery patterns for UDP devices |

## Test and install

Check a plugin:

```sh
wrath plugins test ./p1-meter
```

For an `index.js` this compiles the file and prints what its `spec` may reach. Without a
fixture it does not start `run(ctx)`: the output says "compiled; no frames executed", and
`--json` reports `"executed": false`.

### Testing with a fixture

Put a fixture in `p1-meter/tests/fixture.json` and `wrath plugins test` also runs `run(ctx)`
offline against it, with a test clock and a private store, and checks what it mounted and
reported:

```json
{
  "settings": { "topic": "meters/p1" },
  "mqttFrames": ["/METER\r\n\r\n1-0:1.7.0(01.230*kW)\r\n1-0:1.8.1(000123.500*kWh)\r\n!59FD\r\n"],
  "expectMounts": ["grid"],
  "expectFacts": [
    { "device": "grid", "schema": "power@1", "contains": { "watts": 1230 } },
    { "device": "grid", "schema": "energy@1", "contains": { "kwh": 123.5 } }
  ]
}
```

```sh
wrath plugins test ./p1-meter
wrath plugins test ./p1-meter --fixture ./p1-meter/tests/other.json
```

The output reports the compile and the run separately, with the devices mounted, the facts
emitted and one line per failure; `--json` adds `"executed": true`, `"passed"`, `"mounts"`,
`"facts"` and `"failures"`. The command exits non-zero when an expectation does not hold.

| Field | What it does |
| --- | --- |
| `settings` | The plugin's settings, as the form would save them. A secret gets a dummy vault entry for this run only |
| `mqttFrames` | `mqtt` only: messages for `ctx.mqtt.recv()`, in order, as text or `{ "base64": "..." }` |
| `tcpFrames` | `tcp` only: frames for `ctx.tcp.recv()`, in order. The run has no `connect` or `send` |
| `httpReplies` | `lanHttp` and `cloudHttp`: `{ method, pathContains, status, headers, body }`. The first match answers each `ctx.http.fetch`; a request with no match fails and is reported |
| `commands` | `{ device, schema, payload }` sent once the device is mounted; add `"refused": true` when the plugin should refuse it |
| `deadlineMs` | How long the run may take, 2000 by default, between 100 and 15000 |
| `expectMounts` | Device ids that must be mounted |
| `expectFacts` | `{ device, schema, contains }`: at least one fact must hold every value in `contains` |

Nothing in a fixture run reaches your network, an MQTT broker or the hub's vault. UDP plugins
cannot run offline yet. A plugin that passes its fixture can still meet a device that behaves
differently, so check its first readings after you add it.

Install it into the hub's plugins folder. The command shows what the plugin may reach and asks
for `--yes` when an update may reach more than the copy installed now, including a change to
its port, its transport, the setting that holds its MQTT topic, the mDNS or SSDP devices it
finds, where each OAuth credential goes, or a trait that newly takes commands. With `--json`,
that refusal lists these changes under `added`:

```sh
wrath plugins install ./p1-meter
wrath plugins list
```

After the systemd install, your login user cannot read `/etc/wrath` or `/var/lib/wrath`: run these
as `sudo -u wrath wrath plugins ...`, or set `WRATH_URL` and `WRATH_TOKEN`.

You can also copy the file to `<data_dir>/plugins/<id>/index.js` yourself. The folder name
must match `spec.id`, and an id cannot be the id of a bundled integration.

When the hub sees a change:

- A **new** plugin folder is loaded the next time the hub reads its plugins folder, for
  example when you open **Settings > Integrations** or run `wrath integrations`. A folder that
  was refused is checked again then too.
- An **update** to a plugin the hub already loaded (a changed `index.js`) takes effect only after
  the hub restarts. Until then the hub keeps running the copy it loaded.

The **Add an integration** list shows both: a folder the hub skipped is listed under
**Skipped plugin folders** with the reason, and a changed plugin is named in a note asking you to
restart the hub. Use **Refresh** there after changing a folder. The same facts are in
`GET /v1/integrations/catalog` as `plugin_errors` and `plugins_needing_restart`.

Then add the plugin from **Settings > Integrations** in the app or with
`wrath integrations add <id>`. To take it away, remove the integration first
(`wrath integrations remove <id>`), then `wrath plugins remove <id>`; the second command refuses
while the hub still has settings saved for it.

## Starting from a bundled integration

Copying a bundled integration and giving it a new id works for these 14, which use only their
declared transport and the `ctx` API above:

| Integration | Transport |
| --- | --- |
| `august-yale` | cloud HTTP |
| `came-connect` | cloud HTTP |
| `ecobee` | cloud HTTP |
| `govee-cloud` | cloud HTTP |
| `lifx` | UDP |
| `nuki` | LAN HTTP |
| `rachio` | cloud HTTP |
| `ring` | cloud HTTP |
| `schlage` | cloud HTTP |
| `somfy-tahoma` | LAN HTTP |
| `tesla` | cloud HTTP |
| `ups` | TCP |
| `wled` | LAN HTTP |
| `yeelight` | TCP |

Good first templates: `ups` for TCP, `wled` for LAN HTTP, `lifx` for UDP and `rachio` for cloud
HTTP.

The other 21 bundled integrations are not portable as they are. They rely on paths the hub
gives only to its own code: built-in child paths, per-device rewriting of their source,
host-owned sessions, settings carried over from older releases, or a host-owned MQTT input. A
copy of one of them under a new id compiles but does not behave like the original. Use them to
read how a device protocol works, not as a starting point.

## Writing one with a coding agent

To support a device Wrath does not know yet, give a coding agent the output of
`wrath plugins spec`, have it start with `wrath plugins new <id> --kind <kind>` or one of the
templates above, describe the device and how it talks, and ask for a single `index.js` and a
`tests/fixture.json` built from a real, redacted message or reply. Run
`wrath plugins test` on the result before you install it, read what it may reach, and check its
first readings once it is added.
