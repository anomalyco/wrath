// AMD Magic Packet Technology, publication 20213 (1995):
// https://www.amd.com/content/dam/amd/en/documents/archived-tech-docs/white-papers/20213.pdf
// A network card finds the pattern anywhere in a frame, whatever the UDP port.
// The hub keeps ports below 1024 closed, so the usual port 9 is replaced by 40000.
export const spec = ({ port = 40000 } = {}) => ({
  id: "wake-on-lan",
  name: "Wake on LAN",
  category: "other",
  summary: "Wake sleeping computers and other devices on your network.",
  capabilities: { udp: { port } },
  discovery: { broadcast: true, targetsField: "devices" },
  profiles: { device: ["button_press"] },
  fields: [
    { key: "devices", label: "Devices", kind: "group", required: true, items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "mac", label: "MAC address", kind: "text", required: true,
        help: "The hardware address of the wired network port, such as 00:1A:2B:3C:4D:5E." },
      { key: "host", label: "Address", kind: "host",
        help: "Optional. Send only to this fixed address. Leave empty to broadcast to your whole network." },
    ] },
    { key: "port", label: "UDP port", kind: "number", help: "Defaults to 40000. Network cards accept any port." },
  ],
});

const MAC_FORMS = [
  /^[0-9A-Fa-f]{12}$/,
  /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/,
  /^[0-9A-Fa-f]{2}(-[0-9A-Fa-f]{2}){5}$/,
];
const SYNC_BYTES = 6, COPIES = 16, MAC_BYTES = 6;

function parseMac(raw) {
  if (typeof raw !== "string" || !MAC_FORMS.some(form => form.test(raw))) {
    throw Error("Invalid MAC address: use six pairs of hex digits, such as 00:1A:2B:3C:4D:5E");
  }
  const hex = raw.replace(/[:-]/g, "").toLowerCase();
  const bytes = [];
  for (let i = 0; i < MAC_BYTES; i++) bytes.push(parseInt(hex.slice(i * 2, i * 2 + 2), 16));
  if (bytes.every(b => b === 0)) throw Error("Invalid MAC address: all zeros");
  if (bytes.every(b => b === 0xff)) throw Error("Invalid MAC address: the broadcast address");
  return { hex, bytes };
}

function parseHost(raw) {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const parts = typeof raw === "string" ? raw.split(".") : [];
  if (parts.length !== 4 || !parts.every(p => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) <= 255)) {
    throw Error("Invalid address: use an IPv4 address on your network");
  }
  return raw;
}

function magicPacket(mac) {
  const packet = new Uint8Array(SYNC_BYTES + COPIES * MAC_BYTES);
  for (let i = 0; i < SYNC_BYTES; i++) packet[i] = 0xff;
  for (let copy = 0; copy < COPIES; copy++) {
    for (let i = 0; i < MAC_BYTES; i++) packet[SYNC_BYTES + copy * MAC_BYTES + i] = mac[i];
  }
  return packet;
}

function parseDevices(rows) {
  if (!Array.isArray(rows) || !rows.length) throw Error("Add at least one device");
  const seen = new Set();
  return rows.map(row => {
    const name = typeof row?.name === "string" ? row.name.trim() : "";
    if (!name) throw Error("Each device needs a name");
    const mac = parseMac(row.mac);
    if (seen.has(mac.hex)) throw Error("Two devices have the same MAC address");
    seen.add(mac.hex);
    return { id: wrath.deviceId(name), name: name.slice(0, 64), host: parseHost(row.host), packet: magicPacket(mac.bytes) };
  });
}

async function wake(ctx, device, cmd) {
  if (cmd.payload?.pressed !== true) throw Error("Unsupported command");
  if (device.host) await ctx.udp.send({ host: device.host, bytes: device.packet });
  else await ctx.udp.broadcast({ bytes: device.packet });
}

export async function run(ctx) {
  const devices = new Map(parseDevices(ctx.settings.devices).map(d => [d.id, d]));
  for (const { id, name } of devices.values()) await ctx.bus.mount({ id, name, profile: "device" });
  while (true) {
    const cmd = await ctx.bus.nextCommand();
    if (!cmd) continue;
    const device = devices.get(cmd.id);
    try {
      if (!device) throw Error("Unknown device");
      await wake(ctx, device, cmd);
    } catch (failure) {
      wrath.rethrowBug(failure);
      await ctx.bus.refuse();
      continue;
    }
    await ctx.bus.emit(device.id, "button.press", { pressed: true });
  }
}