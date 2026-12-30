// IPP/1.1 encoding and model: RFC 8010 (https://www.rfc-editor.org/rfc/rfc8010)
// and RFC 8011 (https://www.rfc-editor.org/rfc/rfc8011).
export const spec = ({ port = 631, tls = false } = {}) => ({
  id: "ipp",
  name: "Printers",
  category: "other",
  summary: "Read printer status, queued jobs and ink or toner levels over IPP.",
  capabilities: { lanHttp: { port, tls: tls || undefined } },
  // Manual setup only: reaches just the printers listed in settings.
  discovery: { targetsField: "devices", every_secs: 300 },
  profiles: { printer: ["printer"] },
  fields: [{
    key: "devices",
    label: "Printers",
    kind: "group",
    required: true,
    items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "port", label: "Port", kind: "number", help: "Defaults to 631." },
      { key: "path", label: "Printer path", kind: "text", help: "Defaults to /ipp/print." },
      { key: "tls", label: "Use IPPS (TLS)", kind: "toggle" },
    ],
  }],
});

const DEFAULT_PATH = "/ipp/print";
const OP_GET_PRINTER_ATTRIBUTES = 0x000b;
const TAG_OPERATION_GROUP = 0x01;
const TAG_END = 0x03;
const TAG_PRINTER_GROUP = 0x04;
const TAG_INTEGER = 0x21;
const TAG_ENUM = 0x23;
const TAG_TEXT_WITH_LANG = 0x35;
const TAG_NAME_WITH_LANG = 0x36;
const TAG_TEXT = 0x41;
const TAG_NAME = 0x42;
const TAG_KEYWORD = 0x44;
const TAG_URI = 0x45;
const TAG_CHARSET = 0x47;
const TAG_LANGUAGE = 0x48;
const TAG_MIME = 0x49;

const MAX_RESPONSE_BYTES = 524288;
const MAX_ATTRS = 1024;
const MAX_NAME_BYTES = 256;
const MAX_STR_BYTES = 1024;
const MAX_STR_LEN = 128;
const MAX_MARKERS = 16;

const REQUESTED_ATTRIBUTES = [
  "printer-name",
  "printer-make-and-model",
  "printer-state",
  "printer-state-reasons",
  "printer-up-time",
  "queued-job-count",
  "marker-names",
  "marker-levels",
  "marker-types",
  "marker-colors",
];
const WANTED = new Set(REQUESTED_ATTRIBUTES);
const PRINTER_STATES = new Map([[3, "idle"], [4, "printing"], [5, "stopped"]]);

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function safePath(raw) {
  if (raw === undefined || raw === null || raw === "") return DEFAULT_PATH;
  if (typeof raw !== "string") throw Error("Invalid printer path");
  const p = raw.trim();
  if (!p.startsWith("/") || p.startsWith("//") || p.length > 512) throw Error("Invalid printer path");
  if (/[\x00-\x20\x7f\\#?]/.test(p) || p.includes("..") || /%2e|%2f|%5c/i.test(p)) {
    throw Error("Invalid printer path");
  }
  return p;
}

function pushU16(out, value) {
  out.push((value >>> 8) & 0xff, value & 0xff);
}

function pushU32(out, value) {
  out.push((value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
}

function pushAttr(out, tag, name, value) {
  const nameBytes = name ? encoder.encode(name) : [];
  const valueBytes = encoder.encode(value);
  out.push(tag);
  pushU16(out, nameBytes.length);
  for (let i = 0; i < nameBytes.length; i++) out.push(nameBytes[i]);
  pushU16(out, valueBytes.length);
  for (let i = 0; i < valueBytes.length; i++) out.push(valueBytes[i]);
}

function encodeGetPrinterAttributes(requestId, printerUri) {
  const out = [0x01, 0x01]; // IPP/1.1
  pushU16(out, OP_GET_PRINTER_ATTRIBUTES);
  pushU32(out, requestId);
  out.push(TAG_OPERATION_GROUP);
  pushAttr(out, TAG_CHARSET, "attributes-charset", "utf-8");
  pushAttr(out, TAG_LANGUAGE, "attributes-natural-language", "en");
  pushAttr(out, TAG_URI, "printer-uri", printerUri);
  for (let i = 0; i < REQUESTED_ATTRIBUTES.length; i++) {
    pushAttr(out, TAG_KEYWORD, i === 0 ? "requested-attributes" : "", REQUESTED_ATTRIBUTES[i]);
  }
  out.push(TAG_END);
  return new Uint8Array(out);
}

function readUtf8(raw, start, len, maxChars) {
  const take = Math.min(len, MAX_STR_BYTES);
  const copy = new Uint8Array(take);
  for (let i = 0; i < take; i++) copy[i] = raw[start + i];
  return decoder.decode(copy).replace(/[\x00-\x1f\x7f]/g, "").trim().slice(0, maxChars);
}

function decodeValue(raw, tag, start, len) {
  if (tag >= 0x10 && tag <= 0x1f) return null; // out-of-band (unknown, no-value, unsupported)
  if (tag === TAG_INTEGER || tag === TAG_ENUM) {
    if (len !== 4) throw Error("Invalid IPP integer length");
    return (raw[start] << 24) | (raw[start + 1] << 16) | (raw[start + 2] << 8) | raw[start + 3];
  }
  if (tag === TAG_TEXT || tag === TAG_NAME || tag === TAG_KEYWORD || tag === TAG_URI
      || tag === TAG_CHARSET || tag === TAG_LANGUAGE || tag === TAG_MIME) {
    return readUtf8(raw, start, len, MAX_STR_LEN);
  }
  if (tag === TAG_TEXT_WITH_LANG || tag === TAG_NAME_WITH_LANG) {
    if (len < 4) throw Error("Truncated IPP localized text");
    const langLen = (raw[start] << 8) | raw[start + 1];
    if (2 + langLen + 2 > len) throw Error("Truncated IPP localized text");
    const textStart = start + 2 + langLen;
    const textLen = (raw[textStart] << 8) | raw[textStart + 1];
    if (2 + langLen + 2 + textLen > len) throw Error("Truncated IPP localized text");
    return readUtf8(raw, textStart + 2, textLen, MAX_STR_LEN);
  }
  return undefined;
}

function decodeIppResponse(raw, expectedRequestId) {
  if (!raw || typeof raw.length !== "number" || raw.length < 9 || raw.length > MAX_RESPONSE_BYTES) {
    throw Error("Truncated IPP response");
  }
  const major = raw[0];
  if (major < 1 || major > 2) throw Error("Unsupported IPP version");
  const status = (raw[2] << 8) | raw[3];
  if (status > 0x00ff) throw Error("Printer returned IPP status 0x" + status.toString(16).padStart(4, "0"));
  const reqId = ((raw[4] << 24) | (raw[5] << 16) | (raw[6] << 8) | raw[7]) >>> 0;
  if (expectedRequestId !== undefined && reqId !== expectedRequestId) {
    throw Error("IPP request ID mismatch");
  }

  const attrs = new Map();
  let pos = 8;
  let group = 0;
  let currentName = null;
  let count = 0;
  let ended = false;

  while (pos < raw.length) {
    const tag = raw[pos++];
    if (tag === TAG_END) {
      ended = true;
      break;
    }
    if (tag <= 0x0f) {
      group = tag;
      currentName = null;
      continue;
    }
    if (group === 0) throw Error("IPP attribute outside group");
    if (pos + 2 > raw.length) throw Error("Truncated IPP response");
    const nameLen = (raw[pos] << 8) | raw[pos + 1];
    pos += 2;
    if (nameLen > MAX_NAME_BYTES || pos + nameLen > raw.length) {
      throw Error("Truncated IPP response");
    }
    if (nameLen > 0) {
      currentName = readUtf8(raw, pos, nameLen, MAX_NAME_BYTES);
      pos += nameLen;
    } else if (!currentName) {
      throw Error("IPP continuation without attribute name");
    }
    if (pos + 2 > raw.length) throw Error("Truncated IPP response");
    const valLen = (raw[pos] << 8) | raw[pos + 1];
    pos += 2;
    if (pos + valLen > raw.length) throw Error("Truncated IPP response");
    const valStart = pos;
    pos += valLen;
    if (++count > MAX_ATTRS) throw Error("IPP response too large");

    if (group === TAG_PRINTER_GROUP && WANTED.has(currentName)) {
      let list = attrs.get(currentName);
      if (!list) {
        list = [];
        attrs.set(currentName, list);
      }
      if (list.length < MAX_MARKERS) {
        const value = decodeValue(raw, tag, valStart, valLen);
        if (value !== undefined) list.push(value);
      }
    }
  }
  if (!ended) throw Error("Truncated IPP response");
  return attrs;
}

function buildReport(attrs) {
  const stateCode = attrs.get("printer-state")?.[0];
  const state = PRINTER_STATES.get(stateCode);
  if (!state) throw Error("Missing printer state");

  const report = { state };
  const printerName = attrs.get("printer-name")?.[0];
  if (typeof printerName === "string" && printerName) report.printer_name = printerName.slice(0, 128);
  const model = attrs.get("printer-make-and-model")?.[0];
  if (typeof model === "string" && model) report.make_and_model = model.slice(0, 128);

  const reasons = (attrs.get("printer-state-reasons") || [])
    .filter(r => typeof r === "string" && r.length > 0)
    .slice(0, 16)
    .map(r => r.slice(0, 64));
  if (reasons.length) report.state_reasons = reasons;

  const uptime = attrs.get("printer-up-time")?.[0];
  if (Number.isInteger(uptime) && uptime >= 0) report.uptime_secs = uptime;
  const queued = attrs.get("queued-job-count")?.[0];
  if (Number.isInteger(queued) && queued >= 0) report.queued_jobs = queued;

  const names = attrs.get("marker-names") || [];
  const levels = attrs.get("marker-levels") || [];
  const types = attrs.get("marker-types") || [];
  const colors = attrs.get("marker-colors") || [];
  const markers = [];
  for (let i = 0; i < Math.min(MAX_MARKERS, names.length); i++) {
    const name = names[i];
    if (typeof name !== "string" || !name) continue;
    const marker = { name: name.slice(0, 64) };
    const level = levels[i];
    if (Number.isInteger(level) && level >= 0 && level <= 100) {
      marker.level_percent = level;
      marker.level_status = "ok";
    } else if (level === -1) {
      marker.level_status = "other";
    } else if (level === -2) {
      marker.level_status = "unknown";
    } else if (level === -3) {
      marker.level_status = "some_remaining";
    } else if (level !== undefined) {
      marker.level_status = "unknown";
    }
    if (typeof types[i] === "string" && types[i]) marker.type = types[i].slice(0, 64);
    if (typeof colors[i] === "string" && colors[i]) marker.color = colors[i].slice(0, 32);
    markers.push(marker);
  }
  if (markers.length) report.markers = markers;
  return report;
}

function configuredEntry(ctx, target) {
  const list = Array.isArray(ctx.settings?.devices) ? ctx.settings.devices : [];
  return list.find(d => d.host === target.host && (!d.name || d.name === target.name))
    || list.find(d => d.host === target.host);
}

let nextRequestId = 1;

async function poll(device, ctx) {
  const path = safePath(device.data.path);
  const lan = spec.capabilities?.lanHttp;
  const port = Number.isInteger(lan?.port) ? lan.port : 631;
  const scheme = lan?.tls ? "ipps" : "ipp";
  const requestId = nextRequestId;
  nextRequestId = nextRequestId >= 0x7fffffff ? 1 : nextRequestId + 1;
  const body = encodeGetPrinterAttributes(requestId, scheme + "://" + device.host + ":" + port + path);
  const reply = await ctx.http.fetch({
    host: device.host,
    method: "POST",
    path,
    headers: { "Content-Type": "application/ipp" },
    body,
  });
  if (!reply.ok) throw Error("Printer unavailable");
  return buildReport(decodeIppResponse(reply.bytes, requestId));
}

const printers = wrath.definePollingIntegration({
  pollEveryMs: 30000,
  downAfter: 3,
  discover: async (ctx, target) => {
    const entry = configuredEntry(ctx, target);
    const label = (typeof entry?.name === "string" && entry.name.trim()) || target.name || target.host;
    return [{
      id: wrath.deviceId(label),
      name: label,
      profile: "printer",
      data: { path: entry?.path || DEFAULT_PATH },
    }];
  },
  poll,
  decode: (_device, report) => ({ printer: report }),
});

export async function run(ctx) {
  await printers(ctx);
}
