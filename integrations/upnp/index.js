// UPnP InternetGatewayDevice v1/v2: https://openconnectivity.org/developer/specifications/upnp-resources/upnp/
export const spec = ({ port = 5000 } = {}) => ({
  id: "upnp",
  name: "UPnP router stats",
  category: "sensors",
  summary: "Read WAN link status, external address and traffic rates from a UPnP router.",
  capabilities: { lanHttp: { port } },
  // Manual setup only: reaches just the routers listed in settings.
  discovery: { targetsField: "devices", every_secs: 300 },
  profiles: { gateway: ["router_stats"] },
  fields: [{
    key: "devices",
    label: "Routers",
    kind: "group",
    required: true,
    items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "port", label: "Port", kind: "number", help: "Defaults to 5000." },
      { key: "description_path", label: "Description path", kind: "text", help: "Defaults to /rootDesc.xml." },
    ],
  }],
});

const DEFAULT_DESC = "/rootDesc.xml";
const COMMON_URN = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1";
const WAN_URNS = [
  "urn:schemas-upnp-org:service:WANIPConnection:2",
  "urn:schemas-upnp-org:service:WANIPConnection:1",
  "urn:schemas-upnp-org:service:WANPPPConnection:1",
];
const OPTIONAL_COUNTERS = [
  ["GetTotalBytesReceived", "NewTotalBytesReceived", "rx_bytes"],
  ["GetTotalBytesSent", "NewTotalBytesSent", "tx_bytes"],
  ["GetTotalPacketsReceived", "NewTotalPacketsReceived", "rx_packets"],
  ["GetTotalPacketsSent", "NewTotalPacketsSent", "tx_packets"],
];
const U32_MOD = 0x100000000;
const MAX_RATE_BYTES_PER_SEC = 12500000000; // 100 Gbps
const { tag, blocks, safePath, resolvePath } = wrath.upnp;

function parseDescription(xml, basePath) {
  if (typeof xml !== "string" || !/<(?:[A-Za-z0-9_-]+:)?device[\s>]/.test(xml)) {
    throw Error("Invalid router description");
  }
  const friendlyName = tag(xml, "friendlyName").replace(/[\x00-\x1f\x7f]/g, "").slice(0, 128);
  const found = new Map();
  for (const block of blocks(xml, "service", 64)) {
    const serviceType = tag(block, "serviceType");
    if (serviceType !== COMMON_URN && !WAN_URNS.includes(serviceType)) continue;
    const controlUrl = resolvePath(tag(block, "controlURL"), basePath);
    if (!found.has(serviceType)) found.set(serviceType, { urn: serviceType, path: controlUrl });
  }
  const common = found.get(COMMON_URN) || null;
  let wan = null;
  for (const urn of WAN_URNS) {
    if (found.has(urn)) {
      wan = found.get(urn);
      break;
    }
  }
  if (!wan && !common) throw Error("No UPnP gateway service found");
  return { friendlyName, common, wan };
}

async function soap(ctx, host, service, action) {
  const body = '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">' +
    '<s:Body><u:' + action + ' xmlns:u="' + service.urn + '"></u:' + action + '></s:Body></s:Envelope>';
  const reply = await ctx.http.fetch({
    host,
    method: "POST",
    path: service.path,
    headers: {
      SOAPACTION: '"' + service.urn + "#" + action + '"',
      "Content-Type": 'text/xml; charset="utf-8"',
    },
    body,
  });
  if (!reply.ok || /<(?:[A-Za-z0-9_-]+:)?Fault[\s>]/.test(reply.text)) {
    throw Error("Router request failed");
  }
  return reply.text;
}

function uint(text) {
  if (!/^\d{1,16}$/.test(text)) return undefined;
  const n = Number(text);
  return Number.isSafeInteger(n) && n >= 0 ? n : undefined;
}

function validIp(text) {
  if (!text || text.length > 45) return undefined;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(text)) {
    return text.split(".").every(part => Number(part) <= 255) ? text : undefined;
  }
  if (text.includes(":") && /^[0-9a-fA-F:]+$/.test(text)) return text;
  return undefined;
}

function counterRate(prev, curr, dtSecs, maxLinkBps, rebooted) {
  if (rebooted || prev === undefined || curr === undefined) return undefined;
  if (!Number.isFinite(dtSecs) || dtSecs <= 0) return undefined;
  let delta;
  if (curr >= prev) {
    delta = curr - prev;
  } else {
    // Handle 32-bit unsigned counter wraparound; ignore 64-bit resets and large
    // backward jumps that indicate a router reboot or counter reset.
    if (prev >= U32_MOD || curr >= U32_MOD) return undefined;
    delta = (U32_MOD - prev) + curr;
    if (delta > U32_MOD / 2) return undefined;
  }
  const rate = delta / dtSecs;
  if (!Number.isFinite(rate) || rate < 0 || rate > MAX_RATE_BYTES_PER_SEC) return undefined;
  if (maxLinkBps !== undefined && maxLinkBps > 0 && rate > (maxLinkBps / 8) * 1.5) {
    return undefined;
  }
  return Math.round(rate * 100) / 100;
}

const stateById = new Map();

function configuredEntry(ctx, target) {
  const list = Array.isArray(ctx.settings?.devices) ? ctx.settings.devices : [];
  return list.find(d => d.host === target.host && (!d.name || d.name === target.name))
    || list.find(d => d.host === target.host);
}

async function poll(device, ctx) {
  const state = stateById.get(device.id);
  const host = device.host;
  const descPath = safePath(device.data.descriptionPath, DEFAULT_DESC);
  if (!state.services) {
    const reply = await ctx.http.fetch({ host, path: descPath });
    if (!reply.ok) throw Error("Router description unavailable");
    state.services = parseDescription(reply.text, descPath);
    if (!device.data.hasCustomName && state.services.friendlyName && !state.named) {
      await ctx.bus.emit(device.id, "name", { name: state.services.friendlyName });
      state.named = true;
    }
  }
  const { wan, common } = state.services;
  const report = {};
  try {
    if (wan) {
      const statusXml = await soap(ctx, host, wan, "GetStatusInfo");
      const status = tag(statusXml, "NewConnectionStatus").replace(/[\x00-\x1f\x7f]/g, "").slice(0, 64);
      if (!status) throw Error("Missing connection status");
      report.connection_status = status;
      report.connected = status === "Connected";
      const lastErr = tag(statusXml, "NewLastConnectionError").replace(/[\x00-\x1f\x7f]/g, "").slice(0, 64);
      if (lastErr) report.last_error = lastErr;
      const uptime = uint(tag(statusXml, "NewUptime"));
      if (uptime !== undefined) report.uptime_secs = uptime;
      try {
        const ip = validIp(tag(await soap(ctx, host, wan, "GetExternalIPAddress"), "NewExternalIPAddress"));
        if (ip) report.external_ip = ip;
      } catch (err) {
        wrath.rethrowBug(err);
        // Some routers omit or restrict external IP lookup.
      }
    }
    if (common) {
      const linkXml = await soap(ctx, host, common, "GetCommonLinkProperties");
      const access = tag(linkXml, "NewWANAccessType").replace(/[\x00-\x1f\x7f]/g, "").slice(0, 32);
      if (access) report.wan_access_type = access;
      const phys = tag(linkXml, "NewPhysicalLinkStatus").replace(/[\x00-\x1f\x7f]/g, "").slice(0, 32);
      if (phys) report.physical_link_status = phys;
      const downMax = uint(tag(linkXml, "NewLayer1DownstreamMaxBitRate"));
      if (downMax !== undefined) report.max_downstream_bps = downMax;
      const upMax = uint(tag(linkXml, "NewLayer1UpstreamMaxBitRate"));
      if (upMax !== undefined) report.max_upstream_bps = upMax;

      for (const [action, field, key] of OPTIONAL_COUNTERS) {
        try {
          const value = uint(tag(await soap(ctx, host, common, action), field));
          if (value !== undefined) report[key] = value;
        } catch (err) {
          wrath.rethrowBug(err);
          // Byte and packet counters are optional in WANCommonInterfaceConfig:1.
        }
      }
    }
  } catch (err) {
    // Re-read the description on the next poll in case the router restarted.
    state.services = null;
    throw err;
  }

  if (!report.connection_status) {
    report.connection_status = report.physical_link_status || "Unknown";
  }

  const now = ctx.clock.now();
  const prev = state.prev;
  if (prev) {
    const dt = (now - prev.at) / 1000;
    const rebooted = prev.uptime !== undefined && report.uptime_secs !== undefined && report.uptime_secs < prev.uptime;
    const rxRate = counterRate(prev.rx, report.rx_bytes, dt, report.max_downstream_bps, rebooted);
    if (rxRate !== undefined) report.rx_bytes_per_sec = rxRate;
    const txRate = counterRate(prev.tx, report.tx_bytes, dt, report.max_upstream_bps, rebooted);
    if (txRate !== undefined) report.tx_bytes_per_sec = txRate;
  }
  state.prev = { at: now, rx: report.rx_bytes, tx: report.tx_bytes, uptime: report.uptime_secs };
  return report;
}

const gateways = wrath.definePollingIntegration({
  pollEveryMs: 15000,
  downAfter: 3,
  discover: async (ctx, target) => {
    const entry = configuredEntry(ctx, target);
    const descriptionPath = entry?.description_path || DEFAULT_DESC;
    const hasCustomName = typeof entry?.name === "string" && entry.name.trim().length > 0;
    const label = (hasCustomName ? entry.name.trim() : "") || target.name || target.host;
    const id = wrath.deviceId(label);
    if (!stateById.has(id)) stateById.set(id, { services: null, prev: null, named: false });
    return [{
      id,
      name: label,
      profile: "gateway",
      data: { descriptionPath, hasCustomName },
    }];
  },
  poll,
  decode: (_device, report) => ({ "router.stats": report }),
});

export async function run(ctx) {
  await gateways(ctx);
}
