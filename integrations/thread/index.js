// OpenThread Border Router REST API: https://openthread.io/reference/rest
export const spec = ({ port = 8081 } = {}) => ({
  id: "thread",
  name: "Thread",
  category: "hubs",
  summary: "Read Thread network state, channel and router count from an OpenThread Border Router.",
  capabilities: { lanHttp: { port } },
  // Manual setup only: reaches just the border routers listed in settings.
  discovery: { targetsField: "devices", every_secs: 300 },
  profiles: { router: ["thread_router"] },
  fields: [{
    key: "devices",
    label: "Border routers",
    kind: "group",
    required: true,
    items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "port", label: "Port", kind: "number", help: "Defaults to 8081." },
    ],
  }],
});

const STATES = new Set(["disabled", "detached", "child", "router", "leader"]);
const JSON_HEADERS = { Accept: "application/json" };

function cleanText(value, max) {
  if (typeof value !== "string") return undefined;
  const trimmed = value.replace(/[\x00-\x1f\x7f]/g, "").trim();
  return trimmed ? trimmed.slice(0, max) : undefined;
}

function hex16(value) {
  let n;
  if (typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 0xffff) {
    n = value;
  } else if (typeof value === "string" && /^(?:0x)?[0-9a-fA-F]{1,4}$/.test(value.trim())) {
    const raw = value.trim().replace(/^0x/i, "");
    n = parseInt(raw, 16);
  } else {
    return undefined;
  }
  return "0x" + n.toString(16).padStart(4, "0");
}

function intInRange(value, min, max) {
  return typeof value === "number" && Number.isInteger(value) && value >= min && value <= max
    ? value
    : undefined;
}

async function getJson(ctx, host, path, required) {
  let reply;
  try {
    reply = await ctx.http.fetch({ host, path, headers: JSON_HEADERS });
  } catch {
    if (required) throw Error("Border router unavailable");
    return undefined;
  }
  if (!reply.ok) {
    if (required) throw Error("Border router unavailable");
    return undefined;
  }
  try {
    return reply.json();
  } catch {
    if (required) throw Error("Invalid border router response");
    return undefined;
  }
}

async function poll(device, ctx) {
  const host = device.host;
  const node = await getJson(ctx, host, "/node", true);
  if (!node || typeof node !== "object" || Array.isArray(node)) {
    throw Error("Invalid border router response");
  }
  const stateRaw = await getJson(ctx, host, "/node/state", true);
  const numRouters = await getJson(ctx, host, "/node/num-of-router", false);
  const leaderData = await getJson(ctx, host, "/node/leader-data", false);
  // Best-effort: ignore raw hex TLV replies and never keep or log NetworkKey or PSKc.
  const datasetRaw = await getJson(ctx, host, "/node/dataset/active", false);
  const dataset = datasetRaw && typeof datasetRaw === "object" && !Array.isArray(datasetRaw)
    ? {
        networkName: datasetRaw.NetworkName,
        extPanId: datasetRaw.ExtPanId,
        panId: datasetRaw.PanId,
        channel: datasetRaw.Channel,
      }
    : {};
  return { node, stateRaw, numRouters, leaderData, dataset };
}

function decode(_device, sample) {
  const { node, stateRaw, numRouters, leaderData, dataset } = sample;
  const candidate = typeof stateRaw === "string" ? stateRaw : node.State;
  const state = typeof candidate === "string" ? candidate.trim().toLowerCase() : "";
  if (!STATES.has(state)) throw Error("Invalid Thread state");

  const report = { state };
  const networkName = cleanText(dataset.networkName ?? node.NetworkName, 64);
  if (networkName) report.network_name = networkName;

  const extPan = dataset.extPanId ?? node.ExtPanId;
  if (typeof extPan === "string" && /^[0-9a-fA-F]{16}$/.test(extPan.trim())) {
    report.ext_pan_id = extPan.trim().toLowerCase();
  }

  const panId = hex16(dataset.panId ?? node.PanId);
  if (panId) report.pan_id = panId;

  const channel = intInRange(dataset.channel ?? node.Channel, 11, 26);
  if (channel !== undefined) report.channel = channel;

  const rloc16 = hex16(node.Rloc16);
  if (rloc16) report.rloc16 = rloc16;

  const routerCount = intInRange(numRouters ?? node.NumOfRouter, 0, 64);
  if (routerCount !== undefined) report.router_count = routerCount;

  const leader = leaderData && typeof leaderData === "object" ? leaderData : node.LeaderData;
  const partitionId = intInRange(leader?.PartitionId, 0, 0xffffffff);
  if (partitionId !== undefined) report.partition_id = partitionId;

  if (typeof node.BaId === "string" && /^[0-9a-fA-F]{1,64}$/.test(node.BaId.trim())) {
    report.border_agent_id = node.BaId.trim().toLowerCase();
  }

  const version = cleanText(node.Version, 128);
  if (version) report.version = version;

  return { "thread.router": report };
}

const routers = wrath.definePollingIntegration({
  pollEveryMs: 30000,
  downAfter: 3,
  discover: async (_ctx, target) => {
    const label = target.name || target.host;
    return [{ id: wrath.deviceId(label), name: label, profile: "router", data: {} }];
  },
  poll,
  decode,
});

export async function run(ctx) {
  await routers(ctx);
}
