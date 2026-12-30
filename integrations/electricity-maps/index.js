// Electricity Maps API v5: https://app.electricitymaps.com/docs
// OpenAPI: https://api.electricitymaps.com/v5/openapi.json
// v3 and its power-breakdown route are retired for new keys, so renewable and
// carbon-free shares come from their own v5 routes.
export const spec = {
  id: "electricity-maps",
  name: "Electricity Maps",
  category: "energy",
  summary: "How much carbon the electricity on your local grid produces right now.",
  capabilities: {
    egressHosts: ["api.electricitymaps.com"],
    cloudHttp: {
      baseUrl: "https://api.electricitymaps.com",
      headers: { Accept: "application/json", "auth-token": "secret://api_key" },
    },
  },
  profiles: { grid: ["carbon_intensity"] },
  fields: [
    { key: "zone", label: "Zone", kind: "text", required: true, help: "Your Electricity Maps zone, such as DK-DK2 or DE." },
    { key: "api_key", label: "API key", kind: "secret", required: true, help: "From your Electricity Maps account." },
    { key: "include_mix", label: "Include renewable and fossil-free shares", kind: "toggle",
      help: "Uses two more API requests per update, if your key allows them." },
    { key: "poll_interval_secs", label: "Update interval in seconds", kind: "number",
      help: "Defaults to 1800. At least 300." },
  ],
};

const ID = "grid";
const ZONE = /^[A-Za-z0-9_-]{2,32}$/;
const MAX_INTENSITY = 5000;
const SHARES = [["renewable-energy", "renewable_percent"], ["carbon-free-energy", "fossil_free_percent"]];
const RETRY_REFUSED_MS = 86400000;

const between = (value, min, max) => typeof value === "number" && Number.isFinite(value) && value >= min && value <= max;
const round1 = n => Math.round(n * 10) / 10;
const latest = (ctx, kind, zone) => ctx.http.fetch({ path: "/v5/" + kind + "/actuals/latest?zone=" + zone });

function parseIntensity(body, zone) {
  const point = body?.data;
  if (!wrath.isRecord(point) || !between(point.value, 0, MAX_INTENSITY)) {
    throw Error("Electricity Maps has no carbon reading for this zone now");
  }
  const fact = {
    zone: typeof body.zone === "string" && ZONE.test(body.zone) ? body.zone : zone,
    carbon_intensity_g_per_kwh: round1(point.value),
  };
  if (typeof point.isEstimated === "boolean") fact.is_estimated = point.isEstimated;
  const at = wrath.instant(point.updatedAt) ?? wrath.instant(point.datetime);
  if (at) fact.updated_at = new Date(at.ms).toISOString();
  return fact;
}

function retryAfter(reply, everyMs) {
  const seconds = Number(wrath.replyHeader(reply, "retry-after"));
  return Number.isFinite(seconds) && seconds > 0 ? Math.min(86400000, Math.max(everyMs, seconds * 1000)) : everyMs;
}

function checkStatus(reply, everyMs) {
  if (reply.ok) return;
  switch (reply.status) {
    case 401: throw wrath.refusal("Electricity Maps refused the API key", { down: true });
    case 403: throw wrath.refusal("This Electricity Maps API key cannot read this zone", { down: true });
    case 400:
    case 404: throw wrath.refusal("Electricity Maps does not serve this zone", { down: true });
    case 429: throw wrath.refusal("Electricity Maps asked to wait before the next update",
      { retryMs: retryAfter(reply, everyMs) });
    default: throw Error("Electricity Maps is unavailable (" + reply.status + ")");
  }
}

export async function run(ctx) {
  const zone = ctx.settings.zone;
  if (typeof zone !== "string" || !ZONE.test(zone)) throw Error("Invalid zone: use 2 to 32 letters, digits, - or _");
  const everyMs = wrath.intervalSetting(ctx.settings, { fallback: 1800, min: 300 });
  const withShares = ctx.settings.include_mix === true;
  const skipUntil = new Map();

  // Shares are optional: a key that lacks them still reports carbon intensity.
  // Returns how long to wait when the service asks for fewer requests.
  async function addShare(fact, kind, field) {
    if (skipUntil.get(kind) > ctx.clock.now()) return;
    let reply;
    try {
      reply = await latest(ctx, kind, zone);
    } catch (failure) {
      return;
    }
    if (reply.status === 429) return retryAfter(reply, everyMs);
    if ([400, 401, 403, 404, 410].includes(reply.status)) {
      skipUntil.set(kind, ctx.clock.now() + RETRY_REFUSED_MS);
      return;
    }
    if (!reply.ok) return;
    let value;
    try {
      value = wrath.replyJson(reply)?.data?.value;
    } catch (failure) {
      return;
    }
    if (between(value, 0, 100)) fact[field] = round1(value);
  }

  await wrath.refreshForever(ctx, { id: ID, name: "Grid carbon " + zone, profile: "grid" }, {
    everyMs,
    read: async () => {
      const reply = await latest(ctx, "carbon-intensity", zone);
      checkStatus(reply, everyMs);
      const fact = parseIntensity(wrath.replyJson(reply), zone);
      let delay = everyMs;
      if (withShares) {
        for (const [kind, field] of SHARES) {
          const wait = await addShare(fact, kind, field);
          if (wait) {
            // The limit is shared by every route: stop now and keep what arrived.
            delay = wait;
            break;
          }
        }
      }
      await ctx.bus.emit(ID, "carbon.intensity", fact);
      return delay;
    },
  });
}
