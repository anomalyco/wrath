// Forecast.Solar public estimate API: https://doc.forecast.solar/api:estimate
// Limits and guidance: https://doc.forecast.solar/api and https://doc.forecast.solar/for_developers
// Paid keys travel in the URL path, where the hub cannot insert a sealed secret,
// so only the free public endpoint is used.
// Forecasts go to `solar.forecast` only. The measured energy readings (`power`,
// `energy`, `energy_daily`) feed the home's real totals and never receive them.
export const spec = {
  id: "forecast-solar",
  name: "Forecast.Solar",
  category: "energy",
  summary: "Expected solar output now, for the rest of today and for tomorrow.",
  capabilities: {
    egressHosts: ["api.forecast.solar"],
    cloudHttp: {
      baseUrl: "https://api.forecast.solar",
      headers: { Accept: "application/json", "User-Agent": "wrath" },
      query: { time: "iso8601" },
    },
  },
  profiles: { forecast: ["solar_forecast"] },
  fields: [
    { key: "name", label: "Name", kind: "text", help: "Defaults to Solar forecast." },
    { key: "latitude", label: "Latitude", kind: "number", required: true, help: "From -90 to 90, such as 51.15." },
    { key: "longitude", label: "Longitude", kind: "number", required: true, help: "From -180 to 180, such as 10.45." },
    { key: "declination", label: "Tilt", kind: "number", required: true, help: "Degrees from flat (0) to upright (90)." },
    { key: "azimuth", label: "Direction", kind: "number", required: true,
      help: "Degrees: 0 is south, -90 east, 90 west, and -180 or 180 north." },
    { key: "kwp", label: "Peak power in kW", kind: "number", required: true, help: "Total rated output of the panels." },
    { key: "poll_interval_secs", label: "Update interval in seconds", kind: "number",
      help: "Defaults to 3600. At least 900." },
  ],
};

const ID = "forecast";
const MINUTE = 60000, HOUR = 60 * MINUTE, DAY = 24 * HOUR;
const MIN_INTERVAL = 15 * MINUTE;
const RECOMPUTE = 15 * MINUTE;
const CACHE_KEY = "forecast";
// Four times the largest plane the form accepts, and a full day of it.
const MAX_WATTS = 4e7, MAX_WH = 1e9, MAX_POINTS = 200, MAX_DAYS = 9;

// Plain decimal text, never exponent notation. The API works to 0.0001 degrees
// and whole degrees of tilt and direction.
function decimal(value, places) {
  const scale = 10 ** places;
  return String(Math.round(value * scale) / scale || 0);
}

function estimatePath(settings) {
  const read = (key, min, max) => wrath.numberSetting(settings, key, { min, max });
  const latitude = read("latitude", -90, 90);
  const longitude = read("longitude", -180, 180);
  const declination = read("declination", 0, 90);
  const azimuth = read("azimuth", -180, 180);
  const kwp = read("kwp", 0, 10000);
  if (!(kwp > 0)) throw Error("Invalid setting kwp: expected a number above 0");
  return "/estimate/" + [decimal(latitude, 4), decimal(longitude, 4), decimal(declination, 0),
    decimal(azimuth, 0), decimal(Math.max(kwp, 0.001), 3)].join("/");
}

const amount = (value, max) => typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= max;
const iso = ms => new Date(ms).toISOString();
const dateAt = (ms, offsetMs) => iso(ms + offsetMs).slice(0, 10);
const kwh = wh => Math.round(wh) / 1000;

function series(map, max) {
  if (!wrath.isRecord(map)) throw Error("Forecast.Solar sent no forecast");
  const rows = Object.keys(map);
  if (rows.length > MAX_POINTS) throw Error("Forecast.Solar sent too many values");
  return rows.map(key => {
    const at = wrath.instant(key);
    if (!at || !amount(map[key], max)) throw Error("Forecast.Solar sent an invalid value");
    return [at.ms, map[key]];
  }).sort((a, b) => a[0] - b[0]);
}

function parseForecast(body) {
  const result = body?.result;
  if (!wrath.isRecord(result) || (body.message?.code ?? 0) !== 0 || !wrath.isRecord(result.watt_hours_day)) {
    throw Error("Forecast.Solar sent no forecast");
  }
  const days = {};
  const dates = Object.keys(result.watt_hours_day);
  if (!dates.length || dates.length > MAX_DAYS) throw Error("Forecast.Solar sent no daily totals");
  for (const date of dates) {
    const total = result.watt_hours_day[date];
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !amount(total, MAX_WH)) throw Error("Forecast.Solar sent an invalid total");
    days[date] = total;
  }
  const watts = series(result.watts, MAX_WATTS);
  const place = wrath.instant(body.message?.info?.time)
    ?? (watts.length ? wrath.instant(Object.keys(result.watts)[0]) : undefined);
  if (!place) throw Error("Forecast.Solar sent no local time");
  return { watts, periods: series(result.watt_hours_period, MAX_WH), days, offsetMs: place.offsetMs };
}

// Each value covers the period that ends at its time. The first value of a day
// marks sunrise and a gap spans the night, where nothing is expected.
function inDaylight(points, i) {
  return i > 0 && points[i][0] - points[i - 1][0] <= 2 * HOUR;
}

function summarise(forecast, now, fetchedAt) {
  const { watts, periods, days, offsetMs } = forecast;
  const date = dateAt(now, offsetMs);
  if (!amount(days[date], MAX_WH)) return undefined;
  const today = points => points.filter(([at]) => dateAt(at, offsetMs) === date);

  const power = today(watts);
  const current = power.findIndex(([at]) => at > now);
  let peak;
  for (const [at, value] of power) if (value > 0 && (!peak || value > peak[1])) peak = [at, value];

  const energy = today(periods);
  let left = 0;
  energy.forEach(([at, wh], i) => {
    if (at <= now) return;
    const start = inDaylight(energy, i) ? energy[i - 1][0] : at;
    left += now > start ? wh * (at - now) / (at - start) : wh;
  });

  const fact = {
    date,
    power_w: current > 0 && inDaylight(power, current) ? Math.round(power[current][1]) : 0,
    today_kwh: kwh(days[date]),
    remaining_today_kwh: kwh(Math.min(left, MAX_WH)),
    updated_at: iso(fetchedAt),
  };
  const noon = Date.parse(date + "T12:00:00Z");
  const tomorrow = days[iso(noon + DAY).slice(0, 10)];
  if (amount(tomorrow, MAX_WH)) fact.tomorrow_kwh = kwh(tomorrow);
  if (peak) {
    fact.peak_w = Math.round(peak[1]);
    fact.peak_at = iso(peak[0]);
  }
  return fact;
}

function retryAfter(reply, now) {
  let at = wrath.instant(wrath.replyHeader(reply, "x-ratelimit-retry-at"));
  if (!at) {
    try { at = wrath.instant(reply.json()?.message?.ratelimit?.["retry-at"]); } catch (failure) { at = undefined; }
  }
  const reset = Number(wrath.replyHeader(reply, "x-ratelimit-reset"));
  const wait = at ? at.ms - now : reset > 0 ? reset * 1000 : HOUR;
  return Math.min(2 * HOUR, Math.max(MIN_INTERVAL, wait));
}

export async function run(ctx) {
  const path = estimatePath(ctx.settings);
  const everyMs = wrath.intervalSetting(ctx.settings, { fallback: 3600, min: 900 });
  const name = (typeof ctx.settings.name === "string" && ctx.settings.name.trim().slice(0, 64)) || "Solar forecast";

  // The public limit is 12 requests an hour. Keep the last answer and the next
  // allowed time across restarts. Times far ahead mean the clock moved back.
  const saved = await ctx.kv.get(CACHE_KEY);
  const started = ctx.clock.now();
  const usable = f => wrath.isRecord(f) && Array.isArray(f.watts) && Array.isArray(f.periods)
    && wrath.isRecord(f.days) && Number.isFinite(f.offsetMs);
  let cached = saved?.path === path && usable(saved.forecast) && saved.fetchedAt <= started ? saved : undefined;
  let blockedUntil = saved?.blockedUntil > started && saved.blockedUntil <= started + 2 * HOUR ? saved.blockedUntil : 0;
  const freshUntil = () => cached ? cached.fetchedAt + everyMs : 0;
  let nextFetch = Math.max(blockedUntil, freshUntil());

  const remember = async () => {
    try {
      await ctx.kv.set(CACHE_KEY, { ...(cached || {}), blockedUntil });
    } catch (failure) {
      ctx.log?.debug("could not keep the forecast");
    }
  };

  const publish = async () => {
    const fact = cached && summarise(cached.forecast, ctx.clock.now(), cached.fetchedAt);
    if (fact) await ctx.bus.emit(ID, "solar.forecast", fact);
    return fact;
  };

  async function fetchForecast() {
    const now = ctx.clock.now();
    nextFetch = now + everyMs;
    const reply = await ctx.http.fetch({ path });
    if (reply.status === 429) {
      blockedUntil = now + retryAfter(reply, now);
      nextFetch = Math.max(blockedUntil, now + everyMs);
      await remember();
      throw wrath.refusal("Forecast.Solar asked to wait before the next update", { retryMs: nextFetch - now });
    }
    if (reply.status === 400 || reply.status === 404 || reply.status === 422) {
      throw wrath.refusal("Forecast.Solar refused this location or panel setup", { down: true });
    }
    if (!reply.ok) throw Error("Forecast.Solar is unavailable (" + reply.status + ")");
    const body = wrath.replyJson(reply);
    const forecast = parseForecast(body);
    cached = { path, fetchedAt: now, forecast };
    blockedUntil = body.message?.ratelimit?.remaining === 0 ? now + HOUR : 0;
    nextFetch = Math.max(blockedUntil, now + everyMs);
    await remember();
    return nextFetch - now;
  }

  await wrath.refreshForever(ctx, { id: ID, name, profile: "forecast" }, {
    everyMs,
    read: async () => {
      const now = ctx.clock.now();
      if (now < nextFetch) {
        if (await publish()) return nextFetch - now;
        throw wrath.refusal("Waiting for the Forecast.Solar request limit", { retryMs: nextFetch - now });
      }
      const delay = await fetchForecast();
      if (!(await publish())) throw Error("Forecast.Solar sent no forecast for today");
      return delay;
    },
    idle: async () => {
      await publish();
      return RECOMPUTE;
    },
  });
}