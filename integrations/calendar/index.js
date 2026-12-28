// RFC 5545 content lines: https://www.rfc-editor.org/rfc/rfc5545#section-3.1
// A named HTTPS server replaces the LAN transport with one exact cloud origin.
export const spec = ({ tls = true, port = 443, authenticated = true, cloudOrigin = null } = {}) => {
  const fields = [
    { key: "host", label: "Server address", kind: "host", required: true },
    { key: "port", label: "Port", kind: "number" },
    { key: "scheme", label: "Connection", kind: "select", options: ["http", "https"] },
    { key: "feed_path", label: "Calendar path", kind: "text", required: true, help: "For example, /calendar.ics." },
  ];
  if (authenticated) fields.push({ key: "token", label: "Access token", kind: "secret", help: "Requires HTTPS." });
  return {
    id: "calendar", name: "Calendar", category: "other",
    summary: "Read events from a calendar feed on your network.",
    capabilities: typeof cloudOrigin === "string"
      ? { cloudHttp: { baseUrl: cloudOrigin, auth: authenticated ? { scheme: "bearer", secret: "token" } : undefined } }
      : { lanHttp: { port, tls: tls || undefined, auth: authenticated ? { scheme: "bearer", secret: "token" } : undefined } },
    profiles: { event: ["calendar_event"], feed: ["calendar_feed"] }, fields,
  };
};

function dateValue(raw) {
  const m = /^(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)(Z?))?$/.exec(raw);
  if (!m) return raw;
  const y = Number(m[1]), month = Number(m[2]), day = Number(m[3]);
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  if (!month || month > 12 || !day || day > [0,31,leap ? 29 : 28,31,30,31,30,31,31,30,31,30,31][month]
      || Number(m[4]) > 23 || Number(m[5]) > 59 || Number(m[6]) > 60) return raw;
  const date = m[1] + "-" + m[2] + "-" + m[3];
  return m[4] ? date + "T" + m[4] + ":" + m[5] + ":" + m[6] + m[7] : date;
}

function text(raw) {
  return [...raw.replace(/\\([nN,;\\])/g, (_, c) => c === "n" || c === "N" ? "\n" : c)
    .replace(/[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, "")].slice(0, 1024).join("");
}

function key(event, dates) {
  const uid = event.uid ?? "";
  const slug = uid.replace(/[^A-Za-z0-9_.-]/g, "").replace(/^\.+/, "").slice(0, 64);
  if (slug && slug === uid) return slug;
  const encoder = new TextEncoder();
  const fingerprint = uid || [event.uid, event.summary, event.location, event.description,
    event.status, dates.start, event.start_tzid, dates.end, event.end_tzid]
    .map(s => s === undefined ? "-|" : encoder.encode(s).length + ":" + s + "|").join("");
  let hash = 14695981039346656037n;
  for (const byte of encoder.encode(fingerprint))
    hash = ((hash ^ BigInt(byte)) * 1099511628211n) & 0xffffffffffffffffn;
  return (slug || "unnamed") + "-" + hash.toString(16).padStart(16, "0");
}

function parse(source) {
  const lines = source.replace(/\r?\n[ \t]/g, "").split(/\r?\n/);
  if (lines.length > 20000) throw Error("Too many calendar lines");
  const events = new Map(), stack = [];
  let event, dates, skipped = 0, complete = false;
  for (const line of lines) {
    if (!line) continue;
    if (line.length > 65536) { skipped++; continue; }
    const parts = [];
    let quote = false, start = 0, value;
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (c === '"') quote = !quote;
      if (quote || (c !== ";" && c !== ":")) continue;
      parts.push(line.slice(start, i));
      start = i + 1;
      if (c === ":") { value = line.slice(start); break; }
      if (parts.length > 32) break;
    }
    if (value === undefined) { skipped++; continue; }
    const name = parts.shift().toUpperCase();
    if (name === "BEGIN") {
      if (stack.length >= 16) throw Error("Calendar nested too deeply");
      stack.push(value.toUpperCase());
      if (stack.length === 2 && stack[0] === "VCALENDAR" && stack[1] === "VEVENT") { event = {}; dates = {}; }
    } else if (name === "END") {
      const kind = stack.pop();
      if (kind !== value.toUpperCase()) throw Error("Unbalanced calendar");
      if (!stack.length && kind === "VCALENDAR") complete = true;
      if (event && stack.length === 1 && kind === "VEVENT") {
        const id = "events/" + key(event, dates);
        if (!events.has(id)) events.set(id, event);
        event = undefined;
      }
    } else if (event && stack.length === 2) {
      const field = name === "DTSTART" ? "start" : name === "DTEND" ? "end" : name.toLowerCase();
      if (!["uid", "summary", "start", "end", "location", "description", "status"].includes(field) || field in event) continue;
      if (value.length > 4096) { skipped++; continue; }
      if (field === "start" || field === "end") {
        dates[field] = text(value);
        event[field] = dateValue(dates[field]);
        if (field === "start") event.all_day = /^\d{4}-\d\d-\d\d$/.test(event.start);
        const zone = parts.find(p => /^TZID=/i.test(p));
        if (zone) event[field + "_tzid"] = text(zone.slice(5).replace(/^"|"$/g, ""));
      } else event[field] = text(value);
    }
  }
  if (!complete || stack.length) throw Error("Incomplete calendar");
  return { events, skipped };
}

const MAX_EVENTS_PER_POLL = 2000;
const MAX_MOUNTED_EVENTS = 4096;
const MAX_KNOWN_EVENTS = 16384;
const MAX_PAYLOAD_BYTES = 16 * 1024;
const DEFAULT_LIMITS = Object.freeze({
  maxPerPoll: MAX_EVENTS_PER_POLL,
  maxMounted: MAX_MOUNTED_EVENTS,
  maxKnown: MAX_KNOWN_EVENTS,
  maxPayloadBytes: MAX_PAYLOAD_BYTES,
});
const UNSENT_MOUNTED = Object.freeze({ kind: "mounted", sentPayload: null });
const EMPTY_EFFECTS = Object.freeze([]);
const DOWN_EFFECTS = Object.freeze([Object.freeze({ kind: "emit_availability", status: "down" })]);

function exceedsUtf8Limit(value, limit, encoder) {
  if (value.length > limit) return true;
  if (value.length * 3 <= limit) return false;
  return encoder.encode(value).length > limit;
}

function cloneMap(source) {
  const copy = new Map();
  for (const [id, value] of source) copy.set(id, value);
  return copy;
}

function cloneSet(source) {
  const copy = new Set();
  for (const id of source) copy.add(id);
  return copy;
}

// Pure per-event lifecycle reducer for the calendar feed.
// State:
//   mounted: Map<id, { kind: "mounted", sentPayload: string | null }>
//   known:   Set<id> (only admitted event ids)
// Invariants:
//   - mounted keys are a subset of known (only ids admitted by feed_parsed may mount).
//   - mounted.has(id) iff the host confirmed mount and has not confirmed unmount.
//   - sentPayload !== null implies mounted.has(id) and typeof sentPayload === "string".
//   - mounted.size <= maxMounted and known.size <= maxKnown.
function initialCalendarState() {
  return Object.freeze({ mounted: new Map(), known: new Set() });
}

function reconcileFeed(state, events, skipped, limits) {
  const { maxPerPoll, maxMounted, maxKnown, maxPayloadBytes } = limits;
  const encoder = new TextEncoder();
  const accepted = new Map();
  const toRemove = [];
  let pendingNew = 0;
  let complete = false;

  // A complete feed removes absent mounted events before mounting new ones,
  // so a full mounted set can still rotate to a new complete snapshot.
  if (skipped === 0 && events.size <= maxPerPoll && events.size <= maxMounted) {
    const serialized = new Map();
    let fits = true;
    let newKnown = 0;
    let newMounted = 0;
    for (const [id, event] of events) {
      if (!state.known.has(id)) {
        if (state.known.size + newKnown >= maxKnown) { fits = false; break; }
        newKnown++;
      }
      const payload = JSON.stringify(event);
      if (exceedsUtf8Limit(payload, maxPayloadBytes, encoder)) { fits = false; break; }
      if (!state.mounted.has(id)) newMounted++;
      serialized.set(id, { event, payload });
    }
    if (fits) {
      complete = true;
      for (const [id, item] of serialized) accepted.set(id, item);
      for (const id of state.mounted.keys()) {
        if (!accepted.has(id)) toRemove.push(id);
      }
      pendingNew = newMounted;
    }
  }

  if (!complete) {
    let pendingKnown = 0;
    for (const [id, event] of events) {
      if (accepted.size >= maxPerPoll) break;
      const isMounted = state.mounted.has(id);
      if (!isMounted && state.mounted.size + pendingNew >= maxMounted) continue;
      const isKnown = state.known.has(id);
      if (!isKnown && state.known.size + pendingKnown >= maxKnown) continue;
      const payload = JSON.stringify(event);
      if (exceedsUtf8Limit(payload, maxPayloadBytes, encoder)) continue;
      accepted.set(id, { event, payload });
      if (!isMounted) pendingNew++;
      if (!isKnown) pendingKnown++;
    }
  }

  let nextKnown = state.known;
  for (const id of accepted.keys()) {
    if (!nextKnown.has(id)) {
      if (nextKnown === state.known) nextKnown = cloneSet(state.known);
      nextKnown.add(id);
    }
  }

  const missed = events.size - accepted.size;
  const readComplete = skipped === 0 && missed === 0;
  const retainedMounted = state.mounted.size - toRemove.length;
  const effects = [];

  if (readComplete) {
    for (const id of toRemove) effects.push(Object.freeze({ kind: "remove_event", id }));
  }

  effects.push(Object.freeze({
    kind: "emit_feed",
    summary: Object.freeze({
      status: missed ? "overflow" : skipped ? "truncated" : "ok",
      events: accepted.size,
      skipped_lines: skipped,
      skipped_events: missed,
      tracked_keys: retainedMounted + pendingNew,
      lifetime_keys: nextKnown.size,
      lifetime_budget: maxKnown,
      budget_exhausted: nextKnown.size >= maxKnown,
      read_complete: readComplete,
    }),
  }));

  for (const [id, item] of accepted) {
    const entry = state.mounted.get(id);
    if (entry && entry.sentPayload === item.payload) continue;
    effects.push(Object.freeze({
      kind: "publish_event",
      id,
      event: item.event,
      payload: item.payload,
      needsMount: !entry,
    }));
  }

  effects.push(Object.freeze({ kind: "emit_availability", status: "up" }));
  const nextState = nextKnown === state.known
    ? state
    : Object.freeze({ mounted: state.mounted, known: nextKnown });
  return Object.freeze({ state: nextState, effects: Object.freeze(effects) });
}

function resetSentPayloads(state) {
  const mounted = new Map();
  let changed = false;
  for (const [id, entry] of state.mounted) {
    if (entry.sentPayload !== null) changed = true;
    mounted.set(id, UNSENT_MOUNTED);
  }
  return changed ? Object.freeze({ mounted, known: state.known }) : state;
}

function stepCalendar(state, event, limits = DEFAULT_LIMITS) {
  if (!event || typeof event.kind !== "string") {
    throw new Error("unexpected event: " + event);
  }
  switch (event.kind) {
    case "feed_parsed":
      return reconcileFeed(state, event.events, event.skipped, limits);
    case "mount_ok": {
      if (typeof event.id !== "string" || !state.known.has(event.id)) {
        throw new Error("cannot confirm mount for unadmitted event: " + event.id);
      }
      if (state.mounted.has(event.id)) throw new Error("event already mounted: " + event.id);
      if (state.mounted.size >= limits.maxMounted) throw new Error("mounted event limit exceeded: " + event.id);
      const mounted = cloneMap(state.mounted);
      mounted.set(event.id, UNSENT_MOUNTED);
      return Object.freeze({
        state: Object.freeze({ mounted, known: state.known }),
        effects: EMPTY_EFFECTS,
      });
    }
    case "emit_event_ok": {
      if (typeof event.id !== "string" || !state.mounted.has(event.id)) {
        throw new Error("cannot confirm emit for unmounted event: " + event.id);
      }
      if (typeof event.payload !== "string") {
        throw new Error("cannot confirm emit without string payload: " + event.id);
      }
      const mounted = cloneMap(state.mounted);
      mounted.set(event.id, Object.freeze({ kind: "mounted", sentPayload: event.payload }));
      return Object.freeze({
        state: Object.freeze({ mounted, known: state.known }),
        effects: EMPTY_EFFECTS,
      });
    }
    case "unmount_ok": {
      if (typeof event.id !== "string" || !state.mounted.has(event.id)) {
        throw new Error("cannot confirm unmount for unmounted event: " + event.id);
      }
      const mounted = cloneMap(state.mounted);
      mounted.delete(event.id);
      return Object.freeze({
        state: Object.freeze({ mounted, known: state.known }),
        effects: EMPTY_EFFECTS,
      });
    }
    case "feed_failed":
      return Object.freeze({ state: resetSentPayloads(state), effects: DOWN_EFFECTS });
    default:
      throw new Error("unexpected event: " + event.kind);
  }
}

// Sealed single-owner store that holds and commits state from stepCalendar.
function createCalendarStore({
  maxPerPoll = MAX_EVENTS_PER_POLL,
  maxMounted = MAX_MOUNTED_EVENTS,
  maxKnown = MAX_KNOWN_EVENTS,
  maxPayloadBytes = MAX_PAYLOAD_BYTES,
} = {}) {
  const limits = Object.freeze({ maxPerPoll, maxMounted, maxKnown, maxPayloadBytes });
  let state = initialCalendarState();

  function view() {
    return Object.freeze({ trackedKeys: state.mounted.size, lifetimeKeys: state.known.size });
  }

  function step(event) {
    const next = stepCalendar(state, event, limits);
    state = next.state;
    return next.effects;
  }

  return Object.freeze({ view, step });
}

async function applyEffects(ctx, store, effects) {
  for (const effect of effects) {
    switch (effect.kind) {
      case "remove_event":
        await ctx.bus.emit(effect.id, "calendar.event", { status: "removed" });
        await ctx.bus.unmount(effect.id);
        store.step({ kind: "unmount_ok", id: effect.id });
        break;
      case "emit_feed":
        await ctx.bus.emit("feed", "calendar.feed", effect.summary);
        break;
      case "publish_event":
        if (effect.needsMount) {
          await ctx.bus.mount({ id: effect.id, profile: "event" });
          store.step({ kind: "mount_ok", id: effect.id });
        }
        await ctx.bus.emit(effect.id, "calendar.event", effect.event);
        store.step({ kind: "emit_event_ok", id: effect.id, payload: effect.payload });
        break;
      case "emit_availability":
        await ctx.bus.emit("feed", "availability", { status: effect.status });
        break;
      default:
        throw new Error("unexpected effect: " + effect.kind);
    }
  }
}

export async function run(ctx) {
  const store = createCalendarStore();
  await ctx.bus.mount({ id: "feed", profile: "feed" });
  while (true) {
    try {
      const response = await ctx.http.fetch({ host: ctx.settings.host, path: ctx.settings.feed_path, headers: { Accept: "text/calendar" } });
      if (!response.ok) throw Error("Calendar unavailable");
      const { events, skipped } = parse(response.text);
      await applyEffects(ctx, store, store.step({ kind: "feed_parsed", events, skipped }));
    } catch {
      // Publish every event again once the feed is back.
      await applyEffects(ctx, store, store.step({ kind: "feed_failed" }));
    }
    await ctx.clock.sleep(60000);
  }
}
