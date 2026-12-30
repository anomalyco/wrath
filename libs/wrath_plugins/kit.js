// wrath:kit. The host owns the sockets, timers, device identities and credentials.
// This library owns the polling schedule and the integration's device records.
if (ctx.http) {
    const request = ctx.http.fetch;
    ctx.http.fetch = async function (options) {
        const reply = await request(options);
        reply.ok = reply.status >= 200 && reply.status < 300;
        reply.json = () => JSON.parse(reply.text);
        return reply;
    };
}

const wrath = (() => {
    // Keep the same path as the manifest engine for existing installations.
    // Two different external ids may have the same normalized or truncated form.
    const paths = new Map();
    const used = new Set(["connection"]);
    function deviceId(raw) {
        const id = String(raw);
        if (paths.has(id)) return paths.get(id);
        if (paths.size >= 256) throw new Error("device limit");
        let stem = id.toLowerCase().replace(/[^a-z0-9]+/g, "-")
            .replace(/^-/, "").slice(0, 48).replace(/-$/, "");
        if (!/^[a-z]/.test(stem)) stem = ("d-" + stem).replace(/-$/, "").slice(0, 48);
        let path = stem;
        for (let n = 2; used.has(path); n++) {
            const suffix = "-" + n;
            path = stem.slice(0, 48 - suffix.length).replace(/-$/, "") + suffix;
        }
        paths.set(id, path);
        used.add(path);
        return path;
    }

    // Camera names can repeat. Preserve each recorder's camera id as the
    // tie-breaker so two lenses never publish to the same Thing.
    function cameraId(cameras, key, name, fallback) {
        const base = String(name || key).replace(/[^A-Za-z0-9]+/g, "-").toLowerCase()
            .replace(/^-/, "").slice(0, 48).replace(/-$/, "") || fallback;
        const short = key.replace(/[^A-Za-z0-9]/g, "").toLowerCase().slice(0, 6) || "id";
        const taken = new Set([...cameras.values()].map(c => c.slug));
        for (let n = 0; n < 8; n++) {
            const slug = n ? base + "-" + short + "-" + n : base;
            if (!taken.has(slug)) return slug;
        }
    }

    // A mistake in the script itself must not be swallowed like a device failure.
    function rethrowBug(err) {
        if (err instanceof ReferenceError || err instanceof TypeError || err instanceof SyntaxError
            || err instanceof RangeError || err instanceof URIError) {
            throw err;
        }
    }

    function errMessage(err) {
        return err && typeof err.message === "string"
            ? `${err.name || "Error"}: ${err.message}`
            : String(err);
    }

    function backoff(attempt, initial = 1000, limit = 60000) {
        return Math.min(limit, initial * 2 ** Math.min(30, Math.max(0, attempt)));
    }

    function rgbToHs(r, g, b) {
        if (typeof r === "object") {
            b = r.b;
            g = r.g;
            r = r.r;
        }
        const high = Math.max(r, g, b);
        const low = Math.min(r, g, b);
        const span = high - low;
        if (span === 0) return { hue: 0, saturation: 0 };
        let section;
        if (high === r) section = (g - b) / span;
        else if (high === g) section = (b - r) / span + 2;
        else section = (r - g) / span + 4;
        return {
            hue: (section * 60 + 360) % 360,
            saturation: span / high,
        };
    }

    // Treat each reading independently. Zero kelvin means RGB mode.
    function lightReadings(percent, kelvin, rgb) {
        const facts = {};
        if (Number.isFinite(percent)) facts.brightness = { level: Math.max(0, Math.min(100, percent)) / 100 };
        if (Number.isFinite(kelvin) && kelvin > 0) {
            facts.color_temp = { kelvin: Math.max(1000, Math.min(20000, Math.round(kelvin))) };
        }
        if (rgb && [rgb.r, rgb.g, rgb.b].every(Number.isFinite)) {
            const byte = n => Math.max(0, Math.min(255, n));
            facts.color = rgbToHs(byte(rgb.r), byte(rgb.g), byte(rgb.b));
        }
        return facts;
    }

    function hsToRgb(hue, saturation) {
        if (typeof hue === "object") {
            saturation = hue.saturation;
            hue = hue.hue;
        }
        const h = ((hue % 360) + 360) % 360 / 60;
        const s = Math.min(1, Math.max(0, saturation));
        function channel(offset) {
            const k = (h + offset) % 6;
            const fraction = Math.max(0, Math.min(1, k, 4 - k));
            return Math.round(255 * (1 - s * fraction));
        }
        return { r: channel(5), g: channel(3), b: channel(1) };
    }

    function kelvinToMireds(kelvin) {
        if (!(kelvin > 0)) throw new RangeError("expected positive kelvin");
        return Math.round(1000000 / kelvin);
    }

    // A read-back may still describe the previous state. Write exactly once.
    async function confirmAfterWrite(ctx, write, read, matches, attempts = 2, gapMs = 100) {
        await write();
        for (let i = 0; i < attempts; i++) {
            if (i > 0) await ctx.clock.sleep(gapMs);
            const state = await read();
            if (matches(state)) return state;
        }
        throw new Error("write not confirmed");
    }

    // Match the sender as well as the protocol response. An acknowledgement or
    // a late discovery datagram may be ahead of the requested state.
    async function udpRequest(ctx, host, bytes, decode) {
        await ctx.udp.send({ host, bytes });
        for (let i = 0; i < 16; i++) {
            const reply = await ctx.udp.recv();
            if (reply.host !== host) continue;
            const result = decode(reply);
            if (result != null) return result;
        }
        throw new Error("no matching datagram");
    }

    async function discoverUdp(ctx, bytes, identify) {
        const names = new Map(ctx.targets.map(t => [t.host, t.name]));
        const pending = new Set();
        for (const host of names.keys()) {
            try {
                await ctx.udp.send({ host, bytes });
                pending.add(host);
            } catch (failure) {
                // Other configured devices may still be reachable.
            }
        }
        if (ctx.udp.broadcast) {
            try {
                await ctx.udp.broadcast({ bytes });
            } catch (failure) {
                if (!pending.size) throw failure;
            }
        }
        const found = new Map();
        for (let i = 0; i < 256 && (ctx.udp.broadcast || pending.size); i++) {
            let reply;
            try {
                reply = await ctx.udp.recv();
            } catch (failure) {
                break;
            }
            const host = reply.host;
            if (!ctx.udp.broadcast && !pending.has(host)) continue;
            try {
                for (const record of identify(reply)) {
                    const id = deviceId(record.id);
                    const name = record.name || names.get(host) || String(record.id);
                    found.set(id, { ...record, id, name, host });
                    pending.delete(host);
                }
            } catch (failure) {
                // Ignore unrelated or malformed replies.
            }
        }
        return [...found.values()];
    }

    function definePollingIntegration(options) {
        const { discover, discoverAll, poll, decode, actuate } = options;
        const discoveryMs = (spec.discovery?.every_secs ?? 300) * 1000;
        const interval = options.pollEveryMs ?? 30000;
        if (!Number.isInteger(interval) || interval < 100 || interval > 86400000) {
            throw new RangeError("invalid polling interval");
        }

        return async function run(ctx) {
            const devices = new Map();
            const sources = new Map();
            const retries = new Map();

            async function read(device, confirming = false) {
                const request = await poll(device, ctx, confirming);
                // HTTP polls may return a request descriptor. A custom poll can
                // also do its own exchange and return the reply to decode.
                const reply = ctx.http && request?.path
                    ? await ctx.http.fetch(request)
                    : request;
                if (reply?.ok === false) throw new Error("poll failed");
                // A decoder may return nothing for a reply it does not recognise.
                const facts = (await decode(device, reply)) ?? {};
                let confirmed = false;
                for (const name of Object.keys(facts)) {
                    const accepted = await ctx.bus.emit(device.id, name, facts[name]);
                    if (accepted) confirmed = true;
                }
                if (!facts.availability) await ctx.bus.emit(device.id, "availability", { status: "up" });
                return confirmed;
            }

            async function refresh(device) {
                const retry = retries.get(device.id);
                if (retry && retry.after > ctx.clock.now()) return;
                try {
                    await read(device);
                    retries.delete(device.id);
                } catch (failure) {
                    const count = retry ? retry.count + 1 : 1;
                    if (count === (options.downAfter ?? 3)) {
                        await ctx.bus.emit(device.id, "availability", { status: "down" });
                    }
                    retries.set(device.id, {
                        count,
                        after: ctx.clock.now() + backoff(count, interval, 1800000),
                    });
                }
            }

            async function add(target, fingerprint) {
                let found;
                if (discoverAll && target.host) {
                    // Scope a passive probe to the advertised endpoint. A delayed
                    // reply from another host must not inherit this fingerprint.
                    const configured = ctx.targets.find(t => t.host === target.host);
                    const probe = { ...ctx, targets: [configured ?? { host: target.host }] };
                    if (ctx.udp) probe.udp = { ...ctx.udp, broadcast: undefined };
                    found = (await discoverAll(probe, target)).filter(d => d.host === target.host);
                } else {
                    found = discoverAll ? await discoverAll(ctx) : await discover(ctx, target);
                }
                // An authoritative discover lists everything at this target, so a
                // device it no longer lists is gone. It must throw rather than
                // return a partial list; a throw reaches here without unmounting.
                if (options.authoritative && Array.isArray(found)) {
                    const live = new Set(found.map(record => record.id));
                    for (const [id, old] of devices) {
                        if (old.host === target.host && !live.has(id)) {
                            await ctx.bus.unmount(id);
                            devices.delete(id);
                            sources.delete(id);
                            retries.delete(id);
                        }
                    }
                }
                for (const record of found) {
                    const device = { host: target.host, ...record };
                    const configured = devices.has(device.id) && !sources.has(device.id);
                    await ctx.bus.mount(device);
                    devices.set(device.id, device);
                    if (fingerprint && !configured) sources.set(device.id, fingerprint);
                    await refresh(device);
                }
            }

            async function sighting(event) {
                const payload = event.payload;
                if (event.schema === "discovery.lost@1") {
                    for (const [id, fingerprint] of sources) {
                        if (fingerprint === payload.fingerprint) {
                            await ctx.bus.unmount(id);
                            sources.delete(id);
                            devices.delete(id);
                            retries.delete(id);
                        }
                    }
                    return;
                }
                const address = payload.addresses?.find(ip => !ip.includes(":"));
                const host = address ?? payload.host;
                if (!host) return;
                try {
                    await add({ ...payload, host }, payload.fingerprint);
                } catch (err) {
                    // A stale or unreachable sighting must not stop polling other devices.
                    // A device that answers with something other than JSON is not a bug.
                    if (!(err instanceof SyntaxError)) rethrowBug(err);
                    ctx.log?.warn("skipped a discovered device: " + errMessage(err));
                }
            }

            async function command(cmd) {
                const device = devices.get(cmd.id);
                if (!device || !actuate) {
                    await ctx.bus.refuse();
                    return;
                }
                try {
                    await confirmAfterWrite(
                        ctx,
                        () => actuate(ctx, device, cmd),
                        () => read(device, true),
                        confirmed => confirmed,
                        2, options.confirmGapMs,
                    );
                    retries.delete(device.id);
                } catch (failure) {
                    await ctx.bus.refuse();
                }
            }

            // A missing target must not prevent another target from starting.
            // Retry only the instances that failed, after the next poll.
            const targets = ctx.cloud || discoverAll ? [{}] : ctx.targets;
            let pending = targets;
            let rediscover = ctx.clock.now() + discoveryMs;
            async function startTargets() {
                const failed = [];
                for (const target of pending) {
                    try {
                        await add(target);
                    } catch (failure) {
                        ctx.log?.debug("will retry a target: " + errMessage(failure));
                        failed.push(target);
                    }
                }
                pending = failed;
            }
            await startTargets();
            let next = ctx.clock.now() + interval;
            while (true) {
                const wait = Math.max(0, next - ctx.clock.now());
                let event;
                try {
                    event = await ctx.bus.nextCommand(wait, true);
                } catch (failure) {
                    // Per-device vault contexts share a subscription.
                    if (failure.message === "unknown device") continue;
                    throw failure;
                }
                if (event?.schema) await sighting(event);
                else if (event) await command(event);
                if (!event || ctx.clock.now() >= next) {
                    if (ctx.clock.now() >= rediscover) {
                        pending = targets;
                        rediscover = ctx.clock.now() + discoveryMs;
                    } else {
                        for (const device of devices.values()) await refresh(device);
                    }
                    if (pending.length) await startTargets();
                    next = ctx.clock.now() + interval;
                }
            }
        };
    }

    // DSMR P1 smart meter telegrams (IEC 62056-21 framing, CRC-16/ARC). Accepts the
    // telegram as an array of lines, a string or bytes. Returns watts and watt-hours;
    // a reading the telegram does not carry is undefined.
    function dsmrLines(input) {
        if (Array.isArray(input) && input.every(line => typeof line === "string")) return input;
        let text = input;
        if (typeof input !== "string") {
            if (!input || typeof input.length !== "number") throw new TypeError("expected a telegram");
            text = new TextDecoder().decode(Array.isArray(input) ? new Uint8Array(input) : input);
        }
        if (text.length > 16384) throw new Error("Invalid telegram");
        return text.replace(/\r?\n$/, "").split(/\r?\n/);
    }

    function dsmrTelegram(input) {
        const lines = dsmrLines(input);
        if (lines.length > 1024) throw new Error("Invalid telegram");
        if (!lines[0]?.startsWith("/") || !/^![0-9a-fA-F]{4}$/.test(lines[lines.length - 1])) {
            throw new Error("Incomplete telegram");
        }
        const body = lines.slice(0, -1).join("\r\n") + "\r\n!";
        let crc = 0;
        for (let i = 0; i < body.length; i++) {
            crc ^= body.charCodeAt(i);
            for (let bit = 0; bit < 8; bit++) crc = (crc >>> 1) ^ (crc & 1 ? 0xa001 : 0);
        }
        if (crc !== parseInt(lines[lines.length - 1].slice(1), 16)) throw new Error("Checksum mismatch");
        const values = {};
        for (const line of lines) {
            const match = /^1-0:([12])\.([78])\.([012])\((\d+(?:\.\d+)?)\*(kWh?)\)$/.exec(line);
            if (match && match[5] === (match[2] === "7" ? "kW" : "kWh")) {
                values[match[1] + match[2] + match[3]] = Number(match[4]) * 1000;
            }
        }
        const total = id => {
            const a = values[id + "81"], b = values[id + "82"];
            return values[id + "80"] ?? (a !== undefined || b !== undefined ? (a ?? 0) + (b ?? 0) : undefined);
        };
        return {
            import_w: values["170"],
            export_w: values["270"],
            import_wh: total("1"),
            export_wh: total("2"),
        };
    }

    // UPnP/SOAP XML helpers and strict same-origin path checks. Any scheme,
    // authority, protocol-relative prefix, control byte or traversal segment is
    // refused so device descriptions cannot redirect requests off-host.
    function upnpEscapeXml(value) {
        return String(value)
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&apos;");
    }

    function upnpUnescapeXml(text) {
        return String(text)
            .replace(/&lt;/g, "<")
            .replace(/&gt;/g, ">")
            .replace(/&quot;/g, '"')
            .replace(/&apos;/g, "'")
            .replace(/&amp;/g, "&");
    }

    function upnpBlocks(xml, name, limit = 64) {
        if (typeof xml !== "string") return [];
        const out = [];
        let pos = 0;
        while (pos < xml.length && out.length < limit) {
            const open = xml.indexOf("<", pos);
            if (open < 0) break;
            const close = xml.indexOf(">", open + 1);
            if (close < 0) break;
            const head = xml.slice(open + 1, close);
            pos = close + 1;
            if (!head || head[0] === "/" || head[0] === "?" || head[0] === "!" || head.endsWith("/")) continue;
            const space = head.search(/\s/);
            const full = space < 0 ? head : head.slice(0, space);
            const colon = full.indexOf(":");
            const local = colon < 0 ? full : full.slice(colon + 1);
            if (local !== name) continue;
            const marker = "</" + full + ">";
            const end = xml.indexOf(marker, pos);
            if (end < 0) break;
            out.push(xml.slice(pos, end));
            pos = end + marker.length;
        }
        return out;
    }

    function upnpTag(xml, name) {
        const blocks = upnpBlocks(xml, name, 1);
        return blocks.length ? upnpUnescapeXml(blocks[0]).trim() : "";
    }

    function upnpSafePath(raw, fallback) {
        if (raw === undefined || raw === null || raw === "") return fallback;
        if (typeof raw !== "string") throw new Error("Invalid description path");
        const p = raw.trim();
        if (!p.startsWith("/") || p.startsWith("//") || p.length > 512) {
            throw new Error("Invalid description path");
        }
        if (/[\x00-\x20\x7f\\#?]/.test(p) || p.includes("..") || /%2e|%2f|%5c/i.test(p)) {
            throw new Error("Invalid description path");
        }
        return p;
    }

    function upnpResolvePath(raw, basePath) {
        if (typeof raw !== "string") throw new Error("Refused unsafe service path");
        const value = raw.trim();
        if (!value || value.length > 512) throw new Error("Refused unsafe service path");
        if (/[\x00-\x20\x7f\\#]/.test(value)) throw new Error("Refused unsafe service path");
        if (value.startsWith("//") || /^[A-Za-z][A-Za-z0-9+.-]*:/.test(value)) {
            throw new Error("Refused unsafe service path");
        }
        const q = value.indexOf("?");
        const relPath = q < 0 ? value : value.slice(0, q);
        const query = q < 0 ? "" : value.slice(q);
        if (relPath.includes("..") || /%2e|%2f|%5c/i.test(relPath)) {
            throw new Error("Refused unsafe service path");
        }
        let resolved;
        if (relPath.startsWith("/")) {
            resolved = relPath;
        } else {
            const base = typeof basePath === "string" ? basePath : "/";
            const slash = base.lastIndexOf("/");
            const dir = slash >= 0 ? base.slice(0, slash + 1) : "/";
            resolved = dir + relPath;
        }
        if (!resolved.startsWith("/") || resolved.startsWith("//") || resolved.includes("..")) {
            throw new Error("Refused unsafe service path");
        }
        return resolved + query;
    }

    // Strict readers for setup values and replies.
    const absent = value => value === undefined || value === null || value === "";

    function numberSetting(settings, key, { min, max, fallback, whole = false }) {
        const value = settings?.[key];
        if (absent(value) && fallback !== undefined) return fallback;
        if (typeof value !== "number" || !Number.isFinite(value) || value < min || value > max
            || (whole && !Number.isInteger(value))) {
            throw new Error("Invalid setting " + key + ": expected a " + (whole ? "whole " : "")
                + "number from " + min + " to " + max);
        }
        return value;
    }

    // Seconds between polls, as milliseconds. Never shorter than `min`.
    function intervalSetting(settings, { fallback, min, max = 86400 }) {
        return numberSetting(settings, "poll_interval_secs", { min, max, fallback, whole: true }) * 1000;
    }

    function isRecord(value) {
        return value !== null && typeof value === "object" && !Array.isArray(value);
    }

    function replyHeader(reply, name) {
        const headers = reply?.headers || {};
        const key = Object.keys(headers).find(k => k.toLowerCase() === name);
        return key !== undefined && typeof headers[key] === "string" ? headers[key] : undefined;
    }

    function replyJson(reply) {
        try {
            return reply.json();
        } catch (failure) {
            throw new Error("The reply was not JSON");
        }
    }

    const INSTANT = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(Z|[+-]\d{2}:?\d{2})$/;
    // An ISO 8601 time with an offset: { ms, offsetMs }. Undefined for anything else.
    function instant(text) {
        const m = typeof text === "string" ? INSTANT.exec(text) : null;
        if (!m) return undefined;
        const [year, month, day, hour, minute, second] = m.slice(1, 7).map(v => Number(v || 0));
        if (year < 2000 || year > 2200 || hour > 23 || minute > 59 || second > 60) return undefined;
        const wall = Date.UTC(year, month - 1, day, hour, minute, second);
        const check = new Date(Date.UTC(year, month - 1, day));
        if (check.getUTCMonth() !== month - 1 || check.getUTCDate() !== day) return undefined;
        const zone = m[8];
        let offsetMs = 0;
        if (zone !== "Z") {
            const digits = zone.replace(":", "");
            const hours = Number(digits.slice(1, 3)), minutes = Number(digits.slice(3, 5));
            if (hours > 18 || minutes > 59) return undefined;
            offsetMs = (hours * 60 + minutes) * 60000 * (zone[0] === "-" ? -1 : 1);
        }
        const millis = Number(((m[7] || "") + "000").slice(0, 3));
        return { ms: wall + millis - offsetMs, offsetMs };
    }

    // A failure `read` throws when waiting longer is the right answer.
    function refusal(message, { down = false, retryMs } = {}) {
        const failure = new Error(message);
        failure.down = down;
        failure.retryMs = retryMs;
        return failure;
    }

    // One fixed, read-only device refreshed forever. `read` reports the device's
    // readings and may return the delay before the next try. Failures never speed
    // polling up; `downAfter` in a row, or one marked `down`, report it down and
    // call `offline` first, for devices that also report their own status.
    async function refreshForever(ctx, device, { everyMs, downAfter = 3, read, idle, offline }) {
        const { id } = device;
        await ctx.bus.mount(device);
        let failures = 0;
        while (true) {
            let delay = everyMs;
            try {
                delay = (await read()) ?? everyMs;
                failures = 0;
                await ctx.bus.emit(id, "availability", { status: "up" });
            } catch (failure) {
                rethrowBug(failure);
                failures += 1;
                delay = failure.retryMs || everyMs;
                ctx.log?.warn(String(failure.message || failure));
                if (failure.down || failures >= downAfter) {
                    if (offline) await offline();
                    await ctx.bus.emit(id, "availability", { status: "down" });
                }
            }
            const next = ctx.clock.now() + Math.min(86400000, Math.max(0, Math.round(delay)));
            while (ctx.clock.now() < next) {
                let wait = next - ctx.clock.now();
                if (idle) wait = Math.min(wait, await idle());
                const command = await ctx.bus.nextCommand(Math.max(1, Math.min(86400000, Math.round(wait))));
                if (command) await ctx.bus.refuse();
            }
        }
    }
    return Object.freeze({
        numberSetting,
        intervalSetting,
        isRecord,
        replyHeader,
        replyJson,
        instant,
        refusal,
        refreshForever,
        dsmr: Object.freeze({ telegram: dsmrTelegram }),
        upnp: Object.freeze({
            escapeXml: upnpEscapeXml,
            unescapeXml: upnpUnescapeXml,
            tag: upnpTag,
            blocks: upnpBlocks,
            safePath: upnpSafePath,
            resolvePath: upnpResolvePath,
        }),
        definePollingIntegration,
        discoverUdp,
        udpRequest,
        confirmAfterWrite,
        rethrowBug,
        errMessage,
        backoff,
        deviceId,
        cameraId,
        rgbToHs,
        lightReadings,
        hsToRgb,
        kelvinToMireds,
    });
})();
// The VM has no ambient global object. Expose only the kit here.
const globalThis = Object.freeze({ wrath });
