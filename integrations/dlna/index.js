// UPnP AV MediaRenderer:1: https://openconnectivity.org/developer/specifications/upnp-resources/upnp/
export const spec = ({ port = 8200 } = {}) => ({
  id: "dlna",
  name: "DLNA media players",
  category: "media",
  summary: "Play, pause, skip tracks and adjust volume on DLNA and UPnP media renderers.",
  capabilities: { lanHttp: { port } },
  // Manual setup only: reaches just the players listed in settings.
  discovery: { targetsField: "devices" },
  profiles: { renderer: ["media_player"] },
  fields: [{
    key: "devices",
    label: "Media players",
    kind: "group",
    required: true,
    items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "port", label: "Port", kind: "number", help: "Defaults to 8200." },
      { key: "description_path", label: "Description path", kind: "text", help: "Defaults to /description.xml." },
    ],
  }],
});

const DEFAULT_DESC = "/description.xml";
const AV_URN = "urn:schemas-upnp-org:service:AVTransport:1";
const RC_URN = "urn:schemas-upnp-org:service:RenderingControl:1";
const POLL_MS = 15000;
const { escapeXml, tag, blocks, safePath, resolvePath } = wrath.upnp;

function parseDescription(xml, basePath) {
  if (typeof xml !== "string" || !/<(?:[A-Za-z0-9_-]+:)?device[\s>]/.test(xml)) {
    throw Error("Invalid player description");
  }
  const friendlyName = tag(xml, "friendlyName").replace(/[\x00-\x1f\x7f]/g, "").slice(0, 128);
  let av = null;
  let rc = null;
  for (const block of blocks(xml, "service", 64)) {
    const serviceType = tag(block, "serviceType");
    if (serviceType === AV_URN && !av) {
      av = { urn: AV_URN, path: resolvePath(tag(block, "controlURL"), basePath) };
    } else if (serviceType === RC_URN && !rc) {
      const rawScpd = tag(block, "SCPDURL");
      rc = {
        urn: RC_URN,
        path: resolvePath(tag(block, "controlURL"), basePath),
        scpdPath: rawScpd ? resolvePath(rawScpd, basePath) : null,
        volumeRange: { min: 0, max: 100, step: 1 },
        actions: null,
      };
    }
  }
  if (!av) throw Error("No AVTransport service found");
  return { friendlyName, av, rc };
}

function parseRenderingControlScpd(xml) {
  if (typeof xml !== "string" || !xml) return null;
  let volumeRange = null;
  for (const block of blocks(xml, "stateVariable", 128)) {
    if (tag(block, "name") !== "Volume") continue;
    const range = blocks(block, "allowedValueRange", 1)[0];
    if (!range) break;
    const minText = tag(range, "minimum");
    const maxText = tag(range, "maximum");
    const stepText = tag(range, "step");
    if (!/^\d{1,5}$/.test(minText) || !/^\d{1,5}$/.test(maxText)) break;
    const min = Number(minText);
    const max = Number(maxText);
    if (max > min && max <= 65535) {
      const parsedStep = /^\d{1,5}$/.test(stepText) ? Number(stepText) : 1;
      const step = parsedStep >= 1 && parsedStep <= max - min ? parsedStep : 1;
      volumeRange = { min, max, step };
    }
    break;
  }
  const actionBlocks = blocks(xml, "action", 128);
  const actions = actionBlocks.length
    ? new Set(actionBlocks.map(block => tag(block, "name")).filter(Boolean))
    : null;
  return { volumeRange, actions };
}

async function soap(ctx, host, service, action, args) {
  const fields = Object.entries(args)
    .map(([k, v]) => "<" + k + ">" + escapeXml(v) + "</" + k + ">")
    .join("");
  const body = '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">' +
    '<s:Body><u:' + action + ' xmlns:u="' + service.urn + '">' + fields + "</u:" + action + "></s:Body></s:Envelope>";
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
    throw Error("Player request failed");
  }
  return reply.text;
}

async function ensureServices(ctx, player) {
  if (player.services) return player.services;
  const descPath = safePath(player.descriptionPath, DEFAULT_DESC);
  const reply = await ctx.http.fetch({ host: player.host, path: descPath });
  if (!reply.ok) throw Error("Player description unavailable");
  const services = parseDescription(reply.text, descPath);
  if (services.rc && services.rc.scpdPath) {
    try {
      const scpdReply = await ctx.http.fetch({ host: player.host, path: services.rc.scpdPath });
      if (scpdReply.ok) {
        const parsed = parseRenderingControlScpd(scpdReply.text);
        if (parsed) {
          if (parsed.volumeRange) services.rc.volumeRange = parsed.volumeRange;
          if (parsed.actions) services.rc.actions = parsed.actions;
        }
      }
    } catch (err) {
      wrath.rethrowBug(err);
      // Keep the default range if the optional SCPD document cannot be read.
    }
  }
  await ctx.bus.mount({
    id: player.id,
    profile: "renderer",
    data: services.rc ? { volume_range: services.rc.volumeRange } : null,
  });
  player.services = services;
  if (!player.hasCustomName && services.friendlyName && !player.named) {
    await ctx.bus.emit(player.id, "name", { name: services.friendlyName });
    player.named = true;
  }
  return services;
}

async function snapshot(ctx, player) {
  const { av, rc } = await ensureServices(ctx, player);
  const transport = tag(await soap(ctx, player.host, av, "GetTransportInfo", { InstanceID: 0 }), "CurrentTransportState");
  if (!transport) throw Error("Incomplete player state");
  const state = transport === "PLAYING"
    ? "playing"
    : (transport === "PAUSED_PLAYBACK" || transport === "PAUSED_RECORDING")
      ? "paused"
      : "idle";
  const out = { state };

  try {
    const pos = await soap(ctx, player.host, av, "GetPositionInfo", { InstanceID: 0 });
    const meta = tag(pos, "TrackMetaData");
    if (meta && meta !== "NOT_IMPLEMENTED") {
      const title = tag(meta, "title").replace(/[\x00-\x1f\x7f]/g, "").slice(0, 256);
      const artist = (tag(meta, "creator") || tag(meta, "artist")).replace(/[\x00-\x1f\x7f]/g, "").slice(0, 256);
      if (title) out.title = title;
      if (artist) out.artist = artist;
    }
  } catch (err) {
    wrath.rethrowBug(err);
    // Track metadata is optional.
  }

  if (rc) {
    if (!rc.actions || rc.actions.has("GetVolume")) {
      try {
        const volume = tag(await soap(ctx, player.host, rc, "GetVolume", { InstanceID: 0, Channel: "Master" }), "CurrentVolume");
        const { min, max } = rc.volumeRange;
        if (/^\d{1,5}$/.test(volume)) {
          const raw = Number(volume);
          if (raw >= min && raw <= max) {
            out.volume = Math.round(((raw - min) / (max - min)) * 10000) / 10000;
          }
        }
      } catch (err) {
        wrath.rethrowBug(err);
        // GetVolume is optional in RenderingControl:1.
      }
    }
    if (!rc.actions || rc.actions.has("GetMute")) {
      try {
        const mute = tag(await soap(ctx, player.host, rc, "GetMute", { InstanceID: 0, Channel: "Master" }), "CurrentMute").toLowerCase();
        if (mute === "1" || mute === "true") out.muted = true;
        else if (mute === "0" || mute === "false") out.muted = false;
      } catch (err) {
        wrath.rethrowBug(err);
        // GetMute is optional in RenderingControl:1.
      }
    }
  }
  return out;
}

function planCommand(services, cmd) {
  if (cmd.trait !== "media_player") return null;
  const p = cmd.payload || {};
  const action = p.action;
  if (action === "play") return { service: services.av, action: "Play", args: { InstanceID: 0, Speed: "1" } };
  if (action === "pause") return { service: services.av, action: "Pause", args: { InstanceID: 0 } };
  if (action === "stop") return { service: services.av, action: "Stop", args: { InstanceID: 0 } };
  if (action === "next") return { service: services.av, action: "Next", args: { InstanceID: 0 } };
  if (action === "previous") return { service: services.av, action: "Previous", args: { InstanceID: 0 } };
  if (action === "set_volume") {
    const rc = services.rc;
    if (!rc || (rc.actions && !rc.actions.has("SetVolume"))) return null;
    if (typeof p.volume !== "number" || !Number.isFinite(p.volume) || p.volume < 0 || p.volume > 1) {
      return null;
    }
    const { min, max, step } = rc.volumeRange;
    const steps = Math.round((p.volume * (max - min)) / step);
    const level = Math.max(min, Math.min(max, min + steps * step));
    return { service: rc, action: "SetVolume", args: { InstanceID: 0, Channel: "Master", DesiredVolume: level } };
  }
  if (action === "mute" || action === "unmute") {
    const rc = services.rc;
    if (!rc || (rc.actions && !rc.actions.has("SetMute"))) return null;
    return { service: rc, action: "SetMute", args: { InstanceID: 0, Channel: "Master", DesiredMute: action === "mute" ? 1 : 0 } };
  }
  return null;
}

async function readAndEmit(ctx, player) {
  const fact = await snapshot(ctx, player);
  const confirmed = await ctx.bus.emit(player.id, "media_player", fact);
  await ctx.bus.emit(player.id, "availability", { status: "up" });
  return confirmed;
}

export async function run(ctx) {
  const players = new Map();

  async function addPlayer(entry) {
    const hasCustomName = typeof entry.name === "string" && entry.name.trim().length > 0;
    const label = (hasCustomName ? entry.name.trim() : "") || entry.host;
    const id = wrath.deviceId(label);
    const descriptionPath = entry.description_path || DEFAULT_DESC;
    if (!players.has(id)) {
      await ctx.bus.mount({ id, name: label, profile: "renderer" });
      players.set(id, {
        id,
        host: entry.host,
        descriptionPath,
        hasCustomName,
        named: false,
        services: null,
      });
    }
    return players.get(id);
  }

  async function refresh(player) {
    try {
      await readAndEmit(ctx, player);
    } catch (err) {
      wrath.rethrowBug(err);
      player.services = null;
      await ctx.bus.emit(player.id, "availability", { status: "down" });
    }
  }

  const configured = Array.isArray(ctx.settings?.devices) ? ctx.settings.devices : [];
  for (const entry of configured) {
    if (entry && typeof entry.host === "string" && entry.host.trim()) {
      await addPlayer({ ...entry, host: entry.host.trim() });
    }
  }

  let next = 0;
  while (true) {
    if (ctx.clock.now() >= next) {
      for (const player of players.values()) await refresh(player);
      next = ctx.clock.now() + POLL_MS;
    }
    const wait = Math.max(0, next - ctx.clock.now());
    let event;
    try {
      event = await ctx.bus.nextCommand(wait);
    } catch (err) {
      if (err && err.message === "unknown device") continue;
      throw err;
    }
    if (!event) continue;

    const player = players.get(event.id);
    if (!player) {
      await ctx.bus.refuse();
      continue;
    }
    try {
      const services = await ensureServices(ctx, player);
      const call = planCommand(services, event);
      if (!call) {
        await ctx.bus.refuse("unsupported_capability");
        continue;
      }
      await wrath.confirmAfterWrite(
        ctx,
        () => soap(ctx, player.host, call.service, call.action, call.args),
        () => readAndEmit(ctx, player),
        confirmed => confirmed,
        2,
        100,
      );
    } catch (err) {
      wrath.rethrowBug(err);
      ctx.log?.warn("refused a player command: " + wrath.errMessage(err));
      await ctx.bus.refuse();
    }
  }
}
