// LAN MQTT: https://wiki.bambulab.com/en/knowledge-sharing/enable-lan-mode
export const spec = {
  id: "bambu", name: "Bambu Lab printers", category: "other",
  summary: "Follow print jobs and control printers in LAN mode.",
  capabilities: { tcp: { port: 8883, raw: true, secret: "access_code" } },
  discovery: { targetsField: "devices" },
  profiles: { printer: ["printer3d"], sensor: ["temperature"], humidity: ["humidity"], light: ["switch"] },
  fields: [
    { key: "devices", label: "Printers", help: "Turn on LAN mode. The hub saves the certificate each printer shows when you add it.", kind: "group", required: true, items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "port", label: "Port", kind: "number" },
      { key: "serial", label: "Serial number", kind: "text", required: true },
    ] },
    { key: "access_code", label: "LAN access code", kind: "secret", required: true },
  ],
};

const speeds = ["silent", "standard", "sport", "ludicrous"];
const states = new Map([["IDLE", "idle"], ["PREPARE", "preparing"], ["RUNNING", "printing"],
  ["PAUSE", "paused"], ["FINISH", "finished"], ["FAILED", "failed"]]);
const temperature = v => Number.isFinite(v) && v >= -50 && v <= 500;

function chamberTemperature(report) {
  // The controller packs current °C in the low 16 bits and target °C in the high 16.
  // https://synman.github.io/bambu-printer-manager/data-dictionary/#temperature-unpacking
  const packed = integer(report.device?.ctc?.info?.temp, 0, 0xffffffff);
  const fallback = number(report.chamber_temper);
  if (packed !== undefined) {
    const current = packed & 0xffff;
    if (temperature(current) && (current !== 0 || fallback === undefined || fallback === 0)) return current;
  }
  return fallback;
}

// MQTT uses both numbers and decimal strings, including for fan levels and AMS readings.
// https://synman.github.io/bambu-printer-manager/data-dictionary/
function number(value) {
  if (typeof value === "string" && /^-?\d+(\.\d+)?$/.test(value)) value = Number(value);
  return Number.isFinite(value) ? value : undefined;
}

function integer(value, min, max) {
  const n = number(value);
  return Number.isInteger(n) && n >= min && n <= max ? n : undefined;
}

function mask(value) {
  if (typeof value === "string" && /^[a-f0-9]{1,8}$/i.test(value)) return parseInt(value, 16);
  return Number.isInteger(value) && value >= 0 && value <= 0xffffffff ? value : undefined;
}

function updateAms(next, ams, active, present) {
  const hasPresent = ams.ams_exist_bits !== undefined, occupied = mask(ams.tray_exist_bits);
  const reports = Array.isArray(ams.ams) ? ams.ams : [];
  if (!reports.length && !hasPresent && occupied === undefined && active === undefined) return;
  // Deltas may include only one tray. Only presence masks or explicit empty slots clear it.
  const trays = new Map((next.ams ?? []).map(t => [4 * t.unit + t.slot, t]));
  for (const [index, a] of reports.slice(0, 4).entries()) {
    if (!Array.isArray(a?.tray)) continue;
    const unit = integer(a.id ?? index, 0, 3);
    if (unit === undefined) continue;
    for (const [position, t] of a.tray.slice(0, 4).entries()) {
      if (!t || typeof t !== "object") continue;
      const slot = integer(t.id ?? position, 0, 3);
      if (slot === undefined) continue;
      const id = 4 * unit + slot;
      if (t.tray_type === "") {
        trays.delete(id);
        continue;
      }
      const old = trays.get(id);
      const filament = t.tray_type ?? old?.filament;
      if (typeof filament !== "string" || !filament) continue;
      const color = typeof t.tray_color === "string" && /^[a-f0-9]{8}$/i.test(t.tray_color) ? t.tray_color : undefined;
      const replaced = filament !== old?.filament || (color && old?.color && color !== old.color);
      const tray = replaced ? { unit, slot, filament: filament.slice(0, 24) } : { ...old };
      if (color) tray.color = color;
      const remain = integer(t.remain, 0, 100);
      if (remain !== undefined) {
        tray.remaining_percent = remain;
        tray.low = remain <= 10;
      } else if (t.remain === -1 || t.remain === "-1") {
        delete tray.remaining_percent;
        delete tray.low;
      }
      trays.set(id, tray);
    }
  }
  next.ams = [];
  for (const [id, tray] of trays) {
    if (present !== undefined && !(present & (1 << tray.unit))) continue;
    if (occupied !== undefined && !(occupied & (1 << id))) continue;
    next.ams.push(active === undefined ? tray : { ...tray, active: id === active });
  }
  next.ams.sort((a, b) => a.unit - b.unit || a.slot - b.slot);
}

async function publishAmsClimate(ctx, base, name, mounted, ams, present) {
  if (present !== undefined) {
    for (const [id, entry] of mounted) {
      if (present & (1 << entry.unit)) continue;
      await ctx.bus.unmount(id);
      mounted.delete(id);
    }
  }
  if (!Array.isArray(ams.ams)) return;
  for (const [index, a] of ams.ams.slice(0, 4).entries()) {
    if (!a || typeof a !== "object") continue;
    const unit = integer(a.id ?? index, 0, 3);
    if (unit === undefined || (present !== undefined && !(present & (1 << unit)))) continue;
    // humidity is a level from 1 to 5. Only humidity_raw is relative humidity.
    const celsius = number(a.temp), percent = integer(a.humidity_raw, 0, 100);
    for (const [kind, value] of [["temperature", celsius], ["humidity", percent]]) {
      if (value === undefined || (kind === "temperature" && !temperature(value))) continue;
      const id = base + "ams-" + unit + "-" + kind;
      let entry = mounted.get(id);
      if (!entry) {
        const profile = kind === "temperature" ? "sensor" : "humidity";
        await ctx.bus.mount({ id, name: name + " AMS " + (unit + 1) + " " + kind, profile });
        entry = { unit, up: false };
        mounted.set(id, entry);
      }
      await ctx.bus.emit(id, kind, kind === "temperature" ? { celsius, unit: "C" } : { percent });
      if (!entry.up) {
        await ctx.bus.emit(id, "availability", { status: "up" });
        entry.up = true;
      }
    }
  }
}

const fans = [["cooling_fan_speed", "part_fan_percent"], ["big_fan1_speed", "aux_fan_percent"],
  ["big_fan2_speed", "chamber_fan_percent"], ["heatbreak_fan_speed", "heatbreak_fan_percent"]];

function update(old, report, activeTray, amsPresent) {
  const next = { ...old };
  const state = states.get(report.gcode_state);
  if (state) next.state = state;
  for (const [key, name, max] of [["mc_percent", "progress_percent", 100], ["mc_remaining_time", "remaining_minutes", 1e7],
    ["layer_num", "layer", 1e7], ["total_layer_num", "total_layers", 1e7]]) {
    const n = integer(report[key] ?? report["3D"]?.[key], 0, max);
    if (n !== undefined) next[name] = n;
  }
  const error = integer(report.print_error ?? report.mc_print_error_code, 0, 0xffffffff);
  if (error !== undefined) next.has_print_error = error !== 0;
  for (const key of ["nozzle", "bed"]) {
    const v = number(report[key + "_target_temper"]);
    if (temperature(v)) next[key + "_target_celsius"] = v;
  }
  const diameter = number(report.nozzle_diameter);
  if (diameter > 0 && diameter <= 2) next.nozzle_diameter_mm = diameter;
  if (typeof report.nozzle_type === "string" && /^[a-z0-9_-]{1,32}$/i.test(report.nozzle_type))
    next.nozzle_type = report.nozzle_type;
  const speed = integer(report.spd_lvl, 1, speeds.length);
  if (speed !== undefined) next.speed = speeds[speed - 1];
  const percent = integer(report.spd_mag, 0, 500);
  if (percent !== undefined) next.speed_percent = percent;
  for (const [key, field] of fans) {
    const level = integer(report[key], 0, 15);
    if (level !== undefined) next[field] = Math.round(level * 100 / 15);
  }
  if (typeof report.sdcard === "boolean") next.sd_card_present = report.sdcard;
  const timelapse = report.ipcam?.timelapse;
  if (timelapse === "enable" || timelapse === "disable") next.timelapse_enabled = timelapse === "enable";
  if (Array.isArray(report.hms)) next.hms_errors = report.hms.slice(0, 32)
    .filter(h => [h?.attr, h?.code].every(n => Number.isInteger(n) && n >= 0)).map(({ attr, code }) => ({ attr, code }));
  if (report.ams) updateAms(next, report.ams, activeTray, amsPresent);
  return next;
}

function encode(p, state, sequence) {
  const action = p.action ?? p.command;
  const sequence_id = String(sequence);
  if (action === "pushall") return { pushing: { command: action, sequence_id } };
  if ((action === "pause" && state === "printing") || (action === "resume" && state === "paused") ||
      (action === "stop" && ["preparing", "printing", "paused"].includes(state)))
    return { print: { command: action, sequence_id } };
  if (action === "set_speed") {
    const level = p.level ?? speeds.indexOf(p.speed) + 1;
    if (Number.isInteger(level) && level >= 1 && level <= 4)
      return { print: { command: "print_speed", param: String(level), sequence_id } };
  }
  if (action === "set_chamber_light" && typeof p.on === "boolean")
    return { system: { command: "ledctrl", sequence_id, led_node: "chamber_light", led_mode: p.on ? "on" : "off",
      led_on_time: 500, led_off_time: 500, loop_times: 1, interval_time: 1000 } };
  throw Error("Invalid printer command");
}

export async function run(ctx) {
  const { serial, name } = ctx.settings.devices[0];
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(serial)) throw Error("Invalid serial");
  const base = (serial.toLowerCase().replace(/[^a-z0-9]+/g, "-").slice(0, 48).replace(/^-|-$/g, "") || "printer") + "/";
  const job = base + "printer", light = base + "chamber-light";
  await ctx.bus.mount({ id: job, name, profile: "printer" });
  await ctx.bus.mount({ id: light, profile: "light" });
  for (const key of ["nozzle", "bed", "chamber"]) await ctx.bus.mount({ id: base + key + "-temperature", profile: "sensor" });
  const climateSensors = new Map();
  let sequence = 0, failures = 0;
  while (true) {
    let current = {}, activeTray, amsPresent;
    try {
      await ctx.stream.open();
      await ctx.stream.write(encode({ action: "pushall" }, null, ++sequence));
      while (true) {
        const raw = await ctx.stream.read(250);
        if (raw) {
          const report = raw.print ?? raw;
          // 254 and 255 mean no AMS tray is feeding the tool.
          const tray = integer(report.ams?.tray_now, 0, 255);
          if (tray !== undefined && (tray <= 15 || tray >= 254)) activeTray = tray;
          const nextPresent = mask(report.ams?.ams_exist_bits);
          if (nextPresent !== undefined) amsPresent = nextPresent;
          current = update(current, report, activeTray, amsPresent);
          if (current.state) {
            await ctx.bus.emit(job, "printer3d", current);
            await ctx.bus.emit(job, "availability", { status: "up" });
            await ctx.bus.emit(light, "availability", { status: "up" });
            failures = 0;
          }
          for (const key of ["nozzle", "bed", "chamber"]) {
            const celsius = key === "chamber" ? chamberTemperature(report) : number(report[key + "_temper"]);
            if (temperature(celsius)) await ctx.bus.emit(base + key + "-temperature", "temperature", { celsius, unit: "C" });
          }
          if (report.ams) await publishAmsClimate(ctx, base, name, climateSensors, report.ams, amsPresent);
          const mode = Array.isArray(report.lights_report)
            ? report.lights_report.find(l => l?.node === "chamber_light")?.mode : undefined;
          if (mode === "on" || mode === "off") await ctx.bus.emit(light, "switch", { on: mode === "on" });
        }
        const cmd = await ctx.bus.nextCommand(1);
        if (!cmd) continue;
        try {
          if (!current.state) throw Error("No report");
          const p = cmd.id === light ? { action: "set_chamber_light", on: cmd.payload.on } : cmd.payload;
          await ctx.stream.write(encode(p, current.state, ++sequence));
          await ctx.bus.ack();
        } catch (err) {
          ctx.log?.warn("refused a printer command: " + wrath.errMessage(err));
          await ctx.bus.refuse();
        }
      }
    } catch {
      await ctx.bus.emit(job, "availability", { status: "down" });
      await ctx.bus.emit(light, "availability", { status: "down" });
      for (const [id, entry] of climateSensors) {
        if (!entry.up) continue;
        await ctx.bus.emit(id, "availability", { status: "down" });
        entry.up = false;
      }
      const retry = ctx.clock.now() + wrath.backoff(failures++);
      while (ctx.clock.now() < retry) {
        const cmd = await ctx.bus.nextCommand(Math.max(1, retry - ctx.clock.now()));
        if (cmd) await ctx.bus.refuse();
      }
    }
  }
}
