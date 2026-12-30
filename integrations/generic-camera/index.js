// Still pictures over HTTP (RFC 9110), with Basic (RFC 7617) or Digest (RFC 7616)
// sign-in that the hub performs. Only the location of the picture is reported;
// the hub fetches the picture itself when someone looks.
// The hub passes each camera's port, TLS choice and sign-in method.
export const spec = ({ port, tls = false, auth = "basic", user = "admin" } = {}) => ({
  id: "generic-camera",
  name: "Generic cameras",
  category: "security",
  summary: "See still pictures from network cameras that offer a snapshot address.",
  capabilities: { lanHttp: {
    port: port ?? (tls ? 443 : 80),
    tls: tls || undefined,
    cleartext: !tls && auth ? true : undefined,
    auth: auth ? { scheme: auth, user, secret: "password" } : undefined,
  } },
  discovery: { targetsField: "devices" },
  profiles: { camera: ["camera_snapshot", "camera_status"] },
  fields: [
    { key: "devices", label: "Cameras", kind: "group", required: true, items: [
      { key: "name", label: "Name", kind: "text", required: true },
      { key: "host", label: "Address", kind: "host", required: true },
      { key: "still_path", label: "Snapshot path", kind: "text",
        help: "The part after the camera's address. Defaults to /snapshot.jpg." },
      { key: "port", label: "Port", kind: "number", help: "Defaults to 80, or 443 with HTTPS." },
      { key: "tls", label: "Use HTTPS", kind: "toggle", help: "Needs a certificate from a public authority." },
      { key: "auth", label: "Sign-in method", kind: "select", options: ["digest", "basic"],
        help: "Only needed with a password. Defaults to digest." },
      { key: "username", label: "User name", kind: "text", help: "Only needed with a password." },
    ] },
    ...(auth ? [{ key: "password", label: "Password", kind: "secret", help: "Leave empty if the camera needs none." }] : []),
    { key: "poll_interval_secs", label: "Check interval in seconds", kind: "number",
      help: "Defaults to 60. From 10 to 3600." },
  ],
});

const DEFAULT_PATH = "/snapshot.jpg";
const PATH = /^\/[A-Za-z0-9._~!$&'()*+,;=:@\/-]*$/;
// Everyone who sees the camera sees this query, so it may hold only these
// settings, each with a number, a size or a known word. The hub checks the same.
const isNumber = v => /^\d{1,5}$/.test(v);
const isNamedProfile = v => /^profile_?\d{1,5}$/.test(v);
const isLook = v => isNumber(v) || /^\d{1,5}x\d{1,5}$/.test(v)
  || ["main", "sub", "low", "medium", "high", "normal", "standard", "max", "half", "full"].includes(v);
const isCommand = v => ["snap", "snapshot", "getsnapshot", "snappicture", "snappicture2", "snap_cgi", "jpg", "jpeg"].includes(v);
const isProfile = v => isNumber(v) || isNamedProfile(v);
const QUERY = [
  [isNumber, ["channel", "chn", "-chn", "ch", "cam", "camera", "subtype", "type", "profileid", "width", "height", "videoresolutionwidth", "videoresolutionheight", "compression", "rotation"]],
  [isLook, ["resolution", "res", "size", "quality", "stream", "snaptype"]],
  [isCommand, ["cmd", "command", "action", "msubmenu"]],
  [isProfile, ["profile", "streamprofile"]],
];

function supportedPair(pair) {
  const lower = pair.toLowerCase();
  const mark = lower.indexOf("=");
  if (mark < 0) return isNamedProfile(lower) || ["snapshot"].includes(lower);
  const key = lower.slice(0, mark);
  const rule = QUERY.find(([, keys]) => keys.includes(key));
  return !!rule && rule[0](lower.slice(mark + 1));
}

function parseStill(raw) {
  const invalid = () => Error("Invalid snapshot path: use a path on the camera that starts with /");
  if (raw === undefined || raw === null || raw === "") return { target: DEFAULT_PATH, path: DEFAULT_PATH };
  if (typeof raw !== "string" || raw.length > 256 || /[^\x21-\x7e]/.test(raw) || raw.includes("..")) throw invalid();
  const mark = raw.indexOf("?");
  const path = mark < 0 ? raw : raw.slice(0, mark);
  if (!PATH.test(path) || path.length > 128 || path.includes("//") || path.split("/").includes(".")) throw invalid();
  if (mark < 0) return { target: path, path };
  const query = raw.slice(mark + 1).split("&");
  if (query.length > 8) throw invalid();
  if (!query.every(pair => supportedPair(pair))) {
    throw Error("Invalid snapshot path: use only common settings such as ?channel=1 after the ?, and enter sign-in details in their own fields");
  }
  return { target: raw, path, query };
}

// The hub shows only JPEG pictures. Some cameras use an older name for them.
const JPEG_TYPES = ["image/jpeg", "image/jpg", "image/pjpeg"];

function mediaType(reply) {
  return (wrath.replyHeader(reply, "content-type") || "").split(";")[0].trim().toLowerCase();
}

// The hub computes the same id to find which camera a request is for.
function cameraSlug(ctx, name) {
  const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 48).replace(/-$/, "");
  return /^[^\x80-\uffff]*$/.test(name) && slug ? slug : "camera-" + ctx.crypto.sha256(name).slice(0, 12);
}

export async function run(ctx) {
  const row = Array.isArray(ctx.settings.devices) ? ctx.settings.devices[0] : undefined;
  if (!row || typeof row.host !== "string" || !row.host) throw Error("Add a camera with an address");
  const host = row.host;
  const given = (typeof row.name === "string" && row.name.trim()) || host;
  const name = given.slice(0, 64);
  const slug = cameraSlug(ctx, given);
  const still = parseStill(row.still_path);
  const everyMs = wrath.intervalSetting(ctx.settings, { fallback: 60, min: 10, max: 3600 });
  const id = "cameras/" + slug;
  const requiresAuth = !!spec.capabilities.lanHttp.auth;
  const locator = still.query ? { path: still.path, query: still.query } : { path: still.path };

  // The status last reported, kept until it changes.
  let status;
  const report = async online => {
    if (!status || status.online !== online) status = { online, updated_at: new Date(ctx.clock.now()).toISOString() };
    await ctx.bus.emit(id, "camera.status", status);
  };

  await wrath.refreshForever(ctx, { id, name, profile: "camera" }, {
    everyMs,
    downAfter: 3,
    read: async () => {
      // Many snapshot pages ignore HEAD, so ask with GET and keep only the headers.
      const reply = await ctx.http.fetch({ host, path: still.target, headersOnly: true });
      if (reply.status === 401 || reply.status === 403) throw Error("The camera refused the sign-in");
      if (!reply.ok) throw Error("The camera is unavailable (" + reply.status + ")");
      if (!JPEG_TYPES.includes(mediaType(reply))) throw Error("The camera did not send a JPEG picture");
      await ctx.bus.emit(id, "camera.snapshot", {
        camera: slug, kind: "jpeg", ...locator, requires_auth: requiresAuth,
        observed_at: new Date(ctx.clock.now()).toISOString(),
      });
      await report(true);
    },
    offline: () => report(false),
  });
}