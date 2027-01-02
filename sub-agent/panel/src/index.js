import { DEFAULT_BUDGET_PERCENT, quotaPreview, validateBudgetPercent } from "./quota.js";

const PROTOCOLS = ["xtls-reality", "hy2", "anytls-reality", "tuic", "naive", "snell", "vless-ws-tls"];
const DEFAULT_PORTS = {
  "xtls-reality": 443,
  hy2: 443,
  "anytls-reality": 8443,
  tuic: 8443,
  naive: 2053,
  snell: 2083,
  "vless-ws-tls": 2096,
};
const ENROLL_TTL_MS = 15 * 60 * 1000;
const VIEW_TTL_MS = 15 * 1000;
const MAX_BODY_BYTES = 64 * 1024;
const COMMAND_TTL_MS = 10 * 60 * 1000;
const POWER_COMMAND_TTL_MS = 5 * 60 * 1000;
const PROBE_KINDS = ["tcp", "http", "dns", "icmp"];
const MONITOR_RESULT_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;

let quotaCache = null;
let accessKeysCache = null;

export function __resetCachesForTest() {
  quotaCache = null;
  accessKeysCache = null;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
}

function error(message, status = 400, code = "bad_request") {
  return json({ error: { code, message } }, status);
}

async function readJSON(request) {
  const length = Number(request.headers.get("content-length") || 0);
  if (length > MAX_BODY_BYTES) throw new HttpError(413, "request body too large", "body_too_large");
  const text = await request.text();
  if (new TextEncoder().encode(text).byteLength > MAX_BODY_BYTES) {
    throw new HttpError(413, "request body too large", "body_too_large");
  }
  if (!text) return {};
  try {
    const value = JSON.parse(text);
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("object required");
    return value;
  } catch {
    throw new HttpError(400, "invalid JSON object", "invalid_json");
  }
}

class HttpError extends Error {
  constructor(status, message, code = "bad_request") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function cleanString(value, field, max, required = false) {
  if (value === undefined || value === null) {
    if (required) throw new HttpError(400, `${field} is required`);
    return "";
  }
  if (typeof value !== "string") throw new HttpError(400, `${field} must be a string`);
  const cleaned = value.trim();
  if (required && !cleaned) throw new HttpError(400, `${field} is required`);
  if (cleaned.length > max) throw new HttpError(400, `${field} is too long`);
  return cleaned;
}

function cleanBool(value, field, fallback = false) {
  if (value === undefined) return fallback;
  if (typeof value !== "boolean") throw new HttpError(400, `${field} must be a boolean`);
  return value;
}

function sanitizeJSON(value, depth = 0) {
  if (depth > 6) throw new HttpError(400, "JSON is nested too deeply");
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new HttpError(400, "numbers must be finite");
    return value;
  }
  if (typeof value === "string") return value.slice(0, 2048);
  if (Array.isArray(value)) {
    if (value.length > 100) throw new HttpError(400, "array is too large");
    return value.map((item) => sanitizeJSON(item, depth + 1));
  }
  if (value && typeof value === "object") {
    const entries = Object.entries(value);
    if (entries.length > 100) throw new HttpError(400, "object has too many fields");
    const out = {};
    for (const [key, item] of entries) {
      if (key.length > 80) throw new HttpError(400, "field name is too long");
      out[key] = sanitizeJSON(item, depth + 1);
    }
    return out;
  }
  throw new HttpError(400, "unsupported JSON value");
}

function normalizeSettings(input = {}, existing = {}) {
  const merged = { ...existing, ...input };
  const proxyEnabled = cleanBool(merged.proxy_enabled, "proxy_enabled", false);
  let protocols = merged.protocols === undefined ? [...PROTOCOLS] : merged.protocols;
  if (!Array.isArray(protocols) || protocols.some((item) => !PROTOCOLS.includes(item))) {
    throw new HttpError(400, "protocols contains an unsupported protocol");
  }
  protocols = [...new Set(protocols)];

  const ports = { ...DEFAULT_PORTS, ...(merged.ports || {}) };
  for (const protocol of PROTOCOLS) {
    const port = Number(ports[protocol]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new HttpError(400, `ports.${protocol} must be from 1 to 65535`);
    }
    ports[protocol] = port;
  }

  const tunnelMode = merged.tunnel_mode === undefined ? "temporary" : merged.tunnel_mode;
  if (!["temporary", "token"].includes(tunnelMode)) {
    throw new HttpError(400, "tunnel_mode must be temporary or token");
  }

  return {
    proxy_enabled: proxyEnabled,
    protocols,
    ports,
    sni: cleanString(merged.sni ?? "gateway.icloud.com", "sni", 253),
    node_name: cleanString(merged.node_name ?? "", "node_name", 120),
    cdn_preferred: cleanString(merged.cdn_preferred ?? "openai.com", "cdn_preferred", 253),
    warp_enabled: cleanBool(merged.warp_enabled, "warp_enabled", false),
    stats_enabled: cleanBool(merged.stats_enabled, "stats_enabled", true),
    auto_update_enabled: cleanBool(merged.auto_update_enabled, "auto_update_enabled", false),
    tunnel_mode: tunnelMode,
  };
}

function parseStoredJSON(value, fallback) {
  if (!value) return fallback;
  try {
    return JSON.parse(value);
  } catch {
    return fallback;
  }
}

function randomToken(bytes = 32) {
  const data = new Uint8Array(bytes);
  crypto.getRandomValues(data);
  let binary = "";
  for (const byte of data) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

function base64URLToBytes(value) {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(value.length / 4) * 4, "=");
  const binary = atob(padded);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function decodeJWTPart(value) {
  return JSON.parse(new TextDecoder().decode(base64URLToBytes(value)));
}

async function verifyAccessJWT(request, env) {
  if (env.ENVIRONMENT === "development" && env.ADMIN_DEV_BYPASS === "true") {
    return { email: "dev@localhost", dev_bypass: true };
  }
  const adminToken = String(env.ADMIN_TOKEN || "");
  const suppliedToken = request.headers.get("x-admin-token") || "";
  if (adminToken && suppliedToken && timingSafeEqual(adminToken, suppliedToken)) {
    return { email: "admin-token", admin_token: true };
  }
  const teamDomain = String(env.ACCESS_TEAM_DOMAIN || "").replace(/\/$/, "");
  const audience = String(env.ACCESS_AUD || "");
  if (!teamDomain || !audience) {
    if (adminToken) throw new HttpError(401, "admin token required", "admin_token_required");
    throw new HttpError(503, "admin authentication is not configured", "access_not_configured");
  }
  const token = request.headers.get("cf-access-jwt-assertion");
  if (!token) throw new HttpError(401, "Cloudflare Access authentication required", "access_required");
  const parts = token.split(".");
  if (parts.length !== 3) throw new HttpError(401, "invalid Cloudflare Access token", "access_invalid");
  let header;
  let payload;
  try {
    header = decodeJWTPart(parts[0]);
    payload = decodeJWTPart(parts[1]);
  } catch {
    throw new HttpError(401, "invalid Cloudflare Access token", "access_invalid");
  }
  if (header.alg !== "RS256" || !header.kid) {
    throw new HttpError(401, "invalid Cloudflare Access token", "access_invalid");
  }
  const now = Math.floor(Date.now() / 1000);
  const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (payload.iss !== teamDomain || !audiences.includes(audience) || payload.exp <= now || (payload.nbf && payload.nbf > now)) {
    throw new HttpError(401, "invalid Cloudflare Access token", "access_invalid");
  }

  if (!accessKeysCache || accessKeysCache.expiresAt < Date.now() || accessKeysCache.teamDomain !== teamDomain) {
    const response = await fetch(`${teamDomain}/cdn-cgi/access/certs`);
    if (!response.ok) throw new HttpError(503, "cannot load Cloudflare Access keys", "access_keys_unavailable");
    const body = await response.json();
    accessKeysCache = { teamDomain, keys: body.keys || [], expiresAt: Date.now() + 5 * 60 * 1000 };
  }
  const jwk = accessKeysCache.keys.find((key) => key.kid === header.kid);
  if (!jwk) throw new HttpError(401, "unknown Cloudflare Access signing key", "access_invalid");
  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    base64URLToBytes(parts[2]),
    new TextEncoder().encode(`${parts[0]}.${parts[1]}`),
  );
  if (!valid) throw new HttpError(401, "invalid Cloudflare Access token", "access_invalid");
  return { email: payload.email || payload.common_name || "", dev_bypass: false };
}

async function getSettings(env, force = false) {
  if (!force && quotaCache && quotaCache.expiresAt > Date.now()) return quotaCache.value;
  const [setting, count] = await Promise.all([
    env.DB.prepare("SELECT value FROM settings WHERE key = 'budget_percent'").first(),
    env.DB.prepare("SELECT COUNT(*) AS count FROM nodes WHERE token_hash IS NOT NULL").first(),
  ]);
  let percent = DEFAULT_BUDGET_PERCENT;
  try {
    percent = validateBudgetPercent(setting?.value ?? DEFAULT_BUDGET_PERCENT);
  } catch {
    percent = DEFAULT_BUDGET_PERCENT;
  }
  const value = { budget_percent: percent, enrolled_node_count: Number(count?.count || 0) };
  quotaCache = { value, expiresAt: Date.now() + 15 * 1000 };
  return value;
}

function invalidateQuotaCache() {
  quotaCache = null;
}

async function currentQuota(env, percentOverride) {
  const settings = await getSettings(env);
  return quotaPreview(settings.enrolled_node_count, percentOverride ?? settings.budget_percent);
}

function nodeView(row, state = null) {
  const settings = parseStoredJSON(row.settings_json, normalizeSettings());
  const enrolled = Boolean(row.token_hash);
  const lastReportAt = state?.received_at || null;
  const online = Boolean(lastReportAt && Date.now() - Date.parse(lastReportAt) < 3 * 60 * 1000);
  return {
    id: row.id,
    name: row.name,
    remark: row.remark,
    variant: row.variant,
    proxy_enabled: Boolean(row.proxy_enabled),
    settings,
    status: !enrolled ? "pending_enroll" : online ? "online" : "offline",
    enrolled,
    enroll_expires_at: row.enroll_expires_at,
    enrolled_at: row.enrolled_at,
    created_at: row.created_at,
    updated_at: row.updated_at,
    static: state?.static || parseStoredJSON(row.static_json, null),
    capabilities: {
      shutdown_enabled: Boolean(
        (state?.static || parseStoredJSON(row.static_json, null))?.capabilities?.shutdown_enabled,
      ),
    },
    latest: state?.latest || null,
    last_seq: state?.seq ?? null,
    last_report_at: lastReportAt,
    viewing: Boolean(state?.view_until && state.view_until > Date.now()),
  };
}

async function getNodeRow(env, id) {
  return env.DB.prepare("SELECT * FROM nodes WHERE id = ?").bind(id).first();
}

function parseNodeState(row) {
  if (!row) return null;
  const parse = (value) => {
    try { return value ? JSON.parse(value) : null; } catch { return null; }
  };
  return {
    seq: row.seq,
    latest: parse(row.latest_json),
    static: parse(row.static_json),
    events: parse(row.events_json) || [],
    received_at: row.received_at,
    view_until: Number(row.view_until || 0),
    viewing: Number(row.view_until || 0) > Date.now(),
  };
}

async function getNodeState(env, id) {
  const row = await env.DB.prepare("SELECT * FROM node_state WHERE node_id = ?").bind(id).first();
  return parseNodeState(row);
}

async function saveNodeState(env, id, state) {
  await env.DB.prepare(
    `INSERT INTO node_state (node_id, seq, latest_json, static_json, events_json, received_at, view_until)
     VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(node_id) DO UPDATE SET
       seq = excluded.seq,
       latest_json = excluded.latest_json,
       static_json = excluded.static_json,
       events_json = excluded.events_json,
       received_at = excluded.received_at,
       view_until = excluded.view_until`,
  ).bind(
    id,
    state.seq ?? null,
    state.latest ? JSON.stringify(state.latest) : null,
    state.static ? JSON.stringify(state.static) : null,
    JSON.stringify(state.events || []),
    state.received_at || null,
    Number(state.view_until || 0),
  ).run();
}

function installCommand(request, code, variant) {
  const origin = new URL(request.url).origin;
  return `curl -fsSL https://raw.githubusercontent.com/Maxrxf/sing-box-next/dev/sub-agent/install.sh | sh -s -- --panel ${origin} --variant ${variant} --code ${code}`;
}

async function createEnrollCode(env, nodeId) {
  const code = randomToken(24);
  const expiresAt = new Date(Date.now() + ENROLL_TTL_MS).toISOString();
  await env.DB.prepare(
    "UPDATE nodes SET enroll_code_hash = ?, enroll_expires_at = ?, updated_at = ? WHERE id = ?",
  )
    .bind(await sha256Hex(code), expiresAt, new Date().toISOString(), nodeId)
    .run();
  return { code, expiresAt };
}


function normalizeProbePayload(input = {}) {
  const kind = cleanString(input.kind, "kind", 20, true);
  if (!PROBE_KINDS.includes(kind)) throw new HttpError(400, "kind must be tcp, http, dns or icmp");
  const target = cleanString(input.target, "target", 253, true);
  const family = input.family === undefined ? "auto" : cleanString(input.family, "family", 10, true);
  if (!["auto", "v4", "v6"].includes(family)) throw new HttpError(400, "family must be auto, v4 or v6");
  let timeoutMs = input.timeout_ms === undefined ? 3000 : Number(input.timeout_ms);
  if (!Number.isFinite(timeoutMs)) throw new HttpError(400, "timeout_ms must be a number");
  timeoutMs = Math.round(Math.min(10000, Math.max(500, timeoutMs)));
  const payload = { kind, target, family, timeout_ms: timeoutMs };
  if (input.port !== undefined) {
    const port = Number(input.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new HttpError(400, "port must be from 1 to 65535");
    }
    payload.port = port;
  }
  if (kind === "http") {
    let url;
    try { url = new URL(target); } catch { throw new HttpError(400, "http target must be a valid URL"); }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new HttpError(400, "http target must use http or https");
    }
    if (!url.hostname) throw new HttpError(400, "http target must have a host");
  }
  if (kind === "tcp" && payload.port === undefined) payload.port = 443;
  return payload;
}

function commandView(row) {
  return {
    id: row.id,
    node_id: row.node_id,
    type: row.type,
    payload: parseStoredJSON(row.payload_json, {}),
    status: row.status,
    result: parseStoredJSON(row.result_json, null),
    created_at: row.created_at,
    expires_at: row.expires_at,
    sent_at: row.sent_at,
    finished_at: row.finished_at,
  };
}

async function expireCommands(env, nodeId, nowIso) {
  await env.DB.prepare(
    "UPDATE commands SET status = 'expired' WHERE node_id = ? AND status IN ('pending', 'sent') AND expires_at <= ?",
  ).bind(nodeId, nowIso).run();
}

async function handleCreateCommand(request, env, nodeId) {
  const node = await getNodeRow(env, nodeId);
  if (!node) throw new HttpError(404, "node not found", "node_not_found");
  const body = await readJSON(request);
  const type = cleanString(body.type, "type", 40, true);
  if (!["probe", "reboot", "shutdown"].includes(type)) {
    throw new HttpError(400, "type must be probe, reboot or shutdown");
  }
  // Power commands carry no parameters: fixed argv on the agent,
  // nothing panel-supplied reaches execution.
  const payload = type === "probe" ? normalizeProbePayload(body.payload || {}) : {};
  const now = new Date();
  const row = {
    id: crypto.randomUUID(),
    node_id: nodeId,
    type,
    payload_json: JSON.stringify(payload),
    status: "pending",
    result_json: null,
    created_at: now.toISOString(),
    expires_at: new Date(
      now.getTime() + (type === "probe" ? COMMAND_TTL_MS : POWER_COMMAND_TTL_MS),
    ).toISOString(),
    sent_at: null,
    finished_at: null,
  };
  await env.DB.prepare(
    `INSERT INTO commands (id, node_id, type, payload_json, status, result_json, created_at, expires_at, sent_at, finished_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(row.id, row.node_id, row.type, row.payload_json, row.status, row.result_json,
    row.created_at, row.expires_at, row.sent_at, row.finished_at).run();
  return json({ command: commandView(row) }, 201);
}

async function handleListCommands(env, nodeId) {
  const node = await getNodeRow(env, nodeId);
  if (!node) throw new HttpError(404, "node not found", "node_not_found");
  await expireCommands(env, nodeId, new Date().toISOString());
  const { results } = await env.DB.prepare(
    "SELECT * FROM commands WHERE node_id = ? ORDER BY created_at DESC LIMIT 50",
  ).bind(nodeId).all();
  return json({ commands: results.map(commandView) });
}

async function applyCommandResults(env, nodeId, results) {
  const nowIso = new Date().toISOString();
  for (const item of results) {
    if (!item || typeof item !== "object" || typeof item.id !== "string") continue;
    const result = {
      ok: item.ok === true,
      ...(Number.isFinite(Number(item.latency_ms)) && item.latency_ms !== undefined
        ? { latency_ms: Number(item.latency_ms) } : {}),
      ...(Number.isInteger(item.status_code) ? { status_code: item.status_code } : {}),
      ...(typeof item.error === "string" && item.error ? { error: item.error.slice(0, 200) } : {}),
      ...(Array.isArray(item.resolved)
        ? { resolved: item.resolved.filter((v) => typeof v === "string").slice(0, 8) } : {}),
    };
    // Only pending/sent commands transition; repeat receipts for done/failed
    // commands are ignored, and another node's command cannot be finished.
    await env.DB.prepare(
      `UPDATE commands SET status = ?, result_json = ?, finished_at = ?
       WHERE id = ? AND node_id = ? AND status IN ('pending', 'sent')`,
    ).bind(result.ok ? "done" : "failed", JSON.stringify(result), nowIso, item.id, nodeId).run();
  }
}

async function applyRebootConfirmations(env, nodeId, events) {
  for (const event of events) {
    if (!event || event.type !== "reboot_confirmed") continue;
    if (typeof event.command_id !== "string" || !event.command_id) continue;
    const cmd = await env.DB.prepare(
      "SELECT * FROM commands WHERE id = ? AND node_id = ? AND type = 'reboot'",
    ).bind(event.command_id, nodeId).first();
    if (!cmd) continue;
    const result = { ...(parseStoredJSON(cmd.result_json, null) || { ok: true }), confirmed: true };
    await env.DB.prepare(
      "UPDATE commands SET result_json = ? WHERE id = ? AND node_id = ?",
    ).bind(JSON.stringify(result), event.command_id, nodeId).run();
  }
}

async function pendingCommandsForReport(env, nodeId) {
  const nowIso = new Date().toISOString();
  await expireCommands(env, nodeId, nowIso);
  const { results } = await env.DB.prepare(
    `SELECT * FROM commands WHERE node_id = ? AND status IN ('pending', 'sent') AND expires_at > ?
     ORDER BY created_at ASC LIMIT 16`,
  ).bind(nodeId, nowIso).all();
  for (const row of results) {
    if (row.status === "pending") {
      await env.DB.prepare(
        "UPDATE commands SET status = 'sent', sent_at = ? WHERE id = ? AND status = 'pending'",
      ).bind(nowIso, row.id).run();
    }
  }
  // Re-delivery of sent commands is intentional: the agent deduplicates by
  // id via its journal and re-reports the cached result.
  return results.map((row) => ({
    id: row.id,
    type: row.type,
    payload: parseStoredJSON(row.payload_json, {}),
    expires_at: row.expires_at,
    expires_at_unix: Math.floor(Date.parse(row.expires_at) / 1000),
  }));
}


function clampInt(value, field, fallback, min, max) {
  if (value === undefined) return fallback;
  const number = Number(value);
  if (!Number.isFinite(number)) throw new HttpError(400, `${field} must be a number`);
  return Math.round(Math.min(max, Math.max(min, number)));
}

function cleanMaintenanceUntil(value) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string" || Number.isNaN(Date.parse(value))) {
    throw new HttpError(400, "maintenance_until must be an ISO 8601 timestamp or null");
  }
  return new Date(value).toISOString();
}

function normalizeMonitorInput(input = {}, existing = null) {
  const merged = existing ? {
    name: existing.name, kind: existing.kind, target: existing.target,
    port: existing.port ?? undefined, family: existing.family,
    interval_seconds: existing.interval_seconds, timeout_ms: existing.timeout_ms,
    failure_threshold: existing.failure_threshold,
    executor_node_id: existing.executor_node_id,
    enabled: Boolean(existing.enabled),
    maintenance_until: existing.maintenance_until,
    ...input,
  } : input;
  const probe = normalizeProbePayload(merged);
  return {
    name: cleanString(merged.name, "name", 80, true),
    kind: probe.kind,
    target: probe.target,
    port: probe.port ?? null,
    family: probe.family,
    interval_seconds: clampInt(merged.interval_seconds, "interval_seconds", 60, 30, 3600),
    timeout_ms: probe.timeout_ms,
    failure_threshold: clampInt(merged.failure_threshold, "failure_threshold", 3, 1, 20),
    executor_node_id: cleanString(merged.executor_node_id, "executor_node_id", 80, true),
    enabled: cleanBool(merged.enabled, "enabled", true),
    maintenance_until: cleanMaintenanceUntil(merged.maintenance_until),
  };
}

function monitorView(row) {
  const maintenance = Boolean(row.maintenance_until && Date.parse(row.maintenance_until) > Date.now());
  const total = Number(row.total_checks || 0);
  const failures = Number(row.total_failures || 0);
  return {
    id: row.id,
    name: row.name,
    kind: row.kind,
    target: row.target,
    port: row.port,
    family: row.family,
    interval_seconds: row.interval_seconds,
    timeout_ms: row.timeout_ms,
    failure_threshold: row.failure_threshold,
    executor_node_id: row.executor_node_id,
    enabled: Boolean(row.enabled),
    maintenance_until: row.maintenance_until,
    status: maintenance ? "maintenance" : row.status,
    consecutive_failures: row.consecutive_failures,
    last_checked_at: row.last_checked_at,
    last_latency_ms: row.last_latency_ms,
    last_error: row.last_error,
    total_checks: total,
    total_failures: failures,
    availability_percent: total > 0 ? Math.round((total - failures) * 10000 / total) / 100 : null,
    last_status_change_at: row.last_status_change_at,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

async function getMonitorRow(env, id) {
  return env.DB.prepare("SELECT * FROM service_monitors WHERE id = ?").bind(id).first();
}

async function handleListMonitors(env) {
  const { results } = await env.DB.prepare(
    "SELECT * FROM service_monitors ORDER BY created_at ASC",
  ).all();
  return json({ monitors: results.map(monitorView) });
}

async function handleCreateMonitor(request, env) {
  const body = await readJSON(request);
  const input = normalizeMonitorInput(body);
  const executor = await getNodeRow(env, input.executor_node_id);
  if (!executor) throw new HttpError(400, "executor node not found", "executor_not_found");
  const now = new Date().toISOString();
  const row = {
    id: crypto.randomUUID(), ...input, enabled: input.enabled ? 1 : 0,
    status: "unknown", consecutive_failures: 0, last_checked_at: null,
    last_latency_ms: null, last_error: null, total_checks: 0, total_failures: 0,
    last_status_change_at: null, created_at: now, updated_at: now,
  };
  await env.DB.prepare(
    `INSERT INTO service_monitors
      (id, name, kind, target, port, family, interval_seconds, timeout_ms,
       failure_threshold, executor_node_id, enabled, maintenance_until, status,
       consecutive_failures, last_checked_at, last_latency_ms, last_error,
       total_checks, total_failures, last_status_change_at, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(row.id, row.name, row.kind, row.target, row.port, row.family,
    row.interval_seconds, row.timeout_ms, row.failure_threshold,
    row.executor_node_id, row.enabled, row.maintenance_until, row.status,
    row.consecutive_failures, row.last_checked_at, row.last_latency_ms,
    row.last_error, row.total_checks, row.total_failures,
    row.last_status_change_at, row.created_at, row.updated_at).run();
  return json({ monitor: monitorView(row) }, 201);
}

async function handlePatchMonitor(request, env, id) {
  const row = await getMonitorRow(env, id);
  if (!row) throw new HttpError(404, "monitor not found", "monitor_not_found");
  const body = await readJSON(request);
  const input = normalizeMonitorInput(body, row);
  const executor = await getNodeRow(env, input.executor_node_id);
  if (!executor) throw new HttpError(400, "executor node not found", "executor_not_found");
  const now = new Date().toISOString();
  await env.DB.prepare(
    `UPDATE service_monitors SET name = ?, kind = ?, target = ?, port = ?,
       family = ?, interval_seconds = ?, timeout_ms = ?, failure_threshold = ?,
       executor_node_id = ?, enabled = ?, maintenance_until = ?, updated_at = ?
     WHERE id = ?`,
  ).bind(input.name, input.kind, input.target, input.port, input.family,
    input.interval_seconds, input.timeout_ms, input.failure_threshold,
    input.executor_node_id, input.enabled ? 1 : 0, input.maintenance_until,
    now, id).run();
  return json({ monitor: monitorView(await getMonitorRow(env, id)) });
}

async function handleDeleteMonitor(env, id) {
  const row = await getMonitorRow(env, id);
  if (!row) throw new HttpError(404, "monitor not found", "monitor_not_found");
  await env.DB.prepare("DELETE FROM service_results WHERE monitor_id = ?").bind(id).run();
  await env.DB.prepare("DELETE FROM service_monitors WHERE id = ?").bind(id).run();
  return json({ ok: true });
}

async function monitorsForReport(env, nodeId) {
  const { results } = await env.DB.prepare(
    "SELECT * FROM service_monitors WHERE executor_node_id = ? AND enabled = 1 ORDER BY created_at ASC LIMIT 64",
  ).bind(nodeId).all();
  return results.map((row) => ({
    id: row.id,
    name: row.name,
    kind: row.kind,
    target: row.target,
    ...(row.port !== null && row.port !== undefined ? { port: row.port } : {}),
    family: row.family,
    interval_seconds: row.interval_seconds,
    timeout_ms: row.timeout_ms,
    version: row.updated_at,
  }));
}

// State machine: success -> up and resets the failure streak; failure
// increments the streak and only flips to down at failure_threshold.
// During maintenance results are recorded (and last_* refreshed) but
// status, streak and availability totals are left untouched.
async function applyMonitorResults(env, nodeId, results) {
  const now = new Date();
  const nowIso = now.toISOString();
  for (const item of results) {
    if (!item || typeof item !== "object" || typeof item.monitor_id !== "string") continue;
    const row = await getMonitorRow(env, item.monitor_id);
    if (!row || row.executor_node_id !== nodeId) continue;
    const ok = item.ok === true;
    const tsMs = Number(item.ts) > 0 ? Number(item.ts) * 1000 : now.getTime();
    const ts = new Date(Math.min(Math.max(tsMs, now.getTime() - MONITOR_RESULT_RETENTION_MS), now.getTime() + 60000)).toISOString();
    const latency = item.latency_ms !== undefined && Number.isFinite(Number(item.latency_ms))
      ? Number(item.latency_ms) : null;
    const statusCode = Number.isInteger(item.status_code) ? item.status_code : null;
    const errorText = typeof item.error === "string" && item.error ? item.error.slice(0, 200) : null;
    await env.DB.prepare(
      `INSERT INTO service_results (id, monitor_id, node_id, ts, ok, latency_ms, status_code, error)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(crypto.randomUUID(), row.id, nodeId, ts, ok ? 1 : 0, latency, statusCode, errorText).run();

    const maintenance = Boolean(row.maintenance_until && Date.parse(row.maintenance_until) > now.getTime());
    let status = row.status;
    let streak = Number(row.consecutive_failures || 0);
    let total = Number(row.total_checks || 0);
    let failures = Number(row.total_failures || 0);
    let changedAt = row.last_status_change_at;
    if (!maintenance) {
      total += 1;
      if (ok) {
        streak = 0;
        if (status !== "up") { status = "up"; changedAt = nowIso; }
      } else {
        failures += 1;
        streak += 1;
        if (streak >= Number(row.failure_threshold || 3) && status !== "down") {
          status = "down";
          changedAt = nowIso;
        }
      }
    }
    await env.DB.prepare(
      `UPDATE service_monitors SET status = ?, consecutive_failures = ?,
         last_checked_at = ?, last_latency_ms = ?, last_error = ?,
         total_checks = ?, total_failures = ?, last_status_change_at = ?
       WHERE id = ?`,
    ).bind(status, streak, ts, latency, ok ? null : errorText,
      total, failures, changedAt, row.id).run();
  }
  if (results.length) {
    const cutoff = new Date(now.getTime() - MONITOR_RESULT_RETENTION_MS).toISOString();
    await env.DB.prepare(
      "DELETE FROM service_results WHERE id IN (SELECT id FROM service_results WHERE ts < ? LIMIT 200)",
    ).bind(cutoff).run();
  }
}

async function handleEnroll(request, env) {
  const body = await readJSON(request);
  const code = cleanString(body.code, "code", 200, true);
  const variant = cleanString(body.variant, "variant", 20, true);
  if (!["probe", "node"].includes(variant)) throw new HttpError(400, "variant must be probe or node");
  const staticInfo = body.static === undefined ? null : sanitizeJSON(body.static);
  const codeHash = await sha256Hex(code);
  const row = await env.DB.prepare("SELECT * FROM nodes WHERE enroll_code_hash = ?").bind(codeHash).first();
  if (!row || !timingSafeEqual(row.enroll_code_hash || "", codeHash)) {
    throw new HttpError(401, "enrollment code is invalid", "enroll_invalid");
  }
  if (row.variant !== variant) throw new HttpError(409, "enrollment code variant mismatch", "variant_mismatch");
  if (!row.enroll_expires_at || Date.parse(row.enroll_expires_at) <= Date.now()) {
    throw new HttpError(410, "enrollment code has expired", "enroll_expired");
  }
  if (row.token_hash) throw new HttpError(409, "node is already enrolled", "already_enrolled");

  const token = randomToken(32);
  const now = new Date().toISOString();
  const result = await env.DB.prepare(
    `UPDATE nodes
       SET token_hash = ?, enroll_code_hash = NULL, enroll_expires_at = NULL,
           enrolled_at = ?, static_json = ?, updated_at = ?
     WHERE id = ? AND enroll_code_hash = ? AND token_hash IS NULL`,
  )
    .bind(await sha256Hex(token), now, staticInfo ? JSON.stringify(staticInfo) : null, now, row.id, codeHash)
    .run();
  if (!result.meta || result.meta.changes !== 1) {
    throw new HttpError(409, "enrollment code has already been used", "enroll_used");
  }
  invalidateQuotaCache();
  const quota = await currentQuota(env);
  return json({
    node_id: row.id,
    token,
    variant: row.variant,
    settings: parseStoredJSON(row.settings_json, normalizeSettings()),
    next_interval_seconds: quota.base_interval_seconds,
  }, 201);
}

async function handleReport(request, env) {
  const authorization = request.headers.get("authorization") || "";
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) throw new HttpError(401, "Bearer token required", "token_required");
  const tokenHash = await sha256Hex(match[1].trim());
  const row = await env.DB.prepare("SELECT * FROM nodes WHERE token_hash = ?").bind(tokenHash).first();
  if (!row || !timingSafeEqual(row.token_hash || "", tokenHash)) {
    throw new HttpError(401, "node token is invalid", "token_invalid");
  }

  const body = await readJSON(request);
  if (!Number.isSafeInteger(body.seq) || body.seq < 0) throw new HttpError(400, "seq must be a non-negative integer");
  const samples = body.samples === undefined ? [] : body.samples;
  const events = body.events === undefined ? [] : body.events;
  if (!Array.isArray(samples) || samples.length > 100) throw new HttpError(400, "samples must be an array of at most 100 items");
  if (!Array.isArray(events) || events.length > 100) throw new HttpError(400, "events must be an array of at most 100 items");
  const commandResults = body.command_results === undefined ? [] : body.command_results;
  if (!Array.isArray(commandResults) || commandResults.length > 64) {
    throw new HttpError(400, "command_results must be an array of at most 64 items");
  }
  const monitorResults = body.monitor_results === undefined ? [] : body.monitor_results;
  if (!Array.isArray(monitorResults) || monitorResults.length > 128) {
    throw new HttpError(400, "monitor_results must be an array of at most 128 items");
  }
  const cleanSamples = samples.map((sample) => sanitizeJSON(sample));
  const cleanEvents = events.map((event) => sanitizeJSON(event));
  const staticInfo = body.static === undefined ? undefined : sanitizeJSON(body.static);
  // Capability switch state is agent-reported and read-only here;
  // there is deliberately no API to change it remotely.
  const capabilities = body.capabilities && typeof body.capabilities === "object"
    ? { shutdown_enabled: body.capabilities.shutdown_enabled === true }
    : null;

  const current = await getNodeState(env, row.id);
  const viewing = Boolean(current?.view_until && current.view_until > Date.now());
  const duplicate = Boolean(current && Number.isSafeInteger(current.seq) && body.seq <= current.seq);
  if (!duplicate) {
    await saveNodeState(env, row.id, {
      seq: body.seq,
      latest: cleanSamples.length ? cleanSamples[cleanSamples.length - 1] : current?.latest || null,
      static: (() => {
        const base = staticInfo === undefined ? current?.static || null : staticInfo;
        if (!capabilities) return base;
        return { ...(base || {}), capabilities };
      })(),
      events: cleanEvents.slice(-20),
      received_at: new Date().toISOString(),
      view_until: current?.view_until || 0,
    });
  }
  await applyCommandResults(env, row.id, commandResults);
  await applyRebootConfirmations(env, row.id, cleanEvents);
  await applyMonitorResults(env, row.id, monitorResults);
  const commands = await pendingCommandsForReport(env, row.id);
  const monitors = await monitorsForReport(env, row.id);
  const state = { duplicate, viewing };
  const quota = await currentQuota(env);
  return json({
    ok: true,
    duplicate: Boolean(state.duplicate),
    next_interval_seconds: state.viewing ? 3 : quota.base_interval_seconds,
    commands,
    monitors,
  });
}

async function handleAdminNodes(request, env) {
  const { results } = await env.DB.prepare("SELECT * FROM nodes ORDER BY created_at ASC").all();
  const { results: stateRows } = await env.DB.prepare("SELECT * FROM node_state").all();
  const stateByNode = new Map(stateRows.map((row) => [row.node_id, parseNodeState(row)]));
  const states = results.map((row) => stateByNode.get(row.id) || null);
  const settings = await getSettings(env, true);
  return json({
    nodes: results.map((row, index) => nodeView(row, states[index])),
    settings: { budget_percent: settings.budget_percent },
    quota: quotaPreview(settings.enrolled_node_count, settings.budget_percent),
  });
}

async function handleCreateNode(request, env) {
  const body = await readJSON(request);
  const name = cleanString(body.name, "name", 80, true);
  const remark = cleanString(body.remark ?? "", "remark", 200);
  const settings = normalizeSettings(body.settings || body);
  const variant = settings.proxy_enabled ? "node" : "probe";
  if (body.variant !== undefined && body.variant !== variant) {
    throw new HttpError(400, "variant does not match proxy_enabled");
  }
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  await env.DB.prepare(
    `INSERT INTO nodes
      (id, name, remark, variant, proxy_enabled, settings_json, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(id, name, remark, variant, settings.proxy_enabled ? 1 : 0, JSON.stringify(settings), now, now)
    .run();
  const enroll = await createEnrollCode(env, id);
  const row = await getNodeRow(env, id);
  return json({
    node: nodeView(row),
    enroll_code: enroll.code,
    enroll_expires_at: enroll.expiresAt,
    install_command: installCommand(request, enroll.code, row.variant),
  }, 201);
}

async function handlePatchNode(request, env, id) {
  const row = await getNodeRow(env, id);
  if (!row) throw new HttpError(404, "node not found", "node_not_found");
  const body = await readJSON(request);
  const name = body.name === undefined ? row.name : cleanString(body.name, "name", 80, true);
  const remark = body.remark === undefined ? row.remark : cleanString(body.remark, "remark", 200);
  const existingSettings = parseStoredJSON(row.settings_json, normalizeSettings());
  const settings = normalizeSettings(body.settings || body, existingSettings);
  const variant = settings.proxy_enabled ? "node" : "probe";
  if (body.variant !== undefined && body.variant !== variant) {
    throw new HttpError(400, "variant does not match proxy_enabled");
  }
  const now = new Date().toISOString();
  await env.DB.prepare(
    "UPDATE nodes SET name = ?, remark = ?, variant = ?, proxy_enabled = ?, settings_json = ?, updated_at = ? WHERE id = ?",
  )
    .bind(name, remark, variant, settings.proxy_enabled ? 1 : 0, JSON.stringify(settings), now, id)
    .run();

  let enroll = null;
  if (body.regenerate_enroll_code === true) {
    if (row.token_hash && variant === row.variant) {
      throw new HttpError(409, "enrolled node does not need a new enrollment code", "already_enrolled");
    }
    enroll = await createEnrollCode(env, id);
  }
  const updated = await getNodeRow(env, id);
  return json({
    node: nodeView(updated, await getNodeState(env, id).catch(() => null)),
    replacement_required: Boolean(row.token_hash && variant !== row.variant),
    ...(enroll
      ? {
          enroll_code: enroll.code,
          enroll_expires_at: enroll.expiresAt,
          install_command: installCommand(request, enroll.code, updated.variant),
        }
      : {}),
  });
}

async function handleViewNode(env, id) {
  const row = await getNodeRow(env, id);
  if (!row) throw new HttpError(404, "node not found", "node_not_found");
  const current = await getNodeState(env, id);
  const viewUntil = Date.now() + VIEW_TTL_MS;
  await saveNodeState(env, id, {
    seq: current?.seq ?? null,
    latest: current?.latest || null,
    static: current?.static || null,
    events: current?.events || [],
    received_at: current?.received_at || null,
    view_until: viewUntil,
  });
  return json({ ok: true, node_id: id, viewing: true, view_until: viewUntil, next_interval_seconds: 3 });
}

async function handleSettings(request, env) {
  if (request.method === "GET") {
    const url = new URL(request.url);
    const previewPercent = url.searchParams.get("budget_percent");
    const settings = await getSettings(env, true);
    const percent = previewPercent === null ? settings.budget_percent : validateBudgetPercent(previewPercent);
    return json({
      budget_percent: settings.budget_percent,
      preview: quotaPreview(settings.enrolled_node_count, percent),
    });
  }
  const body = await readJSON(request);
  let percent;
  try {
    percent = validateBudgetPercent(body.budget_percent);
  } catch (err) {
    throw new HttpError(400, err.message);
  }
  await env.DB.prepare(
    `INSERT INTO settings (key, value, updated_at) VALUES ('budget_percent', ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
  )
    .bind(String(percent), new Date().toISOString())
    .run();
  invalidateQuotaCache();
  const settings = await getSettings(env, true);
  return json({ budget_percent: percent, preview: quotaPreview(settings.enrolled_node_count, percent) });
}

async function route(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (request.method === "POST" && path === "/api/v1/enroll") return handleEnroll(request, env);
  if (request.method === "POST" && path === "/api/v1/report") return handleReport(request, env);

  if (path.startsWith("/api/admin/")) {
    await verifyAccessJWT(request, env);
    if (request.method === "GET" && path === "/api/admin/nodes") return handleAdminNodes(request, env);
    if (request.method === "POST" && path === "/api/admin/nodes") return handleCreateNode(request, env);
    if (request.method === "GET" && path === "/api/admin/monitors") return handleListMonitors(env);
    if (request.method === "POST" && path === "/api/admin/monitors") return handleCreateMonitor(request, env);
    const monitorMatch = path.match(/^\/api\/admin\/monitors\/([^/]+)$/);
    if (request.method === "PATCH" && monitorMatch) {
      return handlePatchMonitor(request, env, decodeURIComponent(monitorMatch[1]));
    }
    if (request.method === "DELETE" && monitorMatch) {
      return handleDeleteMonitor(env, decodeURIComponent(monitorMatch[1]));
    }
    if ((request.method === "GET" || request.method === "PATCH") && path === "/api/admin/settings") {
      return handleSettings(request, env);
    }
    const nodeMatch = path.match(/^\/api\/admin\/nodes\/([^/]+)$/);
    if (request.method === "PATCH" && nodeMatch) return handlePatchNode(request, env, decodeURIComponent(nodeMatch[1]));
    const commandsMatch = path.match(/^\/api\/admin\/nodes\/([^/]+)\/commands$/);
    if (request.method === "POST" && commandsMatch) {
      return handleCreateCommand(request, env, decodeURIComponent(commandsMatch[1]));
    }
    if (request.method === "GET" && commandsMatch) {
      return handleListCommands(env, decodeURIComponent(commandsMatch[1]));
    }
    const viewMatch = path.match(/^\/api\/admin\/nodes\/([^/]+)\/view$/);
    if (request.method === "POST" && viewMatch) return handleViewNode(env, decodeURIComponent(viewMatch[1]));
    return error("not found", 404, "not_found");
  }

  if (path.startsWith("/api/")) return error("not found", 404, "not_found");
  if (env.ASSETS) return env.ASSETS.fetch(request);
  return error("not found", 404, "not_found");
}

export default {
  async fetch(request, env) {
    try {
      return await route(request, env);
    } catch (err) {
      if (err instanceof HttpError) return error(err.message, err.status, err.code);
      console.error(err);
      return error("internal error", 500, "internal_error");
    }
  },
};
