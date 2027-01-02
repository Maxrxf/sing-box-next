import assert from "node:assert/strict";
import test from "node:test";
import worker, { __resetCachesForTest } from "../src/index.js";
import { quotaPreview, validateBudgetPercent } from "../src/quota.js";

class FakeStatement {
  constructor(db, sql) {
    this.db = db;
    this.sql = sql.replace(/\s+/g, " ").trim();
    this.args = [];
  }
  bind(...args) {
    this.args = args;
    return this;
  }
  async first() {
    const rows = this.db.query(this.sql, this.args);
    return rows[0] || null;
  }
  async all() {
    return { results: this.db.query(this.sql, this.args) };
  }
  async run() {
    return this.db.execute(this.sql, this.args);
  }
}

class FakeDB {
  constructor() {
    this.settings = new Map([["budget_percent", "30"]]);
    this.nodes = [];
    this.states = new Map();
    this.commands = [];
    this.monitors = [];
    this.monitorResults = [];
  }
  prepare(sql) {
    return new FakeStatement(this, sql);
  }
  query(sql, args) {
    if (sql.includes("FROM settings")) {
      const value = this.settings.get("budget_percent");
      return value === undefined ? [] : [{ value }];
    }
    if (sql.includes("COUNT(*)")) {
      return [{ count: this.nodes.filter((node) => node.token_hash).length }];
    }
    if (sql.includes("FROM nodes WHERE enroll_code_hash")) {
      return this.nodes.filter((node) => node.enroll_code_hash === args[0]);
    }
    if (sql.includes("FROM nodes WHERE token_hash")) {
      return this.nodes.filter((node) => node.token_hash === args[0]);
    }
    if (sql.includes("FROM nodes WHERE id")) {
      return this.nodes.filter((node) => node.id === args[0]);
    }
    if (sql.includes("FROM nodes ORDER BY")) return [...this.nodes];
    if (sql.includes("FROM node_state WHERE node_id")) {
      const row = this.states.get(args[0]);
      return row ? [row] : [];
    }
    if (sql.includes("FROM commands WHERE node_id = ? AND status IN")) {
      return this.commands
        .filter((c) => c.node_id === args[0] && ["pending", "sent"].includes(c.status) && c.expires_at > args[1])
        .sort((a, b) => a.created_at.localeCompare(b.created_at))
        .slice(0, 16);
    }
    if (sql.includes("FROM commands WHERE id")) {
      return this.commands.filter((c) => c.id === args[0] && c.node_id === args[1] && c.type === "reboot");
    }
    if (sql.includes("FROM commands WHERE node_id")) {
      return this.commands
        .filter((c) => c.node_id === args[0])
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
        .slice(0, 50);
    }
    if (sql.includes("FROM service_monitors WHERE executor_node_id")) {
      return this.monitors.filter((m) => m.executor_node_id === args[0] && m.enabled === 1).slice(0, 64);
    }
    if (sql.includes("FROM service_monitors WHERE id")) {
      return this.monitors.filter((m) => m.id === args[0]);
    }
    if (sql.includes("FROM service_monitors ORDER BY")) return [...this.monitors];
    if (sql.includes("FROM node_state")) return [...this.states.values()];
    throw new Error(`unhandled query: ${sql}`);
  }
  execute(sql, args) {
    if (sql.startsWith("INSERT INTO nodes")) {
      const [id, name, remark, variant, proxy_enabled, settings_json, created_at, updated_at] = args;
      this.nodes.push({
        id, name, remark, variant, proxy_enabled, settings_json,
        token_hash: null, enroll_code_hash: null, enroll_expires_at: null,
        enrolled_at: null, static_json: null, created_at, updated_at,
      });
      return { meta: { changes: 1 } };
    }
    if (sql.includes("SET enroll_code_hash = ?")) {
      const node = this.nodes.find((item) => item.id === args[3]);
      if (!node) return { meta: { changes: 0 } };
      node.enroll_code_hash = args[0];
      node.enroll_expires_at = args[1];
      node.updated_at = args[2];
      return { meta: { changes: 1 } };
    }
    if (sql.includes("SET token_hash = ?")) {
      const node = this.nodes.find((item) => item.id === args[4] && item.enroll_code_hash === args[5] && !item.token_hash);
      if (!node) return { meta: { changes: 0 } };
      node.token_hash = args[0];
      node.enroll_code_hash = null;
      node.enroll_expires_at = null;
      node.enrolled_at = args[1];
      node.static_json = args[2];
      node.updated_at = args[3];
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE nodes") && sql.includes("SET name = ?")) {
      const node = this.nodes.find((item) => item.id === args[6]);
      if (!node) return { meta: { changes: 0 } };
      [node.name, node.remark, node.variant, node.proxy_enabled, node.settings_json, node.updated_at] = args;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO node_state")) {
      const [node_id, seq, latest_json, static_json, events_json, received_at, view_until] = args;
      this.states.set(node_id, { node_id, seq, latest_json, static_json, events_json, received_at, view_until });
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO commands")) {
      const [id, node_id, type, payload_json, status, result_json, created_at, expires_at, sent_at, finished_at] = args;
      this.commands.push({ id, node_id, type, payload_json, status, result_json, created_at, expires_at, sent_at, finished_at });
      return { meta: { changes: 1 } };
    }
    if (sql.includes("SET status = 'expired'")) {
      let changes = 0;
      for (const c of this.commands) {
        if (c.node_id === args[0] && ["pending", "sent"].includes(c.status) && c.expires_at <= args[1]) {
          c.status = "expired"; changes += 1;
        }
      }
      return { meta: { changes } };
    }
    if (sql.includes("SET status = 'sent'")) {
      const c = this.commands.find((item) => item.id === args[1] && item.status === "pending");
      if (!c) return { meta: { changes: 0 } };
      c.status = "sent"; c.sent_at = args[0];
      return { meta: { changes: 1 } };
    }
    if (sql.includes("SET status = ?, result_json")) {
      const c = this.commands.find((item) => item.id === args[3] && item.node_id === args[4]
        && ["pending", "sent"].includes(item.status));
      if (!c) return { meta: { changes: 0 } };
      c.status = args[0]; c.result_json = args[1]; c.finished_at = args[2];
      return { meta: { changes: 1 } };
    }
    if (sql.includes("SET result_json = ? WHERE id")) {
      const c = this.commands.find((item) => item.id === args[1] && item.node_id === args[2]);
      if (!c) return { meta: { changes: 0 } };
      c.result_json = args[0];
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO service_monitors")) {
      const [id, name, kind, target, port, family, interval_seconds, timeout_ms,
        failure_threshold, executor_node_id, enabled, maintenance_until, status,
        consecutive_failures, last_checked_at, last_latency_ms, last_error,
        total_checks, total_failures, last_status_change_at, created_at, updated_at] = args;
      this.monitors.push({ id, name, kind, target, port, family, interval_seconds,
        timeout_ms, failure_threshold, executor_node_id, enabled, maintenance_until,
        status, consecutive_failures, last_checked_at, last_latency_ms, last_error,
        total_checks, total_failures, last_status_change_at, created_at, updated_at });
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE service_monitors SET name")) {
      const m = this.monitors.find((item) => item.id === args[12]);
      if (!m) return { meta: { changes: 0 } };
      [m.name, m.kind, m.target, m.port, m.family, m.interval_seconds, m.timeout_ms,
        m.failure_threshold, m.executor_node_id, m.enabled, m.maintenance_until,
        m.updated_at] = args;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("UPDATE service_monitors SET status")) {
      const m = this.monitors.find((item) => item.id === args[8]);
      if (!m) return { meta: { changes: 0 } };
      [m.status, m.consecutive_failures, m.last_checked_at, m.last_latency_ms,
        m.last_error, m.total_checks, m.total_failures, m.last_status_change_at] = args;
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO service_results")) {
      const [id, monitor_id, node_id, ts, ok, latency_ms, status_code, error] = args;
      this.monitorResults.push({ id, monitor_id, node_id, ts, ok, latency_ms, status_code, error });
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("DELETE FROM service_results WHERE id IN")) {
      const before = this.monitorResults.length;
      this.monitorResults = this.monitorResults.filter((r) => r.ts >= args[0]);
      return { meta: { changes: before - this.monitorResults.length } };
    }
    if (sql.startsWith("DELETE FROM service_results WHERE monitor_id")) {
      this.monitorResults = this.monitorResults.filter((r) => r.monitor_id !== args[0]);
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("DELETE FROM service_monitors")) {
      this.monitors = this.monitors.filter((m) => m.id !== args[0]);
      return { meta: { changes: 1 } };
    }
    if (sql.startsWith("INSERT INTO settings")) {
      this.settings.set("budget_percent", args[0]);
      return { meta: { changes: 1 } };
    }
    throw new Error(`unhandled execute: ${sql}`);
  }
}

function makeEnv(overrides = {}) {
  __resetCachesForTest();
  const db = new FakeDB();
  return {
    DB: db,
    ENVIRONMENT: "development",
    ADMIN_DEV_BYPASS: "true",
    ...overrides,
  };
}

async function call(env, path, options = {}) {
  const response = await worker.fetch(new Request(`https://panel.example.com${path}`, options), env);
  return { status: response.status, body: await response.json() };
}

function post(body, headers = {}) {
  return {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(body),
  };
}

test("quota formula follows free-tier budget and warns at the 60 second cap", () => {
  assert.equal(quotaPreview(1, 30).base_interval_seconds, 3);
  assert.equal(quotaPreview(5, 30).base_interval_seconds, 15);
  assert.equal(quotaPreview(10, 30).base_interval_seconds, 29);
  assert.equal(quotaPreview(20, 30).base_interval_seconds, 58);
  const capped = quotaPreview(21, 30);
  assert.equal(capped.base_interval_seconds, 60);
  assert.equal(capped.capped_at_60_seconds, true);
  assert.equal(capped.over_budget, true);
  assert.match(capped.warning, /60 秒上限/);
  assert.throws(() => validateBudgetPercent(32));
  assert.throws(() => validateBudgetPercent(5));
});

test("admin routes fail closed in production without Access configuration", async () => {
  const env = makeEnv({ ENVIRONMENT: "production", ADMIN_DEV_BYPASS: "false" });
  const result = await call(env, "/api/admin/nodes");
  assert.equal(result.status, 503);
  assert.equal(result.body.error.code, "access_not_configured");
});

test("admin token provides the simple deployment login", async () => {
  const env = makeEnv({ ENVIRONMENT: "production", ADMIN_DEV_BYPASS: "false", ADMIN_TOKEN: "test-admin-token" });
  const denied = await call(env, "/api/admin/nodes");
  assert.equal(denied.status, 401);
  const allowed = await call(env, "/api/admin/nodes", { headers: { "x-admin-token": "test-admin-token" } });
  assert.equal(allowed.status, 200);
});

test("enrollment code is hashed, single-use, and variant-bound", async () => {
  const env = makeEnv();
  const created = await call(env, "/api/admin/nodes", post({
    name: "hk-1",
    settings: { proxy_enabled: false },
  }));
  assert.equal(created.status, 201);
  assert.match(created.body.install_command, /--variant probe --code /);
  assert.notEqual(env.DB.nodes[0].enroll_code_hash, created.body.enroll_code);
  assert.equal(env.DB.nodes[0].enroll_code_hash.length, 64);

  const wrongVariant = await call(env, "/api/v1/enroll", post({
    code: created.body.enroll_code,
    variant: "node",
    static: { hostname: "hk-1" },
  }));
  assert.equal(wrongVariant.status, 409);

  const enrolled = await call(env, "/api/v1/enroll", post({
    code: created.body.enroll_code,
    variant: "probe",
    static: { hostname: "hk-1" },
  }));
  assert.equal(enrolled.status, 201);
  assert.equal(enrolled.body.node_id, created.body.node.id);
  assert.ok(enrolled.body.token);
  assert.notEqual(env.DB.nodes[0].token_hash, enrolled.body.token);

  const reused = await call(env, "/api/v1/enroll", post({
    code: created.body.enroll_code,
    variant: "probe",
  }));
  assert.equal(reused.status, 401);
});

test("report requires token, stores latest state, and view heartbeat accelerates to 3 seconds", async () => {
  const env = makeEnv();
  const created = await call(env, "/api/admin/nodes", post({ name: "sg-1", settings: { proxy_enabled: true } }));
  const enrolled = await call(env, "/api/v1/enroll", post({
    code: created.body.enroll_code,
    variant: "node",
    static: { hostname: "sg-1" },
  }));
  assert.equal(enrolled.status, 201);

  const settings = await call(env, "/api/admin/settings", {
    method: "PATCH",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ budget_percent: 10 }),
  });
  assert.equal(settings.status, 200);
  assert.equal(settings.body.preview.base_interval_seconds, 9);

  const unauthorized = await call(env, "/api/v1/report", post(
    { seq: 1, samples: [{ cpu_percent: 10 }], events: [] },
    { authorization: "Bearer wrong-token" },
  ));
  assert.equal(unauthorized.status, 401);

  const report = await call(env, "/api/v1/report", post(
    { seq: 1, samples: [{ cpu_percent: 10 }, { cpu_percent: 12 }], events: [] },
    { authorization: `Bearer ${enrolled.body.token}` },
  ));
  assert.equal(report.status, 200);
  assert.equal(report.body.next_interval_seconds, 9);
  assert.deepEqual(report.body.commands, []);

  const duplicate = await call(env, "/api/v1/report", post(
    { seq: 1, samples: [{ cpu_percent: 99 }], events: [] },
    { authorization: `Bearer ${enrolled.body.token}` },
  ));
  assert.equal(duplicate.body.duplicate, true);

  const view = await call(env, `/api/admin/nodes/${created.body.node.id}/view`, post({}));
  assert.equal(view.status, 200);
  assert.equal(view.body.next_interval_seconds, 3);

  const accelerated = await call(env, "/api/v1/report", post(
    { seq: 2, samples: [{ cpu_percent: 13 }], events: [] },
    { authorization: `Bearer ${enrolled.body.token}` },
  ));
  assert.equal(accelerated.body.next_interval_seconds, 3);

  const nodes = await call(env, "/api/admin/nodes");
  assert.equal(nodes.body.nodes[0].latest.cpu_percent, 13);
  assert.equal(nodes.body.nodes[0].viewing, true);
});

test("settings preview and node patch validate inputs", async () => {
  const env = makeEnv();
  const invalid = await call(env, "/api/admin/settings", {
    method: "PATCH",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ budget_percent: 32 }),
  });
  assert.equal(invalid.status, 400);

  const preview = await call(env, "/api/admin/settings?budget_percent=50");
  assert.equal(preview.status, 200);
  assert.equal(preview.body.budget_percent, 30);
  assert.equal(preview.body.preview.budget_percent, 50);

  const created = await call(env, "/api/admin/nodes", post({ name: "jp-1", settings: { proxy_enabled: false } }));
  const patched = await call(env, `/api/admin/nodes/${created.body.node.id}`, {
    method: "PATCH",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ settings: { proxy_enabled: true, protocols: ["hy2"], ports: { hy2: 8443 } } }),
  });
  assert.equal(patched.status, 200);
  assert.equal(patched.body.node.variant, "node");
  assert.deepEqual(patched.body.node.settings.protocols, ["hy2"]);
  assert.equal(patched.body.node.settings.ports.hy2, 8443);
});

async function enrolledNode(env, name = "probe-1") {
  const created = await call(env, "/api/admin/nodes", post({ name, settings: { proxy_enabled: false } }));
  const enrolled = await call(env, "/api/v1/enroll", post({
    code: created.body.enroll_code, variant: "probe", static: { hostname: name },
  }));
  assert.equal(enrolled.status, 201);
  return { nodeId: created.body.node.id, token: enrolled.body.token };
}

test("probe command creation validates type and payload", async () => {
  const env = makeEnv();
  const { nodeId } = await enrolledNode(env);
  const bad = [
    { type: "shell", payload: { kind: "tcp", target: "example.com" } },
    { type: "probe", payload: { kind: "bogus", target: "example.com" } },
    { type: "probe", payload: { kind: "tcp", target: "" } },
    { type: "probe", payload: { kind: "tcp", target: "x".repeat(254) } },
    { type: "probe", payload: { kind: "tcp", target: "example.com", port: 0 } },
    { type: "probe", payload: { kind: "tcp", target: "example.com", port: 65536 } },
    { type: "probe", payload: { kind: "tcp", target: "example.com", family: "v5" } },
    { type: "probe", payload: { kind: "http", target: "ftp://example.com" } },
    { type: "probe", payload: { kind: "http", target: "not a url" } },
  ];
  for (const body of bad) {
    const result = await call(env, `/api/admin/nodes/${nodeId}/commands`, post(body));
    assert.equal(result.status, 400, JSON.stringify(body));
  }
  const missing = await call(env, "/api/admin/nodes/nope/commands", post({
    type: "probe", payload: { kind: "tcp", target: "example.com" },
  }));
  assert.equal(missing.status, 404);

  const ok = await call(env, `/api/admin/nodes/${nodeId}/commands`, post({
    type: "probe",
    payload: { kind: "tcp", target: "example.com", timeout_ms: 99999 },
  }));
  assert.equal(ok.status, 201);
  assert.equal(ok.body.command.status, "pending");
  assert.equal(ok.body.command.payload.port, 443);
  assert.equal(ok.body.command.payload.timeout_ms, 10000);
  assert.equal(ok.body.command.payload.family, "auto");
});

test("report delivers commands, applies results once, and expires stale commands", async () => {
  const env = makeEnv();
  const { nodeId, token } = await enrolledNode(env);
  const auth = { authorization: `Bearer ${token}` };

  const created = await call(env, `/api/admin/nodes/${nodeId}/commands`, post({
    type: "probe", payload: { kind: "dns", target: "example.com" },
  }));
  const commandId = created.body.command.id;

  const first = await call(env, "/api/v1/report", post({ seq: 1, samples: [] }, auth));
  assert.equal(first.body.commands.length, 1);
  assert.equal(first.body.commands[0].id, commandId);
  assert.equal(first.body.commands[0].payload.kind, "dns");
  assert.ok(first.body.commands[0].expires_at_unix > Math.floor(Date.now() / 1000));

  // Re-delivery while sent (agent deduplicates by id).
  const second = await call(env, "/api/v1/report", post({ seq: 2, samples: [] }, auth));
  assert.equal(second.body.commands.length, 1);

  const done = await call(env, "/api/v1/report", post({
    seq: 3,
    samples: [],
    command_results: [{ id: commandId, ok: true, latency_ms: 12.34, resolved: ["93.184.216.34"] }],
  }, auth));
  assert.deepEqual(done.body.commands, []);

  // Repeat receipt is ignored and does not flip the result.
  await call(env, "/api/v1/report", post({
    seq: 4, samples: [],
    command_results: [{ id: commandId, ok: false, error: "late" }],
  }, auth));
  let list = await call(env, `/api/admin/nodes/${nodeId}/commands`);
  assert.equal(list.body.commands[0].status, "done");
  assert.equal(list.body.commands[0].result.latency_ms, 12.34);
  assert.deepEqual(list.body.commands[0].result.resolved, ["93.184.216.34"]);
  assert.ok(list.body.commands[0].sent_at);
  assert.ok(list.body.commands[0].finished_at);

  // Failed receipt and expiry.
  const failedCmd = await call(env, `/api/admin/nodes/${nodeId}/commands`, post({
    type: "probe", payload: { kind: "tcp", target: "10.0.0.1", port: 22 },
  }));
  await call(env, "/api/v1/report", post({
    seq: 5, samples: [],
    command_results: [{ id: failedCmd.body.command.id, ok: false, error: "blocked_private_target" }],
  }, auth));
  const stale = await call(env, `/api/admin/nodes/${nodeId}/commands`, post({
    type: "probe", payload: { kind: "tcp", target: "example.com" },
  }));
  const staleRow = env.DB.commands.find((c) => c.id === stale.body.command.id);
  staleRow.expires_at = new Date(Date.now() - 1000).toISOString();
  const after = await call(env, "/api/v1/report", post({ seq: 6, samples: [] }, auth));
  assert.deepEqual(after.body.commands, []);
  list = await call(env, `/api/admin/nodes/${nodeId}/commands`);
  const byId = Object.fromEntries(list.body.commands.map((c) => [c.id, c.status]));
  assert.equal(byId[failedCmd.body.command.id], "failed");
  assert.equal(byId[stale.body.command.id], "expired");
});

test("service monitor CRUD validates executor and fields", async () => {
  const env = makeEnv();
  const { nodeId } = await enrolledNode(env);
  const badExecutor = await call(env, "/api/admin/monitors", post({
    name: "x", kind: "tcp", target: "example.com", executor_node_id: "nope",
  }));
  assert.equal(badExecutor.status, 400);
  const badKind = await call(env, "/api/admin/monitors", post({
    name: "x", kind: "bogus", target: "example.com", executor_node_id: nodeId,
  }));
  assert.equal(badKind.status, 400);

  const created = await call(env, "/api/admin/monitors", post({
    name: "panel tcp", kind: "tcp", target: "example.com", port: 443,
    interval_seconds: 5, failure_threshold: 2, executor_node_id: nodeId,
  }));
  assert.equal(created.status, 201);
  assert.equal(created.body.monitor.status, "unknown");
  assert.equal(created.body.monitor.interval_seconds, 30); // clamped
  assert.equal(created.body.monitor.failure_threshold, 2);
  assert.equal(created.body.monitor.availability_percent, null);
  const monitorId = created.body.monitor.id;

  const patched = await call(env, `/api/admin/monitors/${monitorId}`, {
    method: "PATCH",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ enabled: false }),
  });
  assert.equal(patched.status, 200);
  assert.equal(patched.body.monitor.enabled, false);
  assert.equal(patched.body.monitor.name, "panel tcp");

  const list = await call(env, "/api/admin/monitors");
  assert.equal(list.body.monitors.length, 1);

  const deleted = await call(env, `/api/admin/monitors/${monitorId}`, { method: "DELETE" });
  assert.equal(deleted.status, 200);
  assert.equal((await call(env, "/api/admin/monitors")).body.monitors.length, 0);
  const missing = await call(env, `/api/admin/monitors/${monitorId}`, { method: "DELETE" });
  assert.equal(missing.status, 404);
});

test("monitor results drive threshold, maintenance and recovery state machine", async () => {
  const env = makeEnv();
  const { nodeId, token } = await enrolledNode(env);
  const auth = { authorization: `Bearer ${token}` };
  const created = await call(env, "/api/admin/monitors", post({
    name: "icmp cf", kind: "icmp", target: "1.1.1.1",
    failure_threshold: 2, executor_node_id: nodeId,
  }));
  assert.equal(created.status, 201);
  const monitorId = created.body.monitor.id;
  let seq = 0;
  const report = async (results) => call(env, "/api/v1/report", post(
    { seq: ++seq, samples: [], monitor_results: results }, auth,
  ));
  const nowSec = () => Math.floor(Date.now() / 1000);
  const fail = () => ({ monitor_id: monitorId, ts: nowSec(), ok: false, latency_ms: 3000, error: "timeout" });
  const ok = () => ({ monitor_id: monitorId, ts: nowSec(), ok: true, latency_ms: 12.5 });
  const view = async () => (await call(env, "/api/admin/monitors")).body.monitors[0];

  // Definition is delivered to the executor on report.
  const first = await report([]);
  assert.equal(first.body.monitors.length, 1);
  assert.equal(first.body.monitors[0].id, monitorId);
  assert.equal(first.body.monitors[0].kind, "icmp");
  assert.ok(first.body.monitors[0].version);

  await report([fail()]);
  let m = await view();
  assert.equal(m.status, "unknown"); // below threshold
  assert.equal(m.consecutive_failures, 1);

  await report([fail()]);
  m = await view();
  assert.equal(m.status, "down");
  assert.equal(m.total_checks, 2);
  assert.equal(m.total_failures, 2);
  assert.equal(m.availability_percent, 0);
  assert.ok(m.last_status_change_at);

  await report([ok()]);
  m = await view();
  assert.equal(m.status, "up");
  assert.equal(m.consecutive_failures, 0);
  assert.equal(m.availability_percent, 33.33);
  assert.equal(m.last_latency_ms, 12.5);
  assert.equal(m.last_error, null);

  // Maintenance: results recorded, status/streak/totals untouched.
  const maint = await call(env, `/api/admin/monitors/${monitorId}`, {
    method: "PATCH",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ maintenance_until: new Date(Date.now() + 3600000).toISOString() }),
  });
  assert.equal(maint.body.monitor.status, "maintenance");
  await report([fail(), fail()]);
  m = await view();
  assert.equal(m.status, "maintenance");
  assert.equal(m.total_checks, 3);
  assert.equal(m.consecutive_failures, 0);
  assert.equal(env.DB.monitorResults.length, 5);

  // Cross-node results are ignored.
  const other = await enrolledNode(env, "other-1");
  await call(env, "/api/v1/report", post(
    { seq: 1, samples: [], monitor_results: [fail()] },
    { authorization: `Bearer ${other.token}` },
  ));
  assert.equal(env.DB.monitorResults.length, 5);
});

test("power commands: create, 5min expiry, capabilities view, reboot confirmed", async () => {
  const env = makeEnv();
  const { nodeId: powerNodeId, token: powerToken } = await enrolledNode(env, "power-1");
  const node = { id: powerNodeId, token: powerToken };
  const create = (body) => call(env, `/api/admin/nodes/${node.id}/commands`, post(body));

  const bad = await create({ type: "shell", payload: {} });
  assert.equal(bad.status, 400);
  const badCap = await create({ type: "capabilities", payload: { shutdown_enabled: true } });
  assert.equal(badCap.status, 400);

  const before = Date.now();
  const reboot = await create({ type: "reboot", payload: { ignored: "x" } });
  assert.equal(reboot.status, 201);
  assert.equal(reboot.body.command.type, "reboot");
  assert.deepEqual(reboot.body.command.payload, {});
  const ttl = Date.parse(reboot.body.command.expires_at) - before;
  assert.ok(ttl > 4.9 * 60 * 1000 && ttl <= 5 * 60 * 1000 + 1000, `ttl ${ttl}`);

  const shutdown = await create({ type: "shutdown", payload: {} });
  assert.equal(shutdown.status, 201);

  // Capabilities default false, then agent report flips the view.
  let nodes = await call(env, "/api/admin/nodes");
  assert.equal(nodes.body.nodes[0].capabilities.shutdown_enabled, false);
  await call(env, "/api/v1/report", post(
    { seq: 1, samples: [], capabilities: { shutdown_enabled: true } },
    { authorization: `Bearer ${node.token}` },
  ));
  nodes = await call(env, "/api/admin/nodes");
  assert.equal(nodes.body.nodes[0].capabilities.shutdown_enabled, true);

  // Receipt + reboot_confirmed event annotates the command result.
  await call(env, "/api/v1/report", post(
    {
      seq: 2, samples: [],
      command_results: [{ id: reboot.body.command.id, ok: true }],
      events: [{ type: "reboot_confirmed", ts: 1, command_id: reboot.body.command.id }],
    },
    { authorization: `Bearer ${node.token}` },
  ));
  const list = await call(env, `/api/admin/nodes/${node.id}/commands`);
  const cmd = list.body.commands.find((c) => c.id === reboot.body.command.id);
  assert.equal(cmd.status, "done");
  assert.equal(cmd.result.confirmed, true);
});
