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
    if (sql.includes("FROM commands WHERE node_id")) {
      return this.commands
        .filter((c) => c.node_id === args[0])
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
        .slice(0, 50);
    }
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
    if (sql.includes("SET name = ?")) {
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
    { type: "reboot", payload: { kind: "tcp", target: "example.com" } },
    { type: "probe", payload: { kind: "icmp", target: "example.com" } },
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
