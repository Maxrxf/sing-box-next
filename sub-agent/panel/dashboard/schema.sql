CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

INSERT OR IGNORE INTO settings (key, value, updated_at)
VALUES ('budget_percent', '30', '1970-01-01T00:00:00.000Z');

CREATE TABLE IF NOT EXISTS nodes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  remark TEXT NOT NULL DEFAULT '',
  variant TEXT NOT NULL CHECK (variant IN ('probe', 'node')),
  proxy_enabled INTEGER NOT NULL DEFAULT 0 CHECK (proxy_enabled IN (0, 1)),
  settings_json TEXT NOT NULL,
  token_hash TEXT,
  enroll_code_hash TEXT,
  enroll_expires_at TEXT,
  enrolled_at TEXT,
  static_json TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_token_hash
  ON nodes (token_hash)
  WHERE token_hash IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_enroll_code_hash
  ON nodes (enroll_code_hash)
  WHERE enroll_code_hash IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_nodes_created_at ON nodes (created_at);

CREATE TABLE IF NOT EXISTS node_state (
  node_id TEXT PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
  seq INTEGER,
  latest_json TEXT,
  static_json TEXT,
  events_json TEXT NOT NULL DEFAULT '[]',
  received_at TEXT,
  view_until INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS commands (
  id TEXT PRIMARY KEY,
  node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'done', 'failed', 'expired')),
  result_json TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  sent_at TEXT,
  finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_commands_node_status ON commands (node_id, status);

CREATE TABLE IF NOT EXISTS service_monitors (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('tcp', 'http', 'dns', 'icmp')),
  target TEXT NOT NULL,
  port INTEGER,
  family TEXT NOT NULL DEFAULT 'auto' CHECK (family IN ('auto', 'v4', 'v6')),
  interval_seconds INTEGER NOT NULL DEFAULT 60,
  timeout_ms INTEGER NOT NULL DEFAULT 3000,
  failure_threshold INTEGER NOT NULL DEFAULT 3,
  executor_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  maintenance_until TEXT,
  status TEXT NOT NULL DEFAULT 'unknown' CHECK (status IN ('unknown', 'up', 'down')),
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  last_checked_at TEXT,
  last_latency_ms REAL,
  last_error TEXT,
  total_checks INTEGER NOT NULL DEFAULT 0,
  total_failures INTEGER NOT NULL DEFAULT 0,
  last_status_change_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_service_monitors_executor
  ON service_monitors (executor_node_id, enabled);

CREATE TABLE IF NOT EXISTS service_results (
  id TEXT PRIMARY KEY,
  monitor_id TEXT NOT NULL REFERENCES service_monitors(id) ON DELETE CASCADE,
  node_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  ok INTEGER NOT NULL CHECK (ok IN (0, 1)),
  latency_ms REAL,
  status_code INTEGER,
  error TEXT
);

CREATE INDEX IF NOT EXISTS idx_service_results_monitor_ts
  ON service_results (monitor_id, ts);
