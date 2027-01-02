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
