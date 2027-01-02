const PROTOCOLS = [
  ["xtls-reality", "xtls+reality", 443],
  ["hy2", "hy2", 443],
  ["anytls-reality", "anytls+reality", 8443],
  ["tuic", "tuic", 8443],
  ["naive", "naive", 2053],
  ["snell", "snell", 2083],
  ["vless-ws-tls", "vless+ws+tls", 2096],
];

const state = { nodes: [], monitors: [], quota: null, budgetPercent: 30, pollTimer: null, viewTimer: null, viewedNodeId: null, commands: {}, probeDrafts: {} };
const $ = (selector) => document.querySelector(selector);

function showError(message = "") {
  $("#error").textContent = message;
}

async function api(path, options = {}, retried = false) {
  const token = sessionStorage.getItem("sub-agent-admin-token") || "";
  const response = await fetch(path, {
    ...options,
    headers: {
      "content-type": "application/json",
      ...(token ? { "x-admin-token": token } : {}),
      ...(options.headers || {}),
    },
  });
  const body = await response.json().catch(() => ({}));
  if (response.status === 401 && !retried) {
    const supplied = window.prompt("请输入面板管理员令牌");
    if (supplied) {
      sessionStorage.setItem("sub-agent-admin-token", supplied.trim());
      return api(path, options, true);
    }
  }
  if (!response.ok) throw new Error(body?.error?.message || `请求失败：${response.status}`);
  return body;
}

function escapeHTML(value) {
  return String(value ?? "").replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[char]));
}

function formatPercent(value) {
  return Number.isFinite(Number(value)) ? `${Number(value).toFixed(2)}%` : "—";
}

function formatNumber(value) {
  const number = Number(value);
  return Number.isFinite(number) ? number.toFixed(2) : "—";
}

function formatBytes(value) {
  const bytes = Number(value);
  if (!Number.isFinite(bytes)) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let size = bytes;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) { size /= 1024; unit += 1; }
  return `${size.toFixed(2)} ${units[unit]}`;
}

function quotaText(quota) {
  if (!quota) return "配额未知";
  return `基础间隔 ${quota.base_interval_seconds} 秒 · 预计上报 ${quota.projected_daily_requests.toLocaleString()} / ${quota.free_daily_requests.toLocaleString()} 请求/天`;
}

function renderQuota() {
  $("#quota").textContent = quotaText(state.quota);
  renderBudgetPreview();
}

function previewQuota(percent) {
  const nodes = state.quota?.node_count || 0;
  const budget = Math.floor(100000 * percent / 100);
  const raw = nodes === 0 ? 3 : Math.ceil(86400 * nodes / budget);
  const interval = Math.min(60, Math.max(3, raw));
  const projected = nodes === 0 ? 0 : Math.ceil(86400 * nodes / interval);
  return { nodes, budget, raw, interval, projected, remaining: 100000 - projected, capped: raw > 60 };
}

function renderBudgetPreview() {
  const percent = Number($("#budget").value);
  $("#budget-value").textContent = `${percent}%`;
  const preview = previewQuota(percent);
  $("#budget-preview").innerHTML = `
    已注册节点 ${preview.nodes} 台；上报预算 ${preview.budget.toLocaleString()} 请求/天；
    基础间隔 <strong>${preview.interval} 秒</strong>；预计上报 ${preview.projected.toLocaleString()} 请求/天；
    剩余 ${preview.remaining.toLocaleString()} 请求/天。
    ${preview.capped ? '<div class="warning">警告：间隔已顶到 60 秒上限，预计上报仍超过所设预算。</div>' : ""}
  `;
}


function probeDraft(nodeId) {
  return state.probeDrafts[nodeId] || { kind: "tcp", target: "example.com", port: "443", family: "auto" };
}

function commandStatusText(status) {
  return { pending: "待下发", sent: "已下发", done: "完成", failed: "失败", expired: "已过期" }[status] || status;
}

function renderCommands(nodeId) {
  const list = state.commands[nodeId] || [];
  if (!list.length) return '<div class="muted">暂无探测记录</div>';
  return list.slice(0, 5).map((cmd) => {
    const r = cmd.result || {};
    const parts = [
      cmd.type === "probe"
        ? `${cmd.payload?.kind || cmd.type} ${cmd.payload?.target || ""}${cmd.payload?.port ? `:${cmd.payload.port}` : ""}`
        : cmd.type === "reboot" ? "重启" : "关机",
      commandStatusText(cmd.status),
    ];
    if (Number.isFinite(Number(r.latency_ms)) && r.latency_ms !== undefined) {
      parts.push(`${Number(r.latency_ms).toFixed(2)} ms`);
    }
    if (r.status_code) parts.push(`HTTP ${r.status_code}`);
    if (r.resolved?.length) parts.push(r.resolved.join(", "));
    if (r.error) parts.push(r.error);
    if (r.confirmed) parts.push("已确认重启");
    parts.push(new Date(cmd.finished_at || cmd.created_at).toLocaleTimeString());
    return `<div class="command">${escapeHTML(parts.join(" · "))}</div>`;
  }).join("");
}

function renderProbeSection(node) {
  const draft = probeDraft(node.id);
  const kindOptions = [["tcp", "TCP"], ["http", "HTTP"], ["dns", "DNS"], ["icmp", "ICMP"]]
    .map(([v, label]) => `<option value="${v}"${draft.kind === v ? " selected" : ""}>${label}</option>`).join("");
  const familyOptions = [["auto", "双栈"], ["v4", "IPv4"], ["v6", "IPv6"]]
    .map(([v, label]) => `<option value="${v}"${draft.family === v ? " selected" : ""}>${label}</option>`).join("");
  return `
    <div class="probe-box">
      <div class="probe-title">探测</div>
      <div class="probe-form">
        <select class="probe-kind" data-id="${escapeHTML(node.id)}" aria-label="探测类型">${kindOptions}</select>
        <input class="probe-target" data-id="${escapeHTML(node.id)}" value="${escapeHTML(draft.target)}" placeholder="目标域名或 URL" aria-label="探测目标">
        <input class="probe-port" data-id="${escapeHTML(node.id)}" type="number" min="1" max="65535" value="${escapeHTML(draft.port)}" aria-label="端口">
        <select class="probe-family" data-id="${escapeHTML(node.id)}" aria-label="地址族">${familyOptions}</select>
        <button type="button" class="send-probe" data-id="${escapeHTML(node.id)}">发送探测</button>
      </div>
      <div class="commands">${renderCommands(node.id)}</div>
    </div>`;
}

function renderPowerSection(node) {
  const shutdownEnabled = Boolean(node.capabilities?.shutdown_enabled);
  return `
    <div class="probe-box">
      <div class="probe-title">电源</div>
      <div class="probe-form">
        <button type="button" class="power-reboot" data-id="${escapeHTML(node.id)}" data-name="${escapeHTML(node.name)}">重启</button>
        <button type="button" class="power-shutdown" data-id="${escapeHTML(node.id)}" data-name="${escapeHTML(node.name)}" ${shutdownEnabled ? "" : "disabled"}>关机</button>
        ${shutdownEnabled ? "" : '<span class="muted">关机未开启：需在机器本机执行 sb capabilities --shutdown on</span>'}
      </div>
    </div>`;
}

async function sendPower(nodeId, nodeName, type) {
  const label = type === "reboot" ? "重启" : "关机";
  const impact = type === "reboot"
    ? `确认重启节点「${nodeName}」？机器将短暂离线，代理与探针都会中断，重启后自动恢复上报。`
    : `确认关机节点「${nodeName}」？机器将完全离线，只能通过服务商控制台开机，面板无法远程开机。`;
  if (!window.confirm(impact)) return;
  try {
    await api(`/api/admin/nodes/${encodeURIComponent(nodeId)}/commands`, {
      method: "POST",
      body: JSON.stringify({ type, payload: {} }),
    });
    await loadCommands(nodeId);
    renderNodes();
    showError("");
  } catch (err) {
    showError(err.message);
  }
}

async function loadCommands(nodeId) {
  try {
    const body = await api(`/api/admin/nodes/${encodeURIComponent(nodeId)}/commands`);
    state.commands[nodeId] = body.commands;
  } catch {
    state.commands[nodeId] = state.commands[nodeId] || [];
  }
}

async function sendProbe(nodeId) {
  const draft = probeDraft(nodeId);
  const payload = { kind: draft.kind, target: draft.target.trim(), family: draft.family };
  if (draft.kind === "tcp" && draft.port) payload.port = Number(draft.port);
  try {
    await api(`/api/admin/nodes/${encodeURIComponent(nodeId)}/commands`, {
      method: "POST",
      body: JSON.stringify({ type: "probe", payload }),
    });
    await loadCommands(nodeId);
    renderNodes();
    showError("");
  } catch (err) {
    showError(err.message);
  }
}

function renderNodes() {
  $("#empty").hidden = state.nodes.length !== 0;
  $("#nodes").innerHTML = state.nodes.map((node) => {
    const latest = node.latest || {};
    const info = node.static || {};
    const pct = (used, total) => formatPercent(total ? used * 100 / total : NaN);
    const uptime = latest.uptime_seconds ? `${Math.floor(latest.uptime_seconds / 86400)}天${Math.floor(latest.uptime_seconds % 86400 / 3600)}小时` : "—";
    const bootEpoch = info.boot_time || (latest.ts && latest.uptime_seconds ? latest.ts - latest.uptime_seconds : 0);
    const bootTime = bootEpoch ? new Date(bootEpoch * 1000).toLocaleString() : "—";
    const statusText = node.status === "online" ? "在线" : node.status === "offline" ? "离线" : "待安装";
    return `
      <article class="node" data-node-id="${escapeHTML(node.id)}">
        <div class="node-head">
          <strong>${escapeHTML(node.name)}</strong>
          <span class="badge ${escapeHTML(node.status)}">${statusText}</span>
        </div>
        <div class="muted">${escapeHTML(node.variant)} · ${node.proxy_enabled ? "代理开启" : "纯探针"}${node.remark ? ` · ${escapeHTML(node.remark)}` : ""}</div>
        <div class="metrics">
          <span>CPU ${formatPercent(latest.cpu_percent)}</span>
          <span>负载 ${formatNumber(latest.load1)} / ${formatNumber(latest.load5)} / ${formatNumber(latest.load15)}</span>
          <span>内存 ${formatBytes(latest.memory_used)} / ${formatBytes(latest.memory_total)} (${pct(latest.memory_used, latest.memory_total)})</span>
          <span>Swap ${formatBytes(latest.swap_used)} / ${formatBytes(latest.swap_total)} (${pct(latest.swap_used, latest.swap_total)})</span>
          <span>磁盘 ${formatBytes(latest.disk_used)} / ${formatBytes(latest.disk_total)} (${pct(latest.disk_used, latest.disk_total)})</span>
          <span>磁盘IO 读 ${formatBytes(latest.disk_read_rate)}/s · 写 ${formatBytes(latest.disk_write_rate)}/s</span>
          <span>下行 ${formatBytes(latest.net_rx_rate)}/s</span>
          <span>上行 ${formatBytes(latest.net_tx_rate)}/s</span>
          <span>累计下行 ${formatBytes(latest.net_rx_bytes)}</span>
          <span>累计上行 ${formatBytes(latest.net_tx_bytes)}</span>
          <span>TCP v4/v6 ${escapeHTML(latest.tcp4 ?? "—")} / ${escapeHTML(latest.tcp6 ?? "—")}</span>
          <span>UDP v4/v6 ${escapeHTML(latest.udp4 ?? "—")} / ${escapeHTML(latest.udp6 ?? "—")}</span>
          <span>运行 ${uptime}</span>
          <span>启动 ${escapeHTML(bootTime)}</span>
          <span>进程 ${escapeHTML(latest.processes ?? "—")}</span>
        </div>
        <div class="muted">${escapeHTML(info.hostname || "")} · ${escapeHTML(info.os || "")} · 内核 ${escapeHTML(info.kernel || "—")} · ${escapeHTML(info.arch || "")}</div>
        <div class="muted">${escapeHTML(info.cpu_model || "")} · ${escapeHTML(info.cpu_cores ?? "—")} 核 · Agent ${escapeHTML(info.agent_version || "—")}</div>
        <div class="muted">IPv4 ${escapeHTML((info.ipv4 || []).join(", ") || "无")} · IPv6 ${escapeHTML((info.ipv6 || []).join(", ") || "无")}</div>
        <div class="muted">最后上报：${escapeHTML(node.last_report_at || "尚未上报")}</div>
        <button type="button" class="view-node" data-id="${escapeHTML(node.id)}">查看并加速到 3 秒</button>
        ${renderProbeSection(node)}
        ${renderPowerSection(node)}
      </article>`;
  }).join("");
  document.querySelectorAll(".view-node").forEach((button) => {
    button.addEventListener("click", () => startViewing(button.dataset.id));
  });
  const bindDraft = (selector, field) => {
    document.querySelectorAll(selector).forEach((el) => {
      el.addEventListener("input", () => {
        const draft = probeDraft(el.dataset.id);
        draft[field] = el.value;
        state.probeDrafts[el.dataset.id] = draft;
      });
      el.addEventListener("change", () => {
        const draft = probeDraft(el.dataset.id);
        draft[field] = el.value;
        state.probeDrafts[el.dataset.id] = draft;
      });
    });
  };
  bindDraft(".probe-kind", "kind");
  bindDraft(".probe-target", "target");
  bindDraft(".probe-port", "port");
  bindDraft(".probe-family", "family");
  document.querySelectorAll(".send-probe").forEach((button) => {
    button.addEventListener("click", () => sendProbe(button.dataset.id));
  });
  document.querySelectorAll(".power-reboot").forEach((button) => {
    button.addEventListener("click", () => sendPower(button.dataset.id, button.dataset.name, "reboot"));
  });
  document.querySelectorAll(".power-shutdown").forEach((button) => {
    button.addEventListener("click", () => sendPower(button.dataset.id, button.dataset.name, "shutdown"));
  });
}


function monitorStatusText(status) {
  return { up: "正常", down: "故障", maintenance: "维护中", unknown: "未知" }[status] || status;
}

function renderMonitors() {
  const executorSelect = $("#monitor-executor");
  const currentExecutor = executorSelect.value;
  executorSelect.innerHTML = state.nodes.map((node) =>
    `<option value="${escapeHTML(node.id)}">${escapeHTML(node.name)}</option>`).join("");
  if (state.nodes.some((node) => node.id === currentExecutor)) executorSelect.value = currentExecutor;

  $("#monitors-empty").hidden = state.monitors.length !== 0;
  const nodeName = (id) => state.nodes.find((node) => node.id === id)?.name || id;
  $("#monitors").innerHTML = state.monitors.map((m) => {
    const availability = m.availability_percent === null || m.availability_percent === undefined
      ? "—" : `${Number(m.availability_percent).toFixed(2)}%`;
    const latency = m.last_latency_ms === null || m.last_latency_ms === undefined
      ? "—" : `${Number(m.last_latency_ms).toFixed(2)} ms`;
    const lastChecked = m.last_checked_at ? new Date(m.last_checked_at).toLocaleTimeString() : "尚未检查";
    const maintenance = m.status === "maintenance";
    return `
      <article class="monitor">
        <div class="monitor-head">
          <strong>${escapeHTML(m.name)}</strong>
          <span class="badge ${escapeHTML(m.status)}">${monitorStatusText(m.status)}${m.enabled ? "" : " · 已停用"}</span>
        </div>
        <div class="muted">${escapeHTML(m.kind.toUpperCase())} ${escapeHTML(m.target)}${m.port ? `:${m.port}` : ""} · ${escapeHTML(m.family)} · 每 ${m.interval_seconds} 秒 · 执行节点 ${escapeHTML(nodeName(m.executor_node_id))}</div>
        <div class="metrics">
          <span>延迟 ${latency}</span>
          <span>可用率 ${availability}（${m.total_checks - m.total_failures}/${m.total_checks}）</span>
          <span>连续失败 ${m.consecutive_failures} / 阈值 ${m.failure_threshold}</span>
          <span>最近检查 ${escapeHTML(lastChecked)}</span>
        </div>
        ${m.last_error ? `<div class="muted">最近错误：${escapeHTML(m.last_error)}</div>` : ""}
        <div class="monitor-actions">
          <button type="button" class="monitor-toggle" data-id="${escapeHTML(m.id)}">${m.enabled ? "停用" : "启用"}</button>
          <button type="button" class="monitor-maintenance" data-id="${escapeHTML(m.id)}">${maintenance ? "结束维护" : "维护 1 小时"}</button>
          <button type="button" class="monitor-delete" data-id="${escapeHTML(m.id)}">删除</button>
        </div>
      </article>`;
  }).join("");
  document.querySelectorAll(".monitor-toggle").forEach((button) => {
    button.addEventListener("click", () => patchMonitor(button.dataset.id, {
      enabled: !state.monitors.find((m) => m.id === button.dataset.id)?.enabled,
    }));
  });
  document.querySelectorAll(".monitor-maintenance").forEach((button) => {
    button.addEventListener("click", () => {
      const m = state.monitors.find((item) => item.id === button.dataset.id);
      patchMonitor(button.dataset.id, {
        maintenance_until: m?.status === "maintenance"
          ? null : new Date(Date.now() + 3600000).toISOString(),
      });
    });
  });
  document.querySelectorAll(".monitor-delete").forEach((button) => {
    button.addEventListener("click", async () => {
      try {
        await api(`/api/admin/monitors/${encodeURIComponent(button.dataset.id)}`, { method: "DELETE" });
        await refresh();
      } catch (err) { showError(err.message); }
    });
  });
}

async function patchMonitor(id, patch) {
  try {
    await api(`/api/admin/monitors/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(patch),
    });
    await refresh();
    showError("");
  } catch (err) { showError(err.message); }
}

async function loadMonitors() {
  try {
    const body = await api("/api/admin/monitors");
    state.monitors = body.monitors;
  } catch {
    state.monitors = state.monitors || [];
  }
}

async function refresh() {
  if (document.hidden) return;
  try {
    const body = await api("/api/admin/nodes");
    state.nodes = body.nodes;
    await Promise.all([...state.nodes.map((node) => loadCommands(node.id)), loadMonitors()]);
    state.quota = body.quota;
    state.budgetPercent = body.settings.budget_percent;
    $("#budget").value = state.budgetPercent;
    $("#updated").textContent = `更新于 ${new Date().toLocaleTimeString()}`;
    renderNodes();
    renderMonitors();
    renderQuota();
    showError("");
  } catch (err) {
    showError(err.message);
  }
}

function schedulePolling() {
  clearInterval(state.pollTimer);
  if (!document.hidden) state.pollTimer = setInterval(refresh, 5000);
}

async function sendViewHeartbeat() {
  if (!state.viewedNodeId || document.hidden) return;
  try {
    await api(`/api/admin/nodes/${encodeURIComponent(state.viewedNodeId)}/view`, { method: "POST", body: "{}" });
  } catch (err) {
    showError(err.message);
  }
}

function startViewing(nodeId) {
  state.viewedNodeId = nodeId;
  sendViewHeartbeat();
  clearInterval(state.viewTimer);
  state.viewTimer = setInterval(sendViewHeartbeat, 5000);
}

function renderProtocolInputs() {
  $("#protocols").innerHTML = PROTOCOLS.map(([id, label, port]) => `
    <label class="check">
      <input type="checkbox" name="protocol" value="${id}" checked>
      ${label} <input type="number" name="port-${id}" value="${port}" min="1" max="65535" aria-label="${label} 端口">
    </label>`).join("");
}

$("#create-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const proxyEnabled = form.get("proxy_enabled") === "on";
  const protocols = form.getAll("protocol");
  const ports = {};
  for (const [id] of PROTOCOLS) ports[id] = Number(form.get(`port-${id}`));
  try {
    const body = await api("/api/admin/nodes", {
      method: "POST",
      body: JSON.stringify({
        name: form.get("name"),
        remark: form.get("remark"),
        settings: {
          proxy_enabled: proxyEnabled,
          protocols,
          ports,
          sni: form.get("sni"),
          cdn_preferred: form.get("cdn_preferred"),
        },
      }),
    });
    $("#install-command").value = body.install_command;
    $("#install-box").hidden = false;
    event.currentTarget.reset();
    $("#protocol-box").hidden = true;
    await refresh();
  } catch (err) {
    showError(err.message);
  }
});

document.querySelector('[name="proxy_enabled"]').addEventListener("change", (event) => {
  $("#protocol-box").hidden = !event.currentTarget.checked;
});

$("#copy-command").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("#install-command").value);
  $("#copy-command").textContent = "已复制";
  setTimeout(() => { $("#copy-command").textContent = "复制安装命令"; }, 1500);
});

$("#budget").addEventListener("input", renderBudgetPreview);
$("#save-budget").addEventListener("click", async () => {
  try {
    const body = await api("/api/admin/settings", {
      method: "PATCH",
      body: JSON.stringify({ budget_percent: Number($("#budget").value) }),
    });
    state.quota = body.preview;
    renderQuota();
    showError("");
  } catch (err) {
    showError(err.message);
  }
});

document.addEventListener("visibilitychange", () => {
  schedulePolling();
  if (!document.hidden) {
    refresh();
    sendViewHeartbeat();
  }
});

$("#monitor-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const payload = {
    name: form.get("name"),
    kind: form.get("kind"),
    target: form.get("target"),
    family: form.get("family"),
    interval_seconds: Number(form.get("interval_seconds")) || 60,
    failure_threshold: Number(form.get("failure_threshold")) || 3,
    executor_node_id: form.get("executor_node_id"),
  };
  if (form.get("port")) payload.port = Number(form.get("port"));
  try {
    await api("/api/admin/monitors", { method: "POST", body: JSON.stringify(payload) });
    event.currentTarget.reset();
    await refresh();
    showError("");
  } catch (err) { showError(err.message); }
});

renderProtocolInputs();
refresh();
schedulePolling();
