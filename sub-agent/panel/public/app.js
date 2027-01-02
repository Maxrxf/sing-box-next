const PROTOCOLS = [
  ["xtls-reality", "xtls+reality", 443],
  ["hy2", "hy2", 443],
  ["anytls-reality", "anytls+reality", 8443],
  ["tuic", "tuic", 8443],
  ["naive", "naive", 2053],
  ["snell", "snell", 2083],
  ["vless-ws-tls", "vless+ws+tls", 2096],
];

const state = { nodes: [], quota: null, budgetPercent: 30, pollTimer: null, viewTimer: null, viewedNodeId: null };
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
      </article>`;
  }).join("");
  document.querySelectorAll(".view-node").forEach((button) => {
    button.addEventListener("click", () => startViewing(button.dataset.id));
  });
}

async function refresh() {
  if (document.hidden) return;
  try {
    const body = await api("/api/admin/nodes");
    state.nodes = body.nodes;
    state.quota = body.quota;
    state.budgetPercent = body.settings.budget_percent;
    $("#budget").value = state.budgetPercent;
    $("#updated").textContent = `更新于 ${new Date().toLocaleTimeString()}`;
    renderNodes();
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

renderProtocolInputs();
refresh();
schedulePolling();
