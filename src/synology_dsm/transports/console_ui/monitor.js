"use strict";
const $ = (s) => document.querySelector(s);
const dialog = $("dialog");

const icons = {
  cpu: "M5 5h14v14H5zM9 9h6v6H9zM9 2v3m6-3v3M9 19v3m6-3v3M2 9h3m-3 6h3m14-6h3m-3 6h3",
  memory: "M2 5h20v13H2zM6 9v4m4-4v4m4-4v4m4-4v4M6 18v2m4-2v2m4-2v2m4-2v2",
  disk: "M3 13h18v6H3zM3 13l3-8h12l3 8M6 16h.1m3 0h.1",
  temp: "M9 14V5a3 3 0 0 1 6 0v9a5 5 0 1 1-6 0M12 9v8M18 6h3m-3 4h2",
  up: "M12 20V4M5 11l7-7 7 7",
  down: "M12 4v16M5 13l7 7 7-7",
  link: "M4 4h16v10H4zM12 14v5m-8 0h16",
  server: "M3 4h18v7H3zM3 13h18v7H3zM7 7.5h.1M7 16.5h.1",
  overview: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  audit: "M5 3h10l4 4v14H5zM14 3v5h5M9 12h6M9 16h5",
  next: "M9 5l7 7-7 7",
  refresh:
    "M20 10a8 8 0 0 0-14-3L3 10m0-6v6h6m-5 4a8 8 0 0 0 14 3l3-3m0 6v-6h-6",
  logout: "M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5",
  shield: "M12 2 3 6v5q1 8 9 11 8-3 9-11V6zM8 12l3 3 5-6",
  clock: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 2",
  pulse: "M2 12h5l3-8 4 16 3-8h5",
  actions:
    "M8 5H6a2 2 0 0 0-2 2v13a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1V7a2 2 0 0 0-2-2h-2 M8 3h8v4H8zM8 14l3 3 5-6",
  warn: "M12 3 2 21h20L12 3zM12 10v4m0 3v.2",
  trash:
    "M3 6h18M9 6V3h6v3M5 6l1 14a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1l1-14M10 10v7M14 10v7",
  upload: "M4 15v5h16v-5M12 16V3m-5 5 5-5 5 5",
  folders:
    "M3 6a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM3 10h18",
  close: "M6 6l12 12M6 18 18 6",
};
const icon = (k, n = 18) =>
  `<svg width="${n}" height="${n}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${icons[k]}"/></svg>`;
for (const b of document.querySelectorAll(".brand"))
  b.innerHTML = `<svg width="34" height="36" viewBox="0 0 34 36" aria-hidden="true"><path fill="#5440dd" d="M1 10 17 1l16 9v16l-16 9L1 26z"/><path fill="#897bff" d="M1 10 17 1l16 9-16 9z"/><path fill="#6953f7" d="M1 10 17 19v16L1 26z"/><path fill="none" stroke="#fff" stroke-width="2.5" d="m6 13 11 6 11-6m-22 7 11 6 11-6"/></svg>DSM Skill`;
const esc = (v) =>
  String(v ?? "").replace(
    /[&<>"']/g,
    (ch) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        ch
      ],
  );
const pad = (n) => String(n).padStart(2, "0");
function date(v, timeOnly = false) {
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return "—";
  return (
    (timeOnly ? "" : `${pad(d.getMonth() + 1)}-${pad(d.getDate())} `) +
    [d.getHours(), d.getMinutes(), d.getSeconds()].map(pad).join(":")
  );
}
const time = (v) => date(v, true);

const tabs = {
  overview: "监控概览",
  pulse: "健康问题",
  shield: "策略与权限",
  actions: "操作审批",
  audit: "审计记录",
};
const domains = {
  system: "系统",
  storage: "存储",
  network: "网络",
  virtualization: "虚拟机",
  containers: "容器",
};
const sources = {
  identity: "设备信息",
  system: "系统概览",
  resources: "资源监控",
  storage: "卷与硬盘",
  network: "网卡概览",
};
const reasons = {
  permission_denied: "权限不足",
  auth_failed: "认证失败",
  version_unsupported: "版本不兼容",
  probe_failed: "读取失败",
  not_configured: "未接入",
  ok: "可读取",
};
const severity = {
  critical: "严重",
  warning: "警告",
  notice: "提示",
  healthy: "正常",
  unknown: "未确定",
};
const status = {
  normal: "正常",
  degraded: "降级",
  crashed: "损毁",
  initialized: "已初始化",
  not_initialized: "未初始化",
  system_partition_failed: "系统分区异常",
  read_only: "只读",
  repairing: "修复中",
  unknown: "未知",
  up: "已连接",
  down: "已断开",
  warning: "警告",
  failing: "异常",
};
const actionStates = {
  pending: "待审批",
  approved: "已批准",
  cancelled: "已拒绝",
  executed: "已执行",
  expired: "已过期",
  failed: "失败",
  executing: "执行中",
};
const errors = {
  BUSY: "请稍后再刷新，采样间隔至少 30 秒。",
  PERMISSION_DENIED: "观察账号的权限不足。",
  AUTH_FAILED: "观察账号登录失败，请在本机检查凭据。",
  TLS_ERROR: "无法验证设备证书，已停止连接。",
  TIMEOUT: "读取超时。",
  CONNECTION_FAILED: "无法连接设备。",
  AUDIT_UNAVAILABLE: "本机审计链无法校验，已停止读取。",
  INTERNAL_ERROR: "本机审计或采集不可用。",
  POLICY_DENIED: "只读策略阻止了此次连接。",
  CAPABILITY_UNAVAILABLE: "设备不支持本次读取。",
  LOGOUT_FAILED: "无法确认 DSM 会话已注销。",
  csrf: "CSRF 安全令牌校验失败，请重新进入控制台。",
  approvals_disabled: "当前为只读展示模式，未启用控制台审批（--allow-approvals）。",
  stale_preview: "审批状态或过期时间已变化，请刷新核对最新记录。",
  expired: "审批已过期，本地暂存已清理。",
  not_pending: "该申请当前不是待审批状态。",
  not_found: "未找到对应的审批记录。",
  already_finished: "该申请已结束，无法继续更改。",
  policy_changed: "目标策略或设备身份已变更，禁止批准。",
  actions_unavailable: "本地审批数据库不可用或校验异常。",
  history_unavailable: "本地监控历史不可用或权限异常。",
  confirmation_required: "请勾选二次确认后再提交。",
  invalid_input: "请求参数格式不正确。",
};

let token = "",
  csrfToken = "",
  approvalsEnabled = false,
  expires = 0,
  tab = "overview",
  busy = false,
  snap = null,
  policyData = null,
  actionsData = null,
  log = null,
  historyPoints = [],
  trendWindow = 30,
  actionFilter = "all",
  nic = 0,
  until = 0,
  next = 0;
let page = 0,
  filter = "",
  result = "all",
  who = "all",
  fault = "",
  auditFault = false,
  toastTimer;

const number = Number.isFinite;
const fmt = (n) => (number(n) ? Number(n.toFixed(1)).toString() : "—");
const pct = (n) => (number(n) ? fmt(n) + "%" : "—");
const clamp = (n) => Math.min(100, Math.max(0, n));
function scale(n) {
  if (!number(n)) return ["—", ""];
  if (n === 0) return [0, "B"];
  const u = Math.max(0, Math.min(5, Math.floor(Math.log2(n) / 10)));
  return [
    Number((n / 1024 ** u).toFixed(2)),
    ["B", "KiB", "MiB", "GiB", "TiB", "PiB"][u],
  ];
}
const size = (n) => scale(n).join(" ").trim();
const rateText = (n) => {
  if (!number(n)) return "—";
  const [v, u] = scale(n);
  return `${v} ${u}/s`;
};
const chip = (label, c = "") => `<span class="chip ${c}">${esc(label)}</span>`;
const empty = (msg) => `<div class="empty">${esc(msg)}</div>`;
const title = (kind, text, detail = "") =>
  `<div class="panelhead"><h2>${icon(kind, 19)}${text}</h2>${detail}</div>`;
const panel = (body) => `<section class="panel">${body}</section>`;
const row = (a, b) => `<div class="row">${a}${b}</div>`;
const link = (key, text) =>
  `<button class="link" data-tab="${key}">${text} ${icon("next", 14)}</button>`;
const entry = (label, note, end) =>
  `<div class="entry"><div><b>${esc(label)}</b><p>${esc(note)}</p></div><div class="tail">${end}</div></div>`;
const bar = (n) =>
  `<svg class="bar" viewBox="0 0 100 8" preserveAspectRatio="none" aria-hidden="true"><rect class="track" width="100" height="8" rx="1.2"/><rect class="fill" width="${number(n) ? clamp(n) : 0}" height="8" rx="1.2"/></svg>`;

function toast(text) {
  clearTimeout(toastTimer);
  const el = $("#toast");
  if (!el) return;
  el.textContent = text;
  el.hidden = false;
  toastTimer = setTimeout(() => {
    el.hidden = true;
  }, 4200);
}

function metric(k, name, tone, n, detail) {
  return `<section class="metric panel ${tone}"><div><h2>${icon(k, 17)}${name}</h2><strong>${fmt(n)}${number(n) ? "<span>%</span>" : ""}</strong><small>${esc(detail)}</small></div>
 <svg class="ring" viewBox="0 0 88 88" fill="none" stroke-width="9" aria-hidden="true"><circle cx="44" cy="44" r="37" class="track"/>${number(n) && n > 0 ? `<circle cx="44" cy="44" r="37" pathLength="100" stroke="currentColor" stroke-linecap="round" stroke-dasharray="${clamp(n)} 100"/>` : ""}</svg></section>`;
}

function overview(s) {
  const v = s.volumes,
    d = s.disks,
    c = s.cpu,
    m = s.memory;
  const valid = v.length && v.every((x) => number(x.used) && x.size > 0);
  const sum = (key) => v.reduce((a, b) => a + b[key], 0);
  const used = valid ? sum("used") : null,
    total = valid ? sum("size") : null;
  const stats = `<div class="metrics">
 ${metric("cpu", "CPU 使用率", "purple", c.total, number(c.load) ? "1 分钟负载 " + c.load.toFixed(2) : "负载未知")}
 ${metric("memory", "内存使用率", "blue", m.used, number(m.total) ? "系统总量 " + size(m.total) : "总量未知")}
 ${metric("disk", "存储使用率", "teal", valid ? (100 * used) / total : null, valid ? size(used) + " / " + size(total) : "容量不完整")}</div>`;
  const counts = s.health.items.filter((i) => i.level !== "notice").length;
  const alerts = `<section class="panel summary"><div class="cover ${counts ? "warn" : "info"}">${icon("pulse", 20)}</div>
 <b>${counts ? counts + " 项健康告警" : "健康检查"}</b><span class="detail">${counts ? esc(s.health.items[0].message) : "部分覆盖 · 总体状态未确定"}</span>
 <div class="cap"><small>${s.temperature != null ? "系统温度 " + s.temperature + " °C" : ""}${s.uptime != null ? "　运行 " + Math.floor(s.uptime / 86400) + " 天 " + (Math.floor(s.uptime / 3600) % 24) + " 小时" : ""}</small>${link("pulse", "查看详情")}</div></section>`;
  const vols = panel(
    title("disk", "存储卷", chip(v.length ? v.length + " 个卷" : "未取得")) +
      (v
        .map((x) => {
          const p =
            number(x.used) && x.size > 0 ? (100 * x.used) / x.size : null;
          return `<div class="volume ${p >= 95 ? "red" : p >= 85 ? "amber" : "teal"}">
  ${row(`<div class="flex"><b>${esc(x.label)}</b>${chip(status[x.status] || "未知", x.status === "normal" ? "good" : "")}</div>`, `<span class="percent">${pct(p)}</span>`)}
  ${bar(p)}${row(`<small>已用 ${size(x.used)}</small>`, `<small>总量 ${size(x.size)}</small>`)}</div>`;
        })
        .join("") || empty("卷容量不可用")),
  );
  const disks = panel(
    title(
      "temp",
      "硬盘温度",
      `<small>${d.length ? d.length + " 块硬盘 · °C" : "未取得"}</small>`,
    ) +
      (d
        .map((x) => {
          const t = x.temperature,
            limits = x.thresholds;
          const tone =
            limits && t >= limits[1]
              ? "red"
              : limits && t >= limits[0]
                ? "amber"
                : "purple";
          return `<div class="drive ${tone}"><b>${esc(x.label)}</b><small>${x.type === "nvme" ? "NVMe" : x.type === "unknown" ? "未知" : esc(x.type.toUpperCase())}</small>${bar(number(t) ? (t * 100) / Math.max(85, ...d.map((y) => y.temperature || 0)) : null)}<strong>${fmt(t)}${number(t) ? " °C" : ""}</strong></div>`;
        })
        .join("") || empty("硬盘温度不可用")),
  );
  return (
    stats + alerts + `<div class="pair">${vols}${disks}</div>` + traffic(s)
  );
}

function traffic(s) {
  const n = s.interfaces[nic];
  if (!n) return panel(title("link", "网络流量") + empty("网卡数据不可用"));
  const chooser = `<div class="flex">${chip(status[n.state] || "未知", n.state === "up" ? "good" : "")}<small>${n.speed ? n.speed + " Mbps" : ""}</small><select id="nic" aria-label="网卡接口">${s.interfaces.map((x, i) => `<option value="${i}" ${i === nic ? "selected" : ""}>${esc(x.label)} · ${esc(x.kind.toUpperCase())}</option>`).join("")}</select></div>`;
  const top = Math.max(n.rx || 0, n.tx || 0, 1);
  const rate = (k, t, cls, num) => {
    const [value, u] = scale(num);
    return `<div class="rate ${cls}"><span class="direction">${icon(k, 17)}${t}</span><strong>${value}<small>${u ? u + "/s" : ""}</small></strong>${bar(number(num) ? (num / top) * 100 : null)}</div>`;
  };
  return panel(
    title("link", "网络流量", chooser) +
      `<div class="traffic">${rate("down", "接收", "blue", n.rx)}${rate("up", "发送", "teal", n.tx)}</div><small>收发速率按同一比例显示，最长条代表当前较高速率。</small>`,
  );
}

function trend() {
  if (!historyPoints.length) return "";
  const points = historyPoints.slice(-trendWindow);
  const chooser = `<div class="flex"><select id="trendWindow" aria-label="趋势采样窗口"><option value="30" ${trendWindow === 30 ? "selected" : ""}>最近 30 次</option><option value="120" ${trendWindow === 120 ? "selected" : ""}>全部（最多 120 次）</option></select></div>`;
  if (points.length === 1) {
    return panel(
      title("pulse", "监控历史趋势", chooser) +
        empty(
          `已保存 1 次本地非密钥历史采样（${date(points[0].at)}），至少需要 2 次不同时间采样以绘制趋势曲线。缺失字段保持 —（不补零）。`,
        ),
    );
  }
  const start = Date.parse(points[0].at),
    end = Date.parse(points.at(-1).at);
  if (!(end > start)) {
    return panel(
      title("pulse", "监控历史趋势", chooser) +
        empty("已有多次采样但时间戳相同，等待下一次不同时间采样以绘制折线。"),
    );
  }
  const series = [
    ["cpu", "#6355df", "CPU %"],
    ["memory", "#3479d9", "内存 %"],
    ["storage", "#0c987c", "存储 %"],
  ];
  const lines = series
    .map(([k, color]) => {
      let pen = "M",
        path = "",
        dots = "";
      for (const p of points) {
        if (!number(p[k])) {
          pen = "M";
          continue;
        }
        const x = ((Date.parse(p.at) - start) / (end - start)) * 1000;
        const y = 103 - clamp(p[k]);
        path += `${pen}${x.toFixed(2)} ${y.toFixed(2)}`;
        dots += `<circle cx="${x.toFixed(2)}" cy="${y.toFixed(2)}" r="2.4" fill="${color}"/>`;
        pen = "L";
      }
      return (
        (path
          ? `<path d="${path}" fill="none" stroke="${color}" stroke-width="2.3" vector-effect="non-scaling-stroke"/>`
          : "") + dots
      );
    })
    .join("");
  const recentRows = points
    .slice(-10)
    .reverse()
    .map(
      (p) =>
        `<tr><td>${esc(date(p.at))}</td><td>${pct(p.cpu)}</td><td>${pct(p.memory)}</td><td>${pct(p.storage)}</td><td>${number(p.temperature) ? fmt(p.temperature) + " °C" : "—"}</td><td>${number(p.load) ? p.load.toFixed(2) : "—"}</td><td>${esc(rateText(p.rx))} / ${esc(rateText(p.tx))}</td><td>${chip(severity[p.health] || "未确定", p.health === "critical" ? "bad" : p.health === "warning" ? "warn" : "")}</td></tr>`,
    )
    .join("");
  return panel(
    title("pulse", "监控历史趋势", chooser) +
      `<div class="legend">${series.map(([, c, label]) => `<span><i style="background:${c}"></i>${label}</span>`).join("")}<span class="muted">本地非密钥持久化 · 缺失值断线不补零</span></div>
      <svg viewBox="0 0 1000 106" class="trend" preserveAspectRatio="none" aria-label="CPU、内存和存储使用率趋势，范围 0 至 100%"><path d="M0 3H1000M0 53H1000M0 103H1000" stroke="#e4e8ef" fill="none"/>${lines}</svg>
      <div class="ticks">${esc(date(start))}<span>${points.length} 次采样</span>${esc(date(end))}</div>
      <details class="trend-table"><summary>查看最近 ${Math.min(10, points.length)} 次采样明细（缺失字段保留 —）</summary><div class="scroll"><table><thead><tr><th>时间</th><th>CPU</th><th>内存</th><th>存储</th><th>系统温度</th><th>1m 负载</th><th>网络收 / 发</th><th>健康</th></tr></thead><tbody>${recentRows}</tbody></table></div></details>`,
  );
}

function health(s) {
  const h = s.health;
  return (
    panel(
      title(
        "pulse",
        "综合健康报告",
        chip(
          "总体 · " + severity[h.status],
          h.status === "critical"
            ? "bad"
            : h.status === "warning"
              ? "warn"
              : "",
        ),
      ) +
        `<div class="statusgrid">${Object.entries(h.domains)
          .map(
            ([k, d]) =>
              `<div><b>${domains[k]}</b>${chip(severity[d.status], d.status === "critical" ? "bad" : d.status === "warning" ? "warn" : "")}<small>${d.coverage === "partial" ? "部分覆盖" : reasons[d.reason] || "未观测"}</small></div>`,
          )
          .join("")}</div>
 <p class="muted">仅评估可读取的指标。未观测的领域可能存在风险。</p>` +
        link("shield", "查看策略与覆盖"),
    ) +
    panel(
      title("warn", "问题与提示", chip(h.items.length + " 项")) +
        (h.items
          .map((i) =>
            entry(
              i.message,
              [domains[i.domain], i.resource, i.code]
                .filter(Boolean)
                .join(" · "),
              chip(
                severity[i.level],
                i.level === "critical"
                  ? "bad"
                  : i.level === "warning"
                    ? "warn"
                    : "info",
              ),
            ),
          )
          .join("") || empty("已观测指标未触发告警。")),
    ) +
    panel(
      title("disk", "硬盘状态摘要") +
        (s.disks
          .map((d) =>
            entry(
              d.label,
              "SMART 摘要 · " +
                (status[d.smart] || "未知") +
                (number(d.life) ? "　剩余寿命 " + d.life + "%" : ""),
              chip(
                status[d.status] || "未知",
                d.status === "normal" ? "good" : "",
              ),
            ),
          )
          .join("") || empty("未获得硬盘摘要")),
    )
  );
}

function pinBadge(pin) {
  if (!pin) return chip("未知");
  if (pin.status === "pinned") return chip("已固定 " + pin.prefix + "…", "good");
  if (pin.status === "invalid") return chip("固定文件异常", "bad");
  return chip("尚未固定", "info");
}

function policyPanels() {
  if (!policyData) {
    return panel(
      title("shield", "目标策略与目录权限") +
        empty(auditFault ? "审计校验失败，策略已隐藏。" : "正在读取目标策略…"),
    );
  }
  const p = policyData;
  const fp = p.file_policy;
  const readChips = fp.read_roots.length
    ? fp.read_roots.map((r) => chip(r, "info")).join("")
    : chip("未配置（只读列表除外）");
  const writeChips = fp.write_roots.length
    ? fp.write_roots.map((r) => chip(r, "warn")).join("")
    : chip("[]（默认关闭）", "good");
  const reservedChips = fp.reserved_segments.map((r) => chip(r)).join("");
  const left = panel(
    title(
      "folders",
      "目标策略与目录权限",
      `<div class="chips">${chip("目标 " + p.target, "info")}${chip(p.environment === "production" ? "生产环境" : "开发环境")}${chip(fp.write_enabled ? "已开放写目录" : "默认写入关闭", fp.write_enabled ? "warn" : "good")}</div>`,
    ) +
      '<p class="muted">目录读写边界与写开关在本控制台仅作只读展示；修改需编辑本机私有 YAML 配置。</p>' +
      entry(
        "只读共享目录 (read_roots)",
        "允许浏览与读取文件的共享路径边界",
        `<div class="chips">${readChips}</div>`,
      ) +
      entry(
        "可写共享目录 (write_roots)",
        fp.write_enabled
          ? "仅列出目录允许 File Station 写入；删除与覆盖仍需人工审批"
          : "空列表（Fail-Closed）：所有写入在登录 NAS 前即被策略拒绝",
        `<div class="chips">${writeChips}</div>`,
      ) +
      entry(
        "保留保护路径段",
        "禁止访问、创建或删除的敏感目录名",
        `<div class="chips">${reservedChips}</div>`,
      ) +
      entry(
        "写安全门控",
        `测试目标标记：${p.test_target ? "已开启" : "未开启"} · 允许管理员文件账号：${fp.allow_admin_file_account ? "是" : "否"} · 逗号/反斜杠编码确认：${fp.fs_path_encoding_verified ? "已确认" : "未确认"}`,
        chip(fp.allow_admin_file_account ? "建议收紧" : "最小权限", fp.allow_admin_file_account ? "warn" : "good"),
      ),
  );

  const acc = p.accounts;
  const obsDesc = acc.observe.configured
    ? `来源：${acc.observe.source} · 熔断：${acc.observe.breaker_blocked || "正常"}`
    : "未配置";
  const fileDesc = acc.files.configured
    ? `来源：${acc.files.source} · 熔断：${acc.files.breaker_blocked || "正常"}`
    : "未配置";
  const right = panel(
    title(
      "shield",
      "设备身份固定与账号隔离",
      chip(acc.isolated ? "账号已隔离" : "账号未隔离", acc.isolated ? "good" : "bad"),
    ) +
      entry(
        "TLS 证书校验",
        `私有 CA：${p.tls.ca_configured ? "已配置" : "系统信任"} · SPKI 指纹：${p.tls.pin_count} 组 · 仅指纹模式：${p.tls.pin_only ? "是" : "否"}`,
        chip(
          p.tls.insecure_skip_verify ? "不安全跳过已开启" : "TLS 验证启用",
          p.tls.insecure_skip_verify ? "bad" : "good",
        ),
      ) +
      entry(
        "只读观察身份固定",
        "依据已认证型号与序列号摘要固定（防 DNS/设备串机）",
        pinBadge(p.identity.observe_pin),
      ) +
      entry(
        "写路径身份固定",
        "绑定写会话对端 TLS SPKI 与 File Station 主机名摘要",
        pinBadge(p.identity.write_pin),
      ) +
      entry(
        "observe 凭据轮廓",
        obsDesc,
        chip(acc.observe.breaker_blocked ? "已熔断" : "正常", acc.observe.breaker_blocked ? "bad" : "good"),
      ) +
      entry(
        "files 凭据轮廓",
        fileDesc,
        chip(
          acc.files.configured
            ? acc.files.breaker_blocked
              ? "已熔断"
              : "已配置"
            : "未接入",
          acc.files.breaker_blocked ? "bad" : acc.files.configured ? "info" : "",
        ),
      ) +
      p.hints
        .map((h) =>
          entry(
            h.message,
            h.code,
            chip(
              h.level === "good"
                ? "正常"
                : h.level === "warn"
                  ? "注意"
                  : h.level === "bad"
                    ? "告警"
                    : "提示",
              h.level,
            ),
          ),
        )
        .join(""),
  );
  return `<div class="pair">${left}${right}</div>`;
}

function coverage(s) {
  const now = panel(
    title("shield", "本次数据源读取", chip("观察账号", "info")) +
      (s
        ? Object.entries(s.sources)
            .map(([k, v]) =>
              entry(
                sources[k],
                {
                  identity: "型号、版本、系统温度",
                  system: "处理器、内存与运行信息",
                  resources: "CPU、内存及设备流量",
                  storage: "卷用量、硬盘温度与 SMART 摘要",
                  network: "网卡状态、连接速率",
                }[k],
                chip(reasons[v] || "未读取", v === "ok" ? "good" : "warn"),
              ),
            )
            .join("")
        : empty("尚无可用的监控快照。")) +
      entry("虚拟机与容器", "未发起读取，不参与健康判断。", chip("未接入")),
  );
  const prior = panel(
    title("clock", "历史权限缺口", chip("最近探测")) +
      '<p class="muted">依据本机审计中每项探测的最近结果。权限变更后需重新探测，本页不会重试受限接口。</p>' +
      (log?.gaps
        .map((g) =>
          entry(
            g.label,
            date(g.at),
            chip(
              g.outcome === "ABSENT" ? "未发现" : "权限不足",
              g.outcome === "ABSENT" ? "" : "warn",
            ),
          ),
        )
        .join("") ||
        empty(
          log ? "没有可用的历史缺口记录。" : "审计不可用，无法核对历史记录。",
        )),
  );
  return policyPanels() + `<div class="pair">${now}${prior}</div>`;
}

function actionType(a) {
  return (
    {
      "dsm.file.delete": ["trash", "bad", "删除文件或目录"],
      "dsm.file.upload": ["upload", "info", "覆盖上传文件"],
      "dsm.file.copy": ["folders", "ram", "复制覆盖文件"],
      "dsm.file.move": ["folders", "warn", "移动/重命名覆盖"],
    }[a.tool] || ["actions", "info", a.tool]
  );
}

function stateTone(s) {
  if (s === "pending") return "warn";
  if (s === "approved") return "good";
  if (s === "executed") return "info";
  if (s === "failed") return "bad";
  return "";
}

function actionsView() {
  if (!actionsData) {
    return panel(
      title("actions", "真实写入审批 (PreparedAction)") +
        empty(auditFault ? "审计校验失败，审批记录已隐藏。" : "正在读取本地审批记录…"),
    );
  }
  const notice = approvalsEnabled
    ? `<div class="notice warn-box">已开启<strong>受控交互式审批</strong>（受本机 Origin + CSRF 令牌 + 二次确认保护）。批准仅变更本地 <code>actions.sqlite3</code> 审批状态，控制台<strong>绝不直接执行 DSM 写入</strong>；批准后仍需原操作员在终端运行 <code>dsm actions execute &lt;ACTION_ID&gt; --config ...</code>。</div>`
    : `<div class="notice">当前为<strong>只读展示模式</strong>。仅查看本机 <code>actions.sqlite3</code> 中的审批记录与状态；如需在控制台执行批准/拒绝，请在终端显式附加 <code>--allow-approvals</code> 启动，或使用 CLI <code>dsm actions approve/reject</code>。</div>`;
  const rows = actionsData.actions.filter(
    (a) => actionFilter === "all" || a.state === actionFilter,
  );
  const filterSelect = `<select id="actionFilter" aria-label="审批状态筛选"><option value="all" ${actionFilter === "all" ? "selected" : ""}>全部状态</option>${Object.entries(
    actionStates,
  )
    .map(
      ([k, v]) =>
        `<option value="${esc(k)}" ${actionFilter === k ? "selected" : ""}>${esc(v)}</option>`,
    )
    .join("")}</select>`;
  const body = !actionsData.store_initialized
    ? empty("本机尚未初始化任何真实写入审批（actions.sqlite3 未创建，保持只读零写入）。")
    : !rows.length
      ? empty("当前没有符合筛选条件的审批记录。")
      : rows
          .map((a) => {
            const [k, tone, label] = actionType(a);
            const flags = [
              !a.policy_current ? chip("策略已变更", "bad") : "",
              !a.same_operator ? chip("非当前操作员", "warn") : "",
            ]
              .filter(Boolean)
              .join("");
            return `<button type="button" class="action-item" data-act="action:${esc(a.action_id)}">
              <div class="cover ${tone}">${icon(k, 18)}</div>
              <div class="action-main"><b>${esc(label)}</b><small>${esc(a.summary)}</small></div>
              <div class="action-meta">${flags}<small>${esc(date(a.created_at))}</small>${chip(actionStates[a.state] || a.state, stateTone(a.state))}${icon("next", 16)}</div>
            </button>`;
          })
          .join("");
  return (
    notice +
    panel(
      title(
        "actions",
        "真实写入审批队列",
        `<div class="flex">${chip(actionsData.actions.length + " 条记录")}${filterSelect}</div>`,
      ) + body,
    )
  );
}

function kv(k, v) {
  return `<div class="kv"><span>${esc(k)}</span><strong>${esc(v)}</strong></div>`;
}

function openActionModal(id) {
  const a = actionsData?.actions.find((item) => item.action_id === id);
  if (!a) return;
  const [, , label] = actionType(a);
  const imp = a.impact || {};
  const impactParts = [];
  if (Array.isArray(imp.paths)) impactParts.push(`路径：${imp.paths.join("，")}`);
  if (imp.source && imp.destination)
    impactParts.push(`${imp.source} → ${imp.destination}`);
  if (imp.count != null) impactParts.push(`共 ${imp.count} 项`);
  if (imp.bytes != null) impactParts.push(`合计 ${imp.bytes} 字节`);
  if (imp.existing_bytes != null)
    impactParts.push(`原目标 ${imp.existing_bytes} 字节`);
  if (imp.recursive != null)
    impactParts.push(`递归删除：${imp.recursive ? "是" : "否"}`);
  const resText = a.resources?.length
    ? a.resources
        .map(
          (r) =>
            `${r.path} (${r.isdir ? "目录" : "文件"}${r.size != null ? ", " + r.size + " B" : ""})`,
        )
        .join("\n")
    : "无绑定资源指纹";
  const devText = !a.device_bound
    ? "未记录写设备指纹"
    : a.device_current
      ? "已绑定且与当前固定设备一致"
      : "设备身份或证书指纹已漂移";
  const policyText = a.policy_current
    ? "与当前目标配置一致"
    : "策略或设备身份已变更（禁止批准，可拒绝清理）";

  const buttons = [
    `<button type="button" data-act="close">关闭</button>`,
  ];
  if (approvalsEnabled && a.state === "pending") {
    buttons.push(
      `<button type="button" class="danger" data-act="confirm-step:reject:${esc(a.action_id)}">拒绝申请…</button>`,
    );
    buttons.push(
      `<button type="button" class="primary" data-act="confirm-step:approve:${esc(a.action_id)}" ${a.policy_current ? "" : "disabled"}>批准申请…</button>`,
    );
  } else if (approvalsEnabled && a.state === "approved") {
    buttons.push(
      `<button type="button" class="danger" data-act="confirm-step:reject:${esc(a.action_id)}">撤销批准…</button>`,
    );
  }

  dialog.innerHTML = `<div class="panelhead"><h2 id="dialogTitle">${esc(label)}</h2><button type="button" data-act="close" aria-label="关闭">${icon("close", 16)}</button></div>
    <div class="body">
      ${kv("申请编号", a.action_id)}
      ${kv("调用工具", a.tool)}
      ${kv("当前状态", actionStates[a.state] || a.state)}
      ${kv("发起身份", a.caller + (a.same_operator ? "" : "（仅原操作员可执行）"))}
      ${kv("操作摘要", a.summary)}
      ${kv("影响范围", impactParts.join(" · ") || "—")}
      ${kv("资源指纹", resText)}
      ${kv("设备校验", devText)}
      ${kv("策略校验", policyText)}
      ${kv("创建时间", date(a.created_at))}
      ${kv("截止时间", date(a.expires_at))}
      <p class="muted">本界面不读取或传输上传正文密文与加密密钥，也绝不直接执行 DSM 写入。${approvalsEnabled ? "批准后需由原操作员在终端运行 dsm actions execute。" : "当前为只读模式，需 --allow-approvals 方可操作。"}</p>
    </div>
    <div class="buttons">${buttons.join("")}</div>`;
  if (!dialog.open) dialog.showModal();
}

function openConfirmStep(verb, id) {
  const a = actionsData?.actions.find((item) => item.action_id === id);
  if (!a || !approvalsEnabled) return;
  const approving = verb === "approve";
  const heading = approving
    ? "二次确认：批准写入审批"
    : a.state === "approved"
      ? "二次确认：撤销已批准申请"
      : "二次确认：拒绝写入申请";
  const explain = approving
    ? "批准后将更新本地 actions.sqlite3 状态为「已批准」，控制台不会执行写入；原操作员仍需在终端运行 dsm actions execute。"
    : "拒绝或撤销后将立即把状态置为「已拒绝」，并覆零清理可能存在的本地加密暂存文件。";
  dialog.innerHTML = `<div class="panelhead"><h2 id="dialogTitle">${esc(heading)}</h2><button type="button" data-act="close" aria-label="关闭">${icon("close", 16)}</button></div>
    <div class="body">
      <div class="notice warn-box">${esc(explain)}</div>
      ${kv("申请编号", a.action_id)}
      ${kv("操作摘要", a.summary)}
      ${kv("截止时间", date(a.expires_at))}
      <label class="confirm-box"><input type="checkbox" id="confirmCheck" /><span>我已逐项核对申请编号、目标路径与影响范围，确认继续。</span></label>
    </div>
    <div class="buttons">
      <button type="button" data-act="action:${esc(a.action_id)}">返回核对</button>
      <button type="button" id="confirmSubmit" class="${approving ? "primary" : "danger"}" data-act="submit-decision:${esc(verb)}:${esc(a.action_id)}" disabled>${approving ? "确认批准" : "确认拒绝"}</button>
    </div>`;
  if (!dialog.open) dialog.showModal();
}

const profiles = { observe: "观察账号", files: "文件账号", local: "本地" };
const eventLabels = {
  "auth.login": "登录 DSM",
  "auth.logout": "注销 DSM",
  "console.session": "进入控制台",
  "console.logout": "退出控制台",
  "console.snapshot": "采集快照",
  "console.action.approve": "控制台批准写入申请",
  "console.action.reject": "控制台拒绝写入申请",
  "action.approve": "CLI 批准写入申请",
  "action.reject": "CLI 拒绝写入申请",
  "dsm.action.execute": "执行已批准写入",
  "dsm.action.execute.attempt": "尝试执行已批准写入",
  "dsm.file.mkdir": "创建目录",
  "dsm.file.upload": "上传文件",
  "dsm.file.copy": "复制文件",
  "dsm.file.move": "移动/重命名",
  "dsm.file.delete": "删除路径",
  "identity.reset": "重置设备身份",
  "tls.pin": "固定 TLS 指纹",
  "breaker.open": "登录熔断开启",
  "breaker.reset": "登录熔断重置",
  "monitor.start": "启动监控",
  "monitor.inventory": "确认接口",
  "dsm.health.report": "生成健康报告",
};
function eventName(e) {
  return (
    eventLabels[e] || (e.startsWith("monitor.") && sources[e.slice(8)]) || e
  );
}
function audit() {
  if (!log) return panel(empty("无法校验本机审计链，记录已隐藏。"));
  return panel(
    title("audit", "本机审计记录", chip("哈希链校验通过", "good")) +
      `<p class="muted">当前目标共 ${log.count} 条，显示最近 ${log.events.length} 条。时间使用本机时区，序号沿用全局审计链。</p>
 <div class="filters"><input id="filter" type="search" aria-label="筛选事件" placeholder="搜索事件、结果或序号" maxlength="80" value="${esc(filter)}">
 <select id="who" aria-label="账号用途"><option value="all">全部账号用途</option>${Object.entries(
   profiles,
 )
   .map(
     ([k, v]) =>
       `<option value="${k}" ${who === k ? "selected" : ""}>${v}</option>`,
   )
   .join("")}</select>
 <select id="result" aria-label="执行结果"><option value="all">全部结果</option><option value="ok" ${result === "ok" ? "selected" : ""}>成功</option><option value="other" ${result === "other" ? "selected" : ""}>其他结果</option></select></div>
 <div id="records"></div>`,
  );
}
function records() {
  const box = $("#records");
  if (!box) return;
  const rows = log.events.filter(
    (e) =>
      (who === "all" || who === (e.profile || "local")) &&
      (result === "all" || (e.outcome === "OK") === (result === "ok")) &&
      [e.event, e.outcome, eventName(e.event), String(e.seq), date(e.at)].some(
        (v) => v.toLowerCase().includes(filter.trim().toLowerCase()),
      ),
  );
  const pages = Math.ceil(rows.length / 12);
  page = Math.max(0, Math.min(page, pages - 1));
  box.innerHTML = !rows.length
    ? empty("没有符合条件的记录。")
    : `<div class="scroll"><table><thead><tr><th>序号</th><th>时间</th><th>事件</th><th>账号用途</th><th>结果</th></tr></thead><tbody>${rows
        .slice(page * 12, page * 12 + 12)
        .map(
          (e) =>
            `<tr><td>${e.seq}</td><td>${date(e.at)}</td><td>${esc(eventName(e.event))}</td><td>${profiles[e.profile || "local"]}</td><td>${chip(e.outcome, e.outcome === "OK" ? "good" : "warn")}</td></tr>`,
        )
        .join("")}</tbody></table></div>
 <div class="row pager"><small>共 ${rows.length} 条</small><div class="flex"><button data-step="-1" ${page ? "" : "disabled"}>上一页</button>${page + 1} / ${pages}<button data-step="1" ${page + 1 < pages ? "" : "disabled"}>下一页</button></div></div>`;
}

function renderNav() {
  const pendingCount =
    actionsData?.actions.filter((a) => a.state === "pending").length || 0;
  $("nav").innerHTML = Object.entries(tabs)
    .map(
      ([k, v]) =>
        `<button data-tab="${k}">${icon(k)}${v}${k === "actions" && pendingCount ? `<span class="nav-count">${pendingCount}</span>` : ""}</button>`,
    )
    .join("");
}

function controls() {
  const localOnly = tab === "audit" || tab === "actions";
  const b = $("#refresh");
  const wait = localOnly ? 0 : Math.max(0, Math.ceil((until - Date.now()) / 1000));
  b.disabled = busy || !!wait;
  const text = busy
    ? "读取中"
    : wait
      ? wait + " 秒后刷新"
      : localOnly
        ? "校验并刷新"
        : "刷新";
  if (b.textContent.trim() !== text) b.innerHTML = icon("refresh", 16) + text;
  $("#auto").hidden = localOnly;
  $("#stamp").textContent = localOnly
    ? "本地记录"
    : snap
      ? "更新于 " + time(snap.at)
      : "";
  $("#remain").textContent =
    pad(Math.max(0, Math.floor((expires - Date.now()) / 60000))) + " 分钟";
}

function render() {
  if (!token) return;
  renderNav();
  $("#title").textContent = tabs[tab];
  $("#badge").textContent = approvalsEnabled ? "可审批 · 不执行写入" : "只读";
  $("#badge").className = approvalsEnabled ? "warn" : "";
  $("#lock").innerHTML =
    icon("shield", 16) +
    (approvalsEnabled ? "仅限本机 · 受控审批" : "仅限本机 · 只读");
  $("#model").textContent = snap?.model || "NAS 设备";
  $("#version").textContent = snap?.version
    ? "DSM " + snap.version
    : approvalsEnabled
      ? "监控与审批"
      : "只读连接";
  document
    .querySelectorAll("nav button")
    .forEach((b) =>
      b.setAttribute("aria-current", b.dataset.tab === tab ? "page" : "false"),
    );
  $("#error").hidden = !fault && !auditFault;
  $("#error").textContent = [
    fault,
    auditFault ? "审计校验失败，已隐藏记录。" : "",
  ]
    .filter(Boolean)
    .join(" ");
  $("#footnote").textContent =
    tab === "audit"
      ? "审计查询只读取本机记录，不连接 NAS。"
      : tab === "actions"
        ? "审批视图仅读取本机 actions.sqlite3；控制台绝不直接执行 DSM 写入。"
        : tab === "shield"
          ? "目录写配置与凭据策略在本控制台仅作只读展示；修改需编辑本机私有配置。"
          : "只读采集 · 编号按本次返回顺序显示，缺失指标保留为 —（不补零）。";
  $("#view").innerHTML =
    tab === "audit"
      ? audit()
      : tab === "actions"
        ? actionsView()
        : tab === "shield"
          ? coverage(snap)
          : !snap
            ? panel(
                empty(busy ? "正在读取设备指标…" : "当前暂无最新设备快照。"),
              ) + (tab === "overview" ? trend() : "")
            : tab === "overview"
              ? overview(snap) + trend()
              : health(snap);
  records();
  controls();
}

async function api(verb, data = {}, key = token) {
  const headers = {
    Authorization: "Bearer " + key,
    "Content-Type": "application/json",
  };
  if (verb === "approve" || verb === "reject") {
    headers["X-DSM-CSRF"] = csrfToken;
  }
  const r = await fetch("/api/" + verb, {
    method: "POST",
    body: JSON.stringify(data),
    headers,
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
  });
  if (r.status === 401 && token) {
    lock("会话已过期，请在终端重新启动控制台。");
    throw Error("expired");
  }
  const payload = await r.json();
  if (!r.ok) throw Error(payload.error || "UNAVAILABLE");
  return payload;
}

function lock(message) {
  token = "";
  csrfToken = "";
  approvalsEnabled = false;
  snap = policyData = actionsData = log = null;
  historyPoints = [];
  next = 0;
  if (dialog.open) dialog.close();
  dialog.replaceChildren();
  $("#period").value = "0";
  $("#view").replaceChildren();
  $("#shell").hidden = true;
  $("#login").hidden = false;
  $("#loginError").textContent = message;
  $("#model").textContent = "NAS 设备";
  $("#version").textContent = "只读连接";
}

function schedule() {
  next = Number($("#period").value)
    ? Date.now() + Number($("#period").value) * 1000
    : 0;
}

async function refreshLocal() {
  auditFault = false;
  try {
    log = await api("audit");
  } catch {
    if (!token) return;
    log = null;
    policyData = null;
    actionsData = null;
    auditFault = true;
    $("#period").value = "0";
    return;
  }
  if (!token) return;
  try {
    policyData = await api("policy");
  } catch (e) {
    if (!token) return;
    policyData = null;
    if (e.message === "AUDIT_UNAVAILABLE") {
      auditFault = true;
      log = null;
      actionsData = null;
      return;
    }
  }
  if (!token) return;
  try {
    actionsData = await api("actions");
  } catch (e) {
    if (!token) return;
    actionsData = null;
    if (e.message === "AUDIT_UNAVAILABLE") {
      auditFault = true;
      log = null;
      policyData = null;
      return;
    }
    fault = fault || errors[e.message] || "无法读取审批记录。";
  }
  if (!token) return;
  if (!snap?.history) {
    try {
      const h = await api("history");
      if (token && Array.isArray(h.samples)) {
        historyPoints = h.samples.slice(-120);
      }
    } catch {
      /* keep existing session history */
    }
  }
}

async function refresh(localOnly = false) {
  if (busy || !token) return;
  busy = true;
  controls();
  if (!localOnly) {
    try {
      const data = await api("snapshot");
      if (!token) return;
      snap = data;
      until = Date.now() + data.wait * 1000;
      if (!snap.interfaces[nic]) nic = 0;
      if (Array.isArray(snap.history)) {
        historyPoints = snap.history.slice(-120);
      } else if (historyPoints.at(-1)?.at !== snap.at) {
        historyPoints.push({
          at: snap.at,
          cpu: snap.cpu.total,
          memory: snap.memory.used,
          storage: null,
          load: snap.cpu.load,
          temperature: snap.temperature,
          rx: null,
          tx: null,
          health: snap.health.status,
        });
        historyPoints = historyPoints.slice(-120);
      }
      fault = snap.warnings
        .map((k) => errors[k] || "存在未完成的监控操作。")
        .join(" ");
      if (fault || Object.values(snap.sources).some((x) => x === "auth_failed"))
        $("#period").value = "0";
    } catch (e) {
      if (!token) return;
      fault =
        (errors[e.message] || "无法完成读取。") +
        (snap ? " 当前显示上次采样。" : "");
      until = Date.now() + 30000;
      $("#period").value = "0";
    }
  }
  await refreshLocal();
  busy = false;
  if (!localOnly) schedule();
  render();
}

renderNav();
$("#machine").innerHTML = icon("server", 26);
$("#lock").innerHTML = icon("shield", 16) + "仅限本机 · 只读";
$("#exit").innerHTML = icon("logout", 16) + "退出控制台";
$("#exit").onclick = () => {
  const old = token;
  lock("已退出。重新进入请在终端重启控制台。");
  api("logout", {}, old).catch(() => {});
};
$("#period").onchange = schedule;
$("#refresh").onclick = () =>
  refresh(tab === "audit" || tab === "actions");

document.addEventListener("click", async (e) => {
  const navBtn = e.target.closest("button[data-tab]");
  if (navBtn) {
    tab = navBtn.dataset.tab;
    render();
    window.scrollTo(0, 0);
    if ((tab === "audit" || tab === "actions" || tab === "shield") && !busy) {
      refresh(true);
    }
    return;
  }
  const stepBtn = e.target.closest("button[data-step]");
  if (stepBtn) {
    page += Number(stepBtn.dataset.step);
    records();
    return;
  }
  const actBtn = e.target.closest("button[data-act]");
  if (!actBtn) return;
  const parts = actBtn.dataset.act.split(":");
  const kind = parts[0];
  if (kind === "close") {
    if (dialog.open) dialog.close();
  } else if (kind === "action") {
    openActionModal(parts[1]);
  } else if (kind === "confirm-step") {
    openConfirmStep(parts[1], parts[2]);
  } else if (kind === "submit-decision") {
    if (busy) return;
    const [, verb, actionId] = parts;
    const targetAction = actionsData?.actions.find(
      (item) => item.action_id === actionId,
    );
    const checked = $("#confirmCheck")?.checked === true;
    if (!targetAction || !checked) {
      toast(errors.confirmation_required);
      return;
    }
    busy = true;
    actBtn.disabled = true;
    try {
      const updated = await api(verb, {
        key: targetAction.action_id,
        expected: targetAction.state,
        expected_expires_at: targetAction.expires_at,
        confirm: true,
      });
      if (!token) return;
      actionsData = updated;
      if (dialog.open) dialog.close();
      toast(
        verb === "approve"
          ? "已批准，请由原操作员在终端执行 dsm actions execute"
          : "已拒绝并清理关联暂存",
      );
      await refreshLocal();
      render();
    } catch (err) {
      if (dialog.open) dialog.close();
      toast(errors[err.message] || "审批操作未能完成。");
      await refreshLocal();
      render();
    } finally {
      busy = false;
    }
  }
});

document.addEventListener("change", (e) => {
  if (e.target.id === "confirmCheck") {
    const btn = $("#confirmSubmit");
    if (btn) btn.disabled = !e.target.checked;
  } else if (e.target.id === "nic") {
    nic = Number(e.target.value);
    render();
  } else if (e.target.id === "trendWindow") {
    trendWindow = Number(e.target.value) === 120 ? 120 : 30;
    render();
  } else if (e.target.id === "actionFilter") {
    actionFilter = e.target.value;
    render();
  } else if (e.target.id === "who" || e.target.id === "result") {
    who = $("#who").value;
    result = $("#result").value;
    page = 0;
    records();
  }
});

$("#view").oninput = (e) => {
  if (e.target.id === "filter") {
    filter = e.target.value;
    page = 0;
    records();
  }
};

$("#signin").onsubmit = async (e) => {
  e.preventDefault();
  const field = $("#signin input"),
    b = $("#signin button"),
    key = field.value.trim();
  field.value = "";
  b.disabled = true;
  try {
    const auth = await api("session", {}, key);
    expires = Date.now() + auth.remaining * 1000;
    token = auth.session;
    approvalsEnabled = Boolean(auth.approvals_enabled);
    csrfToken = auth.csrf || "";
    $("#login").hidden = true;
    $("#shell").hidden = false;
    tab = "overview";
    busy = true;
    render();
    busy = false;
    await refresh();
  } catch (e) {
    $("#loginError").textContent =
      errors[e.message] || "无法进入，请确认终端登录码及其有效期。";
  } finally {
    b.disabled = false;
  }
};

function tick() {
  if (!token) return;
  if (Date.now() >= expires) {
    lock("会话已过期，请重新启动控制台。");
    return;
  }
  controls();
  if (
    next &&
    Date.now() >= next &&
    !busy &&
    !document.hidden &&
    tab !== "audit" &&
    tab !== "actions"
  )
    refresh();
}
setInterval(tick, 1000);
document.addEventListener("visibilitychange", tick);
window.addEventListener("pagehide", () => lock("请重新启动控制台。"));
