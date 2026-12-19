"use strict";
const $ = (s) => document.querySelector(s);
const dialog = $("dialog");
const icons = {
  overview: "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z",
  folders:
    "M3 6a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM3 10h18",
  actions:
    "M8 5H6a2 2 0 0 0-2 2v13a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1V7a2 2 0 0 0-2-2h-2 M8 3h8v4H8zM8 14l3 3 5-6",
  audit: "M5 3h10l4 4v14H5zM14 3v5h5M9 12h6M9 16h5",
  trash:
    "M3 6h18M9 6V3h6v3M5 6l1 14a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1l1-14M10 10v7M14 10v7",
  plus: "M5 12h14M12 5v14",
  next: "M9 5l7 7-7 7",
  arrow: "M4 12h16m-6-6 6 6-6 6",
  stop: "M8 2h8l6 6v8l-6 6H8l-6-6V8zM10 9v6m4-6v6",
  refresh:
    "M20 10a8 8 0 0 0-14-3L3 10m0-6v6h6m-5 4a8 8 0 0 0 14 3l3-3m0 6v-6h-6",
  logout: "M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5",
  shield: "M12 2 3 6v5q1 8 9 11 8-3 9-11V6zM8 12l3 3 5-6",
  clock: "M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M12 6v6l4 2",
  upload: "M4 15v5h16v-5M12 16V3m-5 5 5-5 5 5",
  vm: "M3 4h18v13H3zM12 17v4M8 21h8",
  close: "M6 6l12 12M6 18 18 6",
  user: "M16 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21a8 7 0 0 1 16 0",
  pulse: "M2 12h5l3-8 4 16 3-8h5",
  restore: "M3 4v6h6M3 10a9 9 0 1 1 1 7M12 7v5l3 2",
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
function date(v, time = false) {
  const d = new Date(v);
  return (
    (time ? "" : `${pad(d.getMonth() + 1)}-${pad(d.getDate())} `) +
    [d.getHours(), d.getMinutes(), d.getSeconds()].map(pad).join(":")
  );
}
const time = (v) => date(v, true);
const labels = {
  overview: "安全概览",
  folders: "目录授权",
  actions: "操作审批",
  audit: "审计日志",
  trash: "回收站",
};
const states = {
  pending: "待审批",
  approved: "已批准",
  cancelled: "已拒绝",
  executed: "已执行",
  expired: "已过期",
  unknown: "结果未知",
  invalidated: "已失效",
};
const events = {
  read: "读取",
  prepare: "提交审批",
  approve: "批准",
  reject: "拒绝申请",
  grant: "目录授权",
  freeze: "紧急停写",
  resume: "恢复写入",
  restore: "恢复文件",
  deny: "拦截",
  mutate: "写入",
  execute: "执行",
  timeout: "超时",
};
const reasons = {
  overlapping_grants: "目录与已有授权重叠，请先撤销原授权",
  restore_conflict: "原路径已存在，恢复已阻止",
  writes_frozen: "已紧急停写",
  stale_preview: "授权或操作状态已变化，请重新核对",
  unknown_principal: "请填写有效的调用身份",
  expired: "审批已过期，请重新申请",
  policy_changed: "授权或停写状态已变化，请重新申请",
  audit_unavailable: "审计校验或存储异常，操作已阻止",
  outside_write_roots: "当前身份没有该目录的写权限",
  invalid_input: "请检查输入内容和授权时长",
  unknown_trash: "该记录已恢复或不存在",
  missing_parent: "原父目录不存在",
  already_used: "该审批已被处理",
};
const pill = (text, color = "gray") =>
  `<span class="pill ${color}">${esc(text)}</span>`;
const sym = (k, color) => `<span class="sym ${color}">${icon(k, 21)}</span>`;
const btn = (act, text, cls = "", disabled = false) =>
  `<button type="button" data-act="${esc(act)}" class="${cls}" ${disabled ? "disabled" : ""}>${text}</button>`;
const opts = (map, selected) =>
  Object.entries(map)
    .map(
      ([v, t]) =>
        `<option value="${esc(v)}" ${v === selected ? "selected" : ""}>${esc(t)}</option>`,
    )
    .join("");
const field = (a, b) =>
  `<div class="pair"><span>${esc(a)}</span><strong>${esc(b)}</strong></div>`;
let state,
  view = "overview",
  range = 24,
  status = "all",
  page = 0,
  filters = { query: "", kind: "", result: "", day: "" },
  busy = false,
  toastTimer,
  expiry,
  sessionTimeout;
let token = sessionStorage.getItem("console") || "";
function toast(text) {
  clearTimeout(toastTimer);
  $("#toast").textContent = text;
  $("#toast").hidden = false;
  toastTimer = setTimeout(() => ($("#toast").hidden = true), 4000);
}
function end(text) {
  clearTimeout(sessionTimeout);
  clearTimeout(expiry);
  token = "";
  sessionStorage.removeItem("console");
  state = null;
  dialog.close();
  dialog.replaceChildren();
  $("footer").replaceChildren();
  $("nav").replaceChildren();
  $("header").replaceChildren();
  $("#shell").hidden = true;
  $("#view").replaceChildren();
  $("#login").hidden = false;
  $("#loginError").textContent = text;
}
async function api(action, data = {}, key = token) {
  let r;
  try {
    r = await fetch("/api/" + action, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer " + key,
      },
      body: JSON.stringify(data),
      credentials: "omit",
      redirect: "error",
    });
  } catch {
    throw Error("连接中断，请检查本地服务并刷新核对结果");
  }
  if (r.status === 401) {
    end("登录码无效或会话已结束，请在本机终端重新启动控制台。");
    throw Error("需要重新登录");
  }
  const answer = await r.json();
  if (!r.ok)
    throw Error(reasons[answer.error] || "操作未完成 · " + answer.error);
  return answer;
}
async function refresh() {
  try {
    const result = await api("overview");
    if (!token) return;
    state = result;
    scheduleExpiry();
    clearTimeout(sessionTimeout);
    sessionTimeout = setTimeout(
      () => end("本地会话已过期，请重新启动控制台。"),
      state.remaining * 1000,
    );
    render();
  } catch (e) {
    if (!token) return;
    state = null;
    dialog.close();
    $("nav").replaceChildren();
    $("footer").replaceChildren();
    $("header").innerHTML = "DSM Skill · 本机模拟";
    $("#warning").replaceChildren();
    $("#view").innerHTML =
      `<section class="panel"><h2>安全概览不可用</h2><p>${esc(e.message)}</p>${btn("ledger", "检查独立副本", "primary")} ${btn("refresh", "重新加载")} ${btn("logout", "退出")}</section>`;
  }
}
async function enter(ticket) {
  try {
    if (ticket) {
      token = (await api("session", {}, ticket)).session;
      sessionStorage.setItem("console", token);
    }
    if (!token) return;
    $("#login").hidden = true;
    $("#shell").hidden = false;
    await refresh();
  } catch (e) {
    toast(e.message);
  }
}
$("#signin").onsubmit = (e) => {
  e.preventDefault();
  const t = e.target.elements.namedItem("ticket").value;
  e.target.reset();
  enter(t);
};
function pending() {
  return state.actions.filter((a) => a.state === "pending");
}
function render() {
  const count = pending().length;
  $("nav").innerHTML = Object.entries(labels)
    .map(([k, t]) =>
      btn(
        "page:" + k,
        icon(k, 19) + t + (k === "actions" && count ? `<b>${count}</b>` : ""),
        view === k ? "active" : "",
      ),
    )
    .join("");
  $("footer").innerHTML =
    sym("user", "purple") +
    `<div>本地操作员<small>${esc(state.operator)}</small></div>` +
    btn("logout", icon("logout") + "<span class='sr'>退出登录</span>", "plain");
  $("header").innerHTML =
    `<div class="crumb">安全控制台 ${icon("next", 14)} <strong>${labels[view]}</strong></div><div class="tools">${pill(state.demo ? "本地模拟 · 演示" : "本地模拟 · 持久化", "purple")}${btn("refresh", icon("refresh") + "<span class='sr'>刷新</span>", "plain")}${state.frozen ? btn("resume", icon("restore") + "恢复写入", "primary") : btn("freeze", icon("stop") + "紧急停写", "danger")}</div>`;
  $("#warning").innerHTML = state.frozen
    ? `<div class="banner">已紧急停写 · 当前沙盒仅允许读取、拒绝申请和撤销授权。恢复后需要重新申请审批。</div>`
    : "";
  const subtitles = {
    folders:
      "每个身份默认独享 /home 读写权限。外部目录按身份临时授权，到期自动收回。",
    actions: "批准后仍需原调用者在申请有效期内执行。审批有效期为 5 分钟。",
    audit:
      "主库与独立副本一致 · 共 " +
      state.events.length +
      " 条记录 · 按本机时间显示",
    trash: "仅显示当前有权读取的记录。恢复到原路径，遇到同名文件将停止。",
  };
  const summary = `<span class="signal ${state.frozen ? "red" : ""}"></span>${state.frozen ? "写入已暂停" : "写入已启用"}<i></i>双库校验一致<i></i>${time(state.time)} 更新`;
  $("#view").innerHTML =
    `<div class="title"><div><h1>${labels[view]}</h1><p>${subtitles[view] || summary}</p></div>${["overview", "folders"].includes(view) ? btn("new", icon("plus") + "新增授权", "primary", state.frozen) : view === "audit" ? btn("ledger", icon("shield") + "校验独立副本") : ""}</div>` +
    {
      overview: home,
      folders: folders,
      actions: actions,
      audit: audit,
      trash: trash,
    }[view]();
  if (view === "audit") auditTable();
}
function syncExpiry() {
  if (!token || !state) return;
  if (dialog.open || busy) {
    expiry = setTimeout(syncExpiry, 1000);
    return;
  }
  busy = true;
  refresh().finally(() => {
    busy = false;
  });
}
function scheduleExpiry() {
  clearTimeout(expiry);
  const deadlines = [
    ...state.grants.map((g) => g.expires),
    ...state.actions
      .filter((a) => ["pending", "approved"].includes(a.state))
      .map((a) => a.expires_at),
  ];
  if (deadlines.length)
    expiry = setTimeout(
      syncExpiry,
      Math.max(
        500,
        Math.min(...deadlines.map(Date.parse)) - Date.parse(state.time) + 100,
      ),
    );
}
function home() {
  const cards = [
    ["folders", "有效授权", state.grants.length, "purple"],
    ["actions", "待审批", pending().length, "orange"],
    [
      "audit",
      "今日审计",
      state.events.filter(
        (e) =>
          new Date(e.time).toDateString() ===
          new Date(state.time).toDateString(),
      ).length,
      "green",
    ],
    ["trash", "回收站", state.trash.length, "blue"],
  ];
  return `<div class="cards">${cards.map(([key, label, n, c]) => btn("page:" + key, sym(key, c) + `<div>${label}<strong>${n}</strong></div>` + icon("next", 16), "card")).join("")}</div>
 <div class="middle"><section class="panel"><div class="heading"><h2>操作趋势</h2><select id="range" aria-label="统计范围">${opts({ 24: "近 24 小时", 7: "近 7 天" }, String(range))}</select></div>${chart()}</section>
 <section class="panel"><div class="heading"><h2>待处理审批</h2>${more("actions")}</div>${
   pending()
     .slice(0, 3)
     .map((a) => actionRow(a, true))
     .join("") || empty("暂无待处理的申请")
 }</section></div>
 <section class="panel wide"><div class="heading"><h2>最近审计</h2>${more("audit")}</div>${logTable(state.events.slice(0, 5))}</section>`;
}
const more = (k) => btn("page:" + k, "查看全部" + icon("arrow", 15), "link");
const empty = (t) => `<p class="empty">${esc(t)}</p>`;
function chart() {
  const n = range,
    step = n === 24 ? 3600000 : 86400000;
  const start = new Date(state.time);
  if (n === 24) start.setMinutes(0, 0, 0);
  else start.setHours(0, 0, 0, 0);
  const bins = Array.from({ length: n }, (_, i) => {
    const d = new Date(start);
    if (n === 24) d.setTime(+start - (n - i - 1) * step);
    else d.setDate(d.getDate() - (n - i - 1));
    return {
      start: +d,
      count: 0,
      fail: 0,
      label:
        n === 24
          ? pad(d.getHours()) + ":00"
          : pad(d.getMonth() + 1) + "/" + pad(d.getDate()),
    };
  });
  for (const e of state.events) {
    const t = Date.parse(e.time);
    const b = bins.findLast((b) => t >= b.start);
    if (b) {
      b.count++;
      if (!e.success) b.fail++;
    }
  }
  const top = Math.max(
    4,
    Math.ceil(Math.max(...bins.map((b) => b.count)) / 4) * 4,
  );
  const x = (i) => 32 + (520 * i) / (n - 1),
    y = (v) => 178 - (162 * v) / top;
  function curve(k) {
    return bins
      .map((b, i) => {
        const mid = (x(i) + x(i - 1)) / 2;
        return i
          ? `C${mid} ${y(bins[i - 1][k])} ${mid} ${y(b[k])} ${x(i)} ${y(b[k])}`
          : `M32 ${y(b[k])}`;
      })
      .join(" ");
  }
  const line = curve("count");
  return `<div class="legend"><span>全部操作</span><span>拦截与失败</span></div><div class="plot">
 <svg viewBox="0 0 580 210" preserveAspectRatio="none" role="img" aria-label="审计操作趋势图"><defs><linearGradient id="area" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#7361ff" stop-opacity=".24"/><stop offset="1" stop-color="#7361ff" stop-opacity=".015"/></linearGradient></defs>
 ${[0, 1, 2, 3, 4].map((i) => `<path d="M32 ${y((i * top) / 4)}h520" stroke="#e5e8f1" stroke-dasharray="4 4"/><text x="19" y="${y((i * top) / 4) + 4}" text-anchor="end">${(i * top) / 4}</text>`).join("")}
 <path d="${line} V178 H32 Z" fill="url(#area)"/><path d="${line}" fill="none" stroke="#6753ee" stroke-width="2.7"/>
 <path d="${curve("fail")}" fill="none" stroke="#ee9644" stroke-width="2.2"/>
 ${bins.map((b, i) => `${n === 7 || i % 4 === 0 || i === n - 1 ? `<text x="${x(i)}" y="203" text-anchor="middle">${b.label}</text>` : ""}<g><title>${b.label} · 操作 ${b.count} · 失败 ${b.fail}</title><rect x="${x(i) - 260 / (n - 1)}" y="0" width="${520 / (n - 1)}" height="180" fill="transparent"/><circle cx="${x(i)}" cy="${y(b.count)}" r="4" fill="#6753ee" stroke="white" stroke-width="2"/></g>`).join("")}</svg></div>`;
}
function table(cols, rows) {
  return rows.length
    ? `<div class="scroll"><table><thead><tr>${cols.map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>${rows.map((cells) => `<tr>${cells.map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`
    : empty("暂无符合条件的记录");
}
function logTable(list) {
  return table(
    ["时间", "事件", "操作", "调用身份", "结果", ""],
    list.map((e) => [
      date(e.time),
      esc(events[e.event] || e.event),
      `<code>${esc(e.tool)}</code>`,
      `<span class="identity" title="${esc(e.caller.principal)}">${esc(e.caller.transport.toUpperCase())} · ${esc(e.caller.principal)}</span>`,
      pill(e.success ? "成功" : "失败", e.success ? "green" : "red"),
      btn("event:" + e.seq, "详情", "link"),
    ]),
  );
}
function audit() {
  return `<section class="panel wide"><div class="filters"><input type="search" id="query" placeholder="搜索工具、身份、编号或摘要" aria-label="搜索审计" value="${esc(filters.query)}">
 <select id="kind" aria-label="事件类型">${opts({ "": "全部事件", ...events }, filters.kind)}</select>
 <select id="result" aria-label="操作结果">${opts({ "": "全部结果", ok: "成功", fail: "失败" }, filters.result)}</select>
 <input id="day" type="date" aria-label="操作日期" value="${esc(filters.day)}">${btn("reset", "重置", "link")}</div><div id="records"></div></section>`;
}
function auditTable() {
  const list = state.events.filter((e) => {
    const d = new Date(e.time);
    return (
      (!filters.day ||
        filters.day ===
          `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`) &&
      (!filters.kind || filters.kind === e.event) &&
      (!filters.result || e.success === (filters.result === "ok")) &&
      (!filters.query ||
        (events[e.event] + JSON.stringify(e))
          .toLowerCase()
          .includes(filters.query.trim().toLowerCase()))
    );
  });
  page = Math.min(page, Math.max(0, Math.ceil(list.length / 10) - 1));
  $("#records").innerHTML =
    logTable(list.slice(page * 10, page * 10 + 10)) +
    `<div class="pager">共 ${list.length} 条 ${btn("prev", "上一页", "", !page)} ${page + 1} / ${Math.max(1, Math.ceil(list.length / 10))} ${btn("next", "下一页", "", (page + 1) * 10 >= list.length)}</div>`;
}
function folders() {
  return (
    `<section class="panel wide"><div class="heading"><h2>临时目录授权</h2>${pill(state.grants.length + " 项", "purple")}</div>` +
    table(
      ["共享目录", "调用身份", "权限", "到期时间", "管理"],
      state.grants.map((g, i) => [
        `<bdi>${esc(g.path)}</bdi>`,
        esc(g.principal),
        pill(
          g.mode === "write" ? "读写" : "只读",
          g.mode === "write" ? "orange" : "blue",
        ),
        date(g.expires),
        btn("edit:" + i, "调整", "link", state.frozen) +
          btn("revoke:" + i, "撤销", "link warn"),
      ]),
    ) +
    "</section>"
  );
}
function actionType(a) {
  return (
    {
      "dsm.file.delete": ["trash", "red", "删除文件或目录"],
      "dsm.file.upload": ["upload", "purple", "覆盖文件"],
      "dsm.vm.action": ["vm", "blue", "虚拟机操作"],
      "dsm.container.action": ["vm", "blue", "容器操作"],
    }[a.tool] || ["folders", "orange", a.tool]
  );
}
function actionRow(a, small) {
  const [k, c, name] = actionType(a);
  const text = a.summary
    .split(", SHA-256")[0]
    .replace(/^Delete \['|^Upload \d+ bytes → '/, "")
    .replace(/'\], recursive=False$|'$/, "");
  const badge = pill(
    states[a.state],
    a.state === "pending"
      ? "orange"
      : a.state === "approved"
        ? "green"
        : "gray",
  );
  return btn(
    "action:" + a.action_id,
    sym(k, c) +
      `<div class="summary"><strong>${esc(name)}</strong><small>${esc(text)}</small></div>` +
      (small
        ? ""
        : `<span class="stamp">${date(a.created_at)}</span>${badge}`) +
      icon("next", 16),
    "request",
  );
}
function actions() {
  const list = state.actions.filter(
    (a) => status === "all" || a.state === status,
  );
  return `<section class="panel"><div class="heading"><h2>申请记录</h2><select aria-label="审批状态" id="status">${opts({ all: "全部状态", ...states }, status)}</select></div>${list.map((a) => actionRow(a, false)).join("") || empty("暂无申请")}</section>`;
}
function trash() {
  return (
    `<section class="panel wide"><div class="heading"><h2>可见的回收记录</h2></div>` +
    table(
      ["原路径", "所属身份", "条目数", "回收时间", "管理"],
      state.trash.map((t) => [
        esc(t.paths[0]),
        esc(t.principal),
        t.paths.length,
        date(
          state.events.find(
            (e) => e.action_id === t.id && e.event === "execute",
          ).time,
        ),
        btn("trash:" + t.id, "预览恢复", "link"),
      ]),
    ) +
    "</section>"
  );
}
function modal(title, body, buttons = "") {
  dialog.innerHTML = `<div class="heading"><h2 id="dialogTitle">${esc(title)}</h2>${btn("close", icon("close") + "<span class='sr'>关闭</span>", "plain")}</div><div class="body">${body}</div><div class="buttons">${btn("close", buttons ? "取消" : "关闭")}${buttons}</div>`;
  if (!dialog.open) dialog.showModal();
}
const raw = (value) =>
  `<pre>${esc(JSON.stringify(value, (k, v) => (v == null ? undefined : v), 2))}</pre>`;
function grantForm(g) {
  const who = [
    ...new Set([
      state.operator,
      ...state.grants.map((g) => g.principal),
      ...state.events.map((e) => e.caller.principal),
    ]),
  ].filter((v) => /^(uid-|sid-|api-)/.test(v));
  const folders = state.folders
    .map(
      (s) =>
        `<label class="choice"><input type="radio" name="path" value="${esc(s)}" required ${g?.path === s ? "checked" : ""} ${g && g.path !== s ? "disabled" : ""}>${icon("folders")}<bdi>${esc(s)}</bdi></label>`,
    )
    .join("");
  modal(
    g ? "调整目录授权" : "新增目录授权",
    `<form id="grant"><label>调用身份<input name="principal" list="people" required maxlength="64" value="${esc(g?.principal || state.operator)}" ${g ? "readonly" : ""}></label><datalist id="people">${who.map((v) => `<option value="${esc(v)}"></option>`).join("")}</datalist>
 <fieldset><legend>共享目录</legend>${folders}</fieldset><label>访问权限<select name="mode">${opts({ read: "只读", write: "读写" }, g?.mode)}</select></label>
 <label>有效期（秒，最长 86400 秒）<input type="number" name="ttl" min="1" max="86400" step="1" required value="3600"></label></form>`,
    btn("preview", "核对授权", "primary"),
  );
  $("#grant").onsubmit = (e) => {
    e.preventDefault();
    preview();
  };
}
let confirmAction;
function confirmChange(title, body, verb, data, label, danger = false) {
  confirmAction = () => submit(verb, data);
  modal(title, body, btn("confirm", label, danger ? "danger" : "primary"));
}
function preview() {
  const form = $("#grant");
  if (!form.reportValidity()) return;
  const data = Object.fromEntries(new FormData(form));
  const old = state.grants.find(
    (g) => g.principal === data.principal && g.path === data.path,
  );
  data.expected = old?.revision ?? null;
  data.ttl = Number(data.ttl);
  confirmChange(
    old ? "确认替换已有授权" : "确认新增授权",
    field("身份", data.principal) +
      field("目录（含子目录）", data.path) +
      field("权限", data.mode === "write" ? "读写" : "只读") +
      field("生效时长", data.ttl + " 秒") +
      "<p>该身份之前的待审批和已批准申请将失效。</p>",
    "grant",
    data,
    "确认授权",
  );
}
function review(id) {
  const a = state.actions.find((v) => v.action_id === id),
    impact = a.impact;
  const fields =
    field("申请编号", id) +
    field(
      "请求来源",
      a.requested_by.transport + " · " + a.requested_by.principal,
    ) +
    field("工具", a.tool) +
    field("操作详情", a.summary) +
    field(
      "影响范围",
      impact.items +
        " 项" +
        (impact.bytes == null ? "" : " · " + impact.bytes + " 字节"),
    ) +
    field(
      "回收保护",
      impact.recoverable ? "保留删除或替换前的内容" : "不适用",
    ) +
    field("审批截止", date(a.expires_at)) +
    field("当前状态", states[a.state]);
  const decisions =
    btn(
      "reject",
      (a.previous_state || a.state) === "approved" ? "撤销批准" : "拒绝",
      "warn",
    ) +
    (a.state === "pending"
      ? btn("approve", "确认批准", "primary", state.frozen)
      : "");
  modal(
    actionType(a)[2],
    fields + "<p>批准本身不会执行操作。执行时会重新检查权限和资源状态。</p>",
    ["pending", "approved", "invalidated"].includes(a.state) ? decisions : "",
  );
  dialog.dataset.id = id;
}
async function submit(verb, data) {
  try {
    await api(verb, data);
    toast(
      {
        grant: "授权已更新",
        approve: "已批准，等待原调用者执行",
        reject: "申请已拒绝",
        freeze: "已紧急停写",
        resume: "已恢复写入",
        restore: "已恢复到原路径",
      }[verb],
    );
  } finally {
    dialog.close();
    if (token) await refresh();
  }
}
async function dispatch(act) {
  const [key, id] = act.split(":");
  switch (key) {
    case "page":
      view = id;
      status = "all";
      page = 0;
      render();
      window.scrollTo(0, 0);
      break;
    case "close":
      dialog.close();
      break;
    case "logout":
      await api("logout");
      end("已安全退出。需要再次使用时请重启本地控制台。");
      break;
    case "refresh":
      await refresh();
      break;
    case "new":
      grantForm();
      break;
    case "edit":
      grantForm(state.grants[id]);
      break;
    case "preview":
      preview();
      break;
    case "confirm":
      await confirmAction();
      break;
    case "revoke": {
      const g = state.grants[id];
      confirmChange(
        "撤销目录授权",
        field("调用身份", g.principal) +
          field("目录", g.path) +
          "<p>该身份将失去此目录的访问权限。关联审批也会失效。</p>",
        "grant",
        {
          path: g.path,
          principal: g.principal,
          mode: "revoke",
          ttl: 1,
          expected: g.revision,
        },
        "确认撤销",
        true,
      );
      break;
    }
    case "action":
      review(id);
      break;
    case "approve":
    case "reject": {
      const a = state.actions.find((a) => a.action_id === dialog.dataset.id);
      await submit(key, {
        key: a.action_id,
        expected: a.previous_state || a.state,
      });
      break;
    }
    case "freeze":
      await submit("freeze", {});
      break;
    case "resume":
      confirmChange(
        "恢复写入",
        "<p>将允许所有入口按当前授权继续模拟写入。停写之前的审批仍然失效。</p>",
        "resume",
        { expected: state.epoch },
        "确认恢复写入",
      );
      break;
    case "trash": {
      const t = state.trash.find((v) => v.id === id);
      modal(
        "恢复到原路径",
        field("所属身份", t.principal) +
          field("回收编号", id) +
          raw(t.paths) +
          "<p>恢复整组内容，不覆盖已有文件。操作将计入当日限额。</p>",
        btn("confirm", "确认恢复", "primary", state.frozen),
      );
      confirmAction = () =>
        submit("restore", { key: id, principal: t.principal });
      break;
    }
    case "ledger": {
      const r = await api("ledger");
      modal(
        "独立审计副本",
        field("哈希链", "已验证 " + r.verified + " 条记录") +
          field("副本链头", r.head) +
          (state
            ? field(
                "与页面快照比较",
                r.head === state.head ? "一致" : "链头不同，请刷新后核对",
              )
            : "") +
          "<details><summary>最近 100 条脱敏记录</summary>" +
          raw(r.events) +
          "</details>",
      );
      break;
    }
    case "event":
      modal(
        "审计记录 #" + id,
        raw(state.events.find((e) => e.seq === Number(id))),
      );
      break;
    case "next":
      page++;
      auditTable();
      break;
    case "prev":
      page--;
      auditTable();
      break;
    case "reset":
      for (const k in filters) filters[k] = "";
      page = 0;
      render();
      break;
  }
}
document.addEventListener("click", async (e) => {
  const b = e.target.closest("button[data-act]");
  if (!b || busy) return;
  busy = true;
  try {
    await dispatch(b.dataset.act);
  } catch (e) {
    if (dialog.open) dialog.close();
    toast(e.message);
  } finally {
    busy = false;
  }
});
document.addEventListener("input", (e) => {
  const { id, value } = e.target;
  if (Object.hasOwn(filters, id)) {
    filters[id] = value;
    page = 0;
    auditTable();
  } else if (id === "range") {
    range = Number(value);
    render();
  } else if (id === "status") {
    status = value;
    render();
  }
});
const fragment = location.hash.slice(1);
history.replaceState(null, "", "/");
enter(fragment);
