/* DeconstruX · https-stack — page interactions, from scratch in JS */

(() => {
  "use strict";

  const DATA = window.HTTPS_DATA;
  if (!DATA) return;

  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  const C = {
    amber: "#f2b544",
    sky: "#7dd3fc",
    rose: "#fb7185",
    green: "#34d399",
    purple: "#c084fc",
    ink: "#ece9e2",
    muted: "#98a2b3",
    dim: "#6b7280",
    line: "rgba(255,255,255,.10)",
    grid: "rgba(255,255,255,.055)",
    gridStrong: "rgba(255,255,255,.12)",
  };
  const MONO = '10px "SFMono-Regular", Menlo, Consolas, monospace';
  const MONO_SM = '9px "SFMono-Regular", Menlo, Consolas, monospace';
  const SERIF = '13px "Iowan Old Style", "Songti SC", Georgia, serif';

  const esc = (value) => String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

  function fit(canvas, cssHeight) {
    if (!canvas) return null;
    const rect = canvas.getBoundingClientRect();
    const width = Math.max(1, Math.round(rect.width || canvas.parentElement.clientWidth));
    const height = Math.max(1, Math.round(cssHeight || rect.height || 200));
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    canvas.style.height = height + "px";
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    return { ctx, w: width, h: height };
  }

  function text(ctx, value, x, y, color = C.dim, align = "left", font = MONO) {
    ctx.fillStyle = color;
    ctx.font = font;
    ctx.textAlign = align;
    ctx.textBaseline = "middle";
    ctx.fillText(value, x, y);
  }

  function ellipsize(ctx, value, maxWidth) {
    if (ctx.measureText(value).width <= maxWidth) return value;
    let s = value;
    while (s.length > 1 && ctx.measureText(s + "…").width > maxWidth) s = s.slice(0, -1);
    return s + "…";
  }

  const palette = { h1: C.amber, h2: C.sky, h3: C.green };

  /* ───────────────────────── static sections ───────────────────────── */

  function renderLayers() {
    const tbody = $("#layerTable");
    if (tbody) {
      tbody.innerHTML = DATA.layers.osi.map((l) => `
        <tr class="${l.n === 4 || l.n === 5 ? "tls-row" : ""}">
          <td>${l.n}</td>
          <td>${esc(l.name)}</td>
          <td>${esc(l.tcpip)}</td>
          <td>${esc(l.adds)}</td>
          <td>${esc(l.pdu)}</td>
          <td>${esc(l.example)}</td>
        </tr>`).join("");
    }
    const plain = $("#plainTable");
    if (plain) {
      plain.innerHTML = DATA.layers.plaintext.map((p) => `
        <tr><td class="strong">${esc(p.hop)}</td><td class="rose">${esc(p.plain)}</td><td class="sky">${esc(p.cipher)}</td></tr>`).join("");
    }
  }

  /* ───────────────────────── URL ───────────────────────── */

  const URL_NOTES = {
    scheme: "scheme 决定用哪种协议；https 默认端口 443，并在 TCP 之上启动 TLS。",
    userinfo: "用户名/密码形式的 userinfo 会出现在 URL 里，也会被日志记录；不要在这里放真正的密码。",
    authority: "authority 里的主机名是 DNS 查询和证书主机名校验的对象；端口决定连哪个服务。",
    path: "路径和查询会进入 HTTP 请求；服务器按路径路由。对 TLS 来说它们只是密文。",
    query: "查询串会出现在浏览器历史、服务器日志和 Referer 中，不适合放秘密。",
    fragment: "片段只由浏览器使用，不会进入 HTTP 请求，也不会发给服务器。",
  };

  function buildUrlModel(raw) {
    const re = /^([a-z][a-z0-9+.-]*):\/\/(?:([^@/?#]*)@)?(\[[^\]]+\]|[^/?#:]+)(?::(\d+))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?$/i;
    const m = raw.trim().match(re);
    if (!m) {
      return { valid: false, parts: [], tokens: [] };
    }
    const [, scheme, userinfo, host, port, path, query, fragment] = m;
    const known = ["https", "http", "ftp", "ws", "wss", "file"];
    if (!known.includes(scheme.toLowerCase())) {
      // Still render it, but explain that the page is about HTTP(S).
    }
    const defaultPort = scheme.toLowerCase() === "https" ? "443" : scheme.toLowerCase() === "http" ? "80" : "";
    const authority = host + (port ? ":" + port : "");
    const parts = [];
    if (userinfo) parts.push({ key: "userinfo", value: userinfo, note: URL_NOTES.userinfo });
    parts.push({ key: "scheme", value: scheme, note: URL_NOTES.scheme });
    parts.push({ key: "authority", value: authority, note: URL_NOTES.authority + (port ? ` 端口 ${port}${defaultPort && port === defaultPort ? "（默认值，通常可省略）" : ""}。` : ` 未写端口，默认 ${defaultPort || "由 scheme 决定"}。`) });
    parts.push({ key: "path", value: path || "/", note: URL_NOTES.path });
    parts.push({ key: "query", value: query !== undefined ? query : "（无）", note: URL_NOTES.query });
    parts.push({ key: "fragment", value: fragment !== undefined ? fragment : "（无）", note: URL_NOTES.fragment });

    const tokens = [];
    const add = (key, value, cls) => {
      if (value === undefined || value === null || value === "") return;
      tokens.push({ key, value, cls });
    };
    add("scheme", scheme, "u-scheme");
    add("scheme", "://", "u-scheme");
    add("userinfo", userinfo ? userinfo + "@" : "", "u-auth");
    add("authority", host, "u-auth");
    add("authority", port ? ":" + port : "", "u-auth");
    add("path", path || "/", "u-path");
    add("query", query !== undefined ? "?" + query : "", "u-query");
    add("fragment", fragment !== undefined ? "#" + fragment : "", "u-frag");
    return { valid: true, parts, tokens, authority };
  }

  function renderUrl(raw) {
    const line = $("#urlLine");
    const list = $("#urlParts");
    const note = $("#urlNote");
    if (!line || !list) return;
    const model = buildUrlModel(raw);
    line.textContent = "";
    list.textContent = "";
    if (!model.valid) {
      line.textContent = "无法解析：需要一个 scheme://host/path 形式的 URL";
      line.style.color = C.rose;
      note.textContent = "试试 https://example.com/a?x=1#top。";
      return;
    }
    line.style.color = "";
    model.tokens.forEach((t) => {
      const span = document.createElement("span");
      span.className = t.cls;
      span.textContent = t.value;
      span.dataset.key = t.key;
      span.tabIndex = 0;
      span.setAttribute("role", "button");
      span.setAttribute("aria-label", `${t.key}: ${t.value}`);
      span.addEventListener("click", () => selectPart(t.key));
      span.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); selectPart(t.key); }
      });
      line.appendChild(span);
    });
    model.parts.forEach((p) => {
      const li = document.createElement("li");
      li.dataset.key = p.key;
      li.innerHTML = `<b>${esc(p.key)}</b><span>${esc(p.value)}<br><em style="font-style:normal;color:var(--dim)">${esc(p.note)}</em></span>`;
      li.addEventListener("click", () => selectPart(p.key));
      list.appendChild(li);
    });
    note.textContent = URL_NOTES[model.parts[0].key] || URL_NOTES.scheme;
  }

  function selectPart(key) {
    $$("#urlLine span").forEach((s) => s.classList.toggle("active", s.dataset.key === key));
    $$("#urlParts li").forEach((li) => li.classList.toggle("active", li.dataset.key === key));
    const model = buildUrlModel($("#urlInput").value);
    const part = model.parts.find((p) => p.key === key);
    if (part) $("#urlNote").textContent = part.note;
  }

  function initUrl() {
    const input = $("#urlInput");
    if (!input) return;
    renderUrl(input.value);
    input.addEventListener("input", () => renderUrl(input.value));
    const first = $("#urlLine span");
    if (first) selectPart(first.dataset.key);
  }

  /* ───────────────────────── DNS ───────────────────────── */

  let dnsIndex = 0;

  function renderDns() {
    const ladder = $("#dnsLadder");
    const detail = $("#dnsDetail");
    if (!ladder) return;
    const steps = DATA.dns.steps;
    ladder.innerHTML = steps.map((s, i) => `
      <button type="button" class="stage-row ${i === dnsIndex ? "active" : i < dnsIndex ? "done" : ""}" data-i="${i}" role="listitem" aria-current="${i === dnsIndex ? "step" : "false"}">
        <span class="stage-ix">${String(i).padStart(2, "0")}</span>
        <span class="stage-actor">${esc(s.actor)}</span>
        <span class="stage-ms">${s.ms} ms</span>
      </button>`).join("");
    $$(".stage-row", ladder).forEach((btn) => {
      btn.addEventListener("click", () => { dnsIndex = Number(btn.dataset.i); renderDns(); });
    });
    const s = steps[dnsIndex];
    const total = steps.slice(0, dnsIndex + 1).reduce((a, b) => a + b.ms, 0);
    $("#dnsTotal").innerHTML = `累计 <b>${total.toFixed(1)}</b> ms`;
    detail.innerHTML = `
      <div><b>${esc(s.actor)}</b> · <span style="color:var(--dim)">${esc(s.where)}</span></div>
      <div class="q" style="margin-top:5px">问：${esc(s.ask)}</div>
      <div class="a">答：${esc(s.answer)}</div>
      <div style="color:var(--dim);margin-top:5px;font-size:11px">${esc(s.note)}</div>`;
    $("#dnsPrev").disabled = dnsIndex === 0;
    $("#dnsNext").disabled = dnsIndex === steps.length - 1;
  }

  function initDns() {
    const box = $("#dnsRecords");
    if (box) {
      box.innerHTML = DATA.dns.records.map((r) => `
        <tr>
          <td class="strong">${esc(r.name)}</td>
          <td class="amber">${esc(r.type)}${r.ttl != null ? ` <span style="color:var(--dim)">${r.ttl}s</span>` : ""}</td>
          <td style="overflow-wrap:anywhere">${esc(r.value)}</td>
        </tr>`).join("");
    }
    const source = $("#dnsSource");
    if (source) source.innerHTML = DATA.dns.observed
      ? "来自 <code>dig +noall +answer</code> 的实测快照；TTL 会随时间递减。"
      : "示例数据（未找到 dig 抓包）。";
    if (!DATA.dns.observed) source.textContent = "示例数据（未找到 dig 抓包）。";
    $("#dnsPrev").addEventListener("click", () => { if (dnsIndex > 0) { dnsIndex--; renderDns(); } });
    $("#dnsNext").addEventListener("click", () => { if (dnsIndex < DATA.dns.steps.length - 1) { dnsIndex++; renderDns(); } });
    $("#dnsReset").addEventListener("click", () => { dnsIndex = 0; renderDns(); });
    renderDns();
  }

  /* ───────────────────────── TCP ───────────────────────── */

  function renderTcp() {
    const grid = $("#handshakeGrid");
    if (grid) {
      grid.innerHTML = DATA.tcp.handshake.map((h) => `
        <div class="hand-card">
          <div class="hand-label">${esc(h.label)}</div>
          <div class="hand-dir">${h.from === "client" ? "客户端" : "服务器"} → ${h.to === "client" ? "客户端" : "服务器"}</div>
          <div class="hand-seq">seq ${esc(h.seq)} · ack ${esc(h.ack)}<br>${esc(h.flags.join(" + "))}<br>${esc(h.options)}</div>
          <p>${esc(h.note)}</p>
        </div>`).join("");
    }
    const table = $("#seqTable");
    if (table) {
      table.innerHTML = DATA.tcp.ledger.map((r) => `
        <tr>
          <td class="strong">${esc(r.event)}</td>
          <td class="sky">${esc(r.seq)}</td>
          <td>${esc(r.ack)}</td>
          <td>${r.payload} B</td>
          <td class="amber">${esc(r.next)}</td>
        </tr>`).join("");
    }
  }

  function drawCwnd() {
    const canvas = $("#cwndCanvas");
    if (!canvas) return;
    const g = fit(canvas, 220);
    if (!g) return;
    const { ctx, w, h } = g;
    const m = { l: 34, r: 12, t: 14, b: 26 };
    const pw = w - m.l - m.r;
    const ph = h - m.t - m.b;
    const data = DATA.tcp.cc;
    const maxX = Math.max(...data.map((d) => d.rtt));
    const maxY = 75;
    const X = (x) => m.l + (x / maxX) * pw;
    const Y = (y) => m.t + (1 - y / maxY) * ph;

    ctx.strokeStyle = C.grid;
    ctx.lineWidth = 1;
    for (let y = 0; y <= 60; y += 20) {
      ctx.beginPath(); ctx.moveTo(m.l, Y(y)); ctx.lineTo(w - m.r, Y(y)); ctx.stroke();
      text(ctx, String(y), m.l - 7, Y(y), C.dim, "right", MONO_SM);
    }
    for (let x = 0; x <= maxX; x++) {
      ctx.beginPath(); ctx.moveTo(X(x), m.t); ctx.lineTo(X(x), h - m.b); ctx.stroke();
      text(ctx, String(x), X(x), h - 12, C.dim, "center", MONO_SM);
    }
    // ssthresh
    ctx.setLineDash([4, 4]);
    ctx.strokeStyle = "rgba(251,113,133,.55)";
    ctx.beginPath(); ctx.moveTo(m.l, Y(64)); ctx.lineTo(w - m.r, Y(64)); ctx.stroke();
    ctx.setLineDash([]);
    text(ctx, "ssthresh 64", w - m.r, Y(64) - 7, C.rose, "right", MONO_SM);

    ctx.strokeStyle = C.amber;
    ctx.lineWidth = 1.6;
    ctx.beginPath();
    data.forEach((d, i) => {
      const x = X(d.rtt), y = Y(d.cwnd);
      if (i === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y);
    });
    ctx.stroke();

    data.forEach((d) => {
      const x = X(d.rtt), y = Y(d.cwnd);
      ctx.beginPath();
      ctx.arc(x, y, d.rtt === maxX ? 3.2 : 2.3, 0, Math.PI * 2);
      ctx.fillStyle = d.rtt === maxX ? C.rose : C.amber;
      ctx.fill();
    });
    text(ctx, "cwnd (MSS)", m.l, m.t - 2, C.dim, "left", MONO_SM);
    text(ctx, "RTT", w - m.r, h - 12, C.dim, "right", MONO_SM);
  }

  /* ───────────────────────── encapsulation ───────────────────────── */

  let encapLayer = "tls";

  function encapTotals() {
    const out = {};
    DATA.encap.layers.forEach((l) => { out[l.id] = l.total_bytes; });
    return out;
  }

  const MODE_LABEL = { plain: "明文", cipher: "密文", meta: "元数据" };
  const MODE_CLASS = { plain: "badge-plain", cipher: "badge-cipher", meta: "badge-meta" };

  function modeBadge(mode) {
    return `<span class="badge ${MODE_CLASS[mode] || "badge-meta"}">${MODE_LABEL[mode] || mode}</span>`;
  }

  function renderEncap() {
    const totals = encapTotals();
    const tabs = $("#encapTabs");
    const stack = $("#encapStack");
    const fields = $("#encapFields");
    if (!tabs || !stack) return;

    tabs.innerHTML = DATA.encap.order.map((id) => {
      const l = DATA.encap.layers.find((x) => x.id === id);
      return `<button type="button" class="tab ${id === encapLayer ? "active" : ""}" role="tab" aria-selected="${id === encapLayer}" data-layer="${id}">${esc(l.name)} <span class="tab-note">${totals[id]} B</span></button>`;
    }).join("");
    $$(".tab", tabs).forEach((b) => b.addEventListener("click", () => { encapLayer = b.dataset.layer; renderEncap(); }));

    // nested boxes, outer first
    let html = "";
    const order = DATA.encap.order;
    order.forEach((id, i) => {
      const l = DATA.encap.layers.find((x) => x.id === id);
      const isActive = id === encapLayer;
      const header = l.header_bytes;
      html += `<div class="nest ${isActive ? "active" : ""}" data-layer="${id}">
        <div class="nest-head" role="button" tabindex="0" aria-label="选择 ${esc(l.name)} 层">
          <b>${esc(l.name)}</b>
          <span class="nest-bytes">${totals[id]} B · 头 ${header} B</span>
        </div>
        <div class="nest-payload">${esc(l.headline)}</div>`;
      if (i === order.length - 1) {
        html += `<div class="nest leaf"><div class="nest-head"><b>HTTP 内容</b><span class="nest-bytes">${DATA.encap.http_bytes} B</span></div><div class="nest-payload">${esc(DATA.encap.request.split("\r\n")[0])}</div></div>`;
      }
    });
    for (let i = order.length - 1; i >= 0; i--) html += "</div>";
    stack.innerHTML = html;
    $$(".nest-head", stack).forEach((head) => {
      const layer = head.closest(".nest").dataset.layer;
      const choose = () => { encapLayer = layer; renderEncap(); };
      head.addEventListener("click", choose);
      head.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); choose(); }
      });
    });

    const layer = DATA.encap.layers.find((x) => x.id === encapLayer);
    $("#encapTitle").textContent = layer.name;
    $("#encapSummary").textContent = layer.summary;
    const modes = new Set(layer.fields.map((f) => f.mode));
    const badge = $("#encapBadge");
    if (layer.id === "tls") { badge.className = "badge badge-meta"; badge.textContent = "元数据 + 密文"; }
    else if (layer.id === "http") { badge.className = "badge badge-cipher"; badge.textContent = "在 TLS 内是密文"; }
    else { badge.className = "badge badge-plain"; badge.textContent = "明文"; }
    if (modes.size > 1 && layer.id !== "tls" && layer.id !== "http") {
      badge.className = "badge badge-meta"; badge.textContent = "混合";
    }

    fields.innerHTML = layer.fields.map((f) => `
      <tr>
        <td data-label="字段">${esc(f.name)}</td>
        <td data-label="字节">${f.bytes}</td>
        <td data-label="值">${esc(f.value)}</td>
        <td data-label="可见性">${modeBadge(f.mode)}</td>
        <td data-label="说明">${esc(f.note)}</td>
      </tr>`).join("");

    $("#encapReadout").innerHTML = `线上 <b>${DATA.encap.total}</b> B · HTTP <b>${DATA.encap.http_bytes}</b> B · 开销 <b>${DATA.encap.overhead}</b> B`;

    const bar = $("#byteBar");
    if (bar) {
      const parts = [
        ["eth", totals.eth - totals.ip, C.dim, "以太网头"],
        ["ip", totals.ip - totals.tcp, C.sky, "IP 头"],
        ["tcp", totals.tcp - totals.tls, C.green, "TCP 头"],
        ["tls", totals.tls - totals.http, C.amber, "TLS 头 + tag"],
        ["http", DATA.encap.http_bytes, C.rose, "HTTP"],
      ];
      bar.innerHTML = parts.map(([id, bytes, color, label]) =>
        `<span style="width:${(bytes / DATA.encap.total * 100).toFixed(2)}%;background:${color}" title="${label}: ${bytes} B"></span>`).join("");
      $("#byteLegend").innerHTML = parts.map(([id, bytes, color, label]) =>
        `<span><i style="background:${color}"></i>${label} ${bytes} B</span>`).join("");
    }
  }

  /* ───────────────────────── TLS ───────────────────────── */

  let tlsMode = "1rtt";
  let tlsStep = 0;
  let tlsTimer = null;

  function tlsSteps() {
    return DATA.tls.modes[tlsMode].steps;
  }

  function drawTls() {
    const canvas = $("#tlsCanvas");
    if (!canvas) return;
    const g = fit(canvas, 404);
    if (!g) return;
    const { ctx, w, h } = g;
    const steps = tlsSteps();
    const xL = Math.max(64, Math.min(88, w * 0.18));
    const xR = w - xL;
    const top = 48;
    const rowH = Math.min(33, (h - top - 18) / steps.length);
    const mid = (xL + xR) / 2;

    text(ctx, "客户端", xL, 22, C.amber, "center", MONO);
    text(ctx, "服务器", xR, 22, C.sky, "center", MONO);
    text(ctx, "消息顺序（不按时间比例）", mid, 37, C.dim, "center", MONO_SM);

    ctx.setLineDash([3, 5]);
    ctx.strokeStyle = "rgba(255,255,255,.14)";
    [xL, xR].forEach((x) => {
      ctx.beginPath(); ctx.moveTo(x, top - 4); ctx.lineTo(x, h - 18); ctx.stroke();
    });
    ctx.setLineDash([]);

    steps.forEach((s, i) => {
      const future = i > tlsStep;
      const y = top + i * rowH + rowH / 2;
      const active = i === tlsStep;
      const done = i < tlsStep;
      const alpha = active ? 1 : done ? 0.72 : 0.12;
      const color = s.enc ? C.sky : C.amber;
      const fromX = s.from === "client" ? xL : xR;
      const toX = s.from === "client" ? xR : xL;
      const dir = Math.sign(toX - fromX);
      const startX = fromX + dir * 3;
      const endX = toX - dir * 4;

      ctx.globalAlpha = alpha;
      if (active) {
        ctx.fillStyle = "rgba(242,181,68,.055)";
        ctx.fillRect(8, y - rowH / 2, w - 16, rowH);
      }
      text(ctx, String(i + 1), 16, y, active ? C.amber : C.dim, "left", MONO_SM);

      ctx.strokeStyle = color;
      ctx.fillStyle = color;
      ctx.lineWidth = active ? 1.9 : 1;
      if (future) ctx.setLineDash([2, 4]);
      ctx.beginPath();
      ctx.moveTo(startX, y);
      ctx.lineTo(endX, y);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.beginPath();
      ctx.moveTo(endX, y);
      ctx.lineTo(endX - dir * 5, y - 3);
      ctx.lineTo(endX - dir * 5, y + 3);
      ctx.closePath();
      ctx.fill();

      if (!future) {
        ctx.font = active ? '10px "SFMono-Regular", Menlo, monospace' : MONO_SM;
        const label = ellipsize(ctx, s.name, Math.abs(endX - startX) - 58);
        text(ctx, label, (startX + endX) / 2, y - 8, active ? C.ink : color, "center", ctx.font);
        text(ctx, `${s.size} B`, (startX + endX) / 2, y + 9, active ? C.muted : C.dim, "center", MONO_SM);
      }
      ctx.globalAlpha = 1;
    });
  }

  function renderTlsDetail() {
    const steps = tlsSteps();
    const s = steps[tlsStep];
    const detail = $("#tlsDetail");
    if (!detail) return;
    const dir = s.from === "client" ? "客户端 → 服务器" : "服务器 → 客户端";
    const keyOn = [];
    if (tlsMode === "1rtt") {
      keyOn.push(tlsStep >= 1, tlsStep >= 1, tlsStep >= 6, false);
    } else {
      keyOn.push(tlsStep >= 0, tlsStep >= 2, tlsStep >= 5, tlsStep >= 1);
    }
    const keyNames = tlsMode === "1rtt"
      ? ["ECDHE 共享密钥", "握手密钥", "应用密钥", "0-RTT"]
      : ["PSK / 早期密钥", "握手密钥", "应用密钥", "0-RTT 可用"];
    detail.innerHTML = `
      <div class="tls-detail-head">
        <h3>${esc(s.name)}</h3>
        ${s.enc ? '<span class="badge badge-cipher">密文</span>' : '<span class="badge badge-plain">明文</span>'}
      </div>
      <p class="dir">${dir} · ${s.size} B</p>
      <dl class="kv">
        <dt>消息里有什么</dt>
        <dd class="ink">${s.contains.map(esc).join(" · ")}</dd>
        <dt>密钥状态</dt>
        <dd class="amber">${esc(s.key)}</dd>
        <dt>这一步在做什么</dt>
        <dd>${esc(s.note)}</dd>
      </dl>
      <div class="eavesdrop"><b>旁观者看到：</b>${esc(s.visible)}</div>
      <div class="key-ladder" aria-hidden="true">${keyOn.map((on) => `<span class="${on ? "on" : ""}"></span>`).join("")}</div>
      <p class="caption" style="margin-top:5px">${keyNames.map((n, i) => `${n}${keyOn[i] ? " ✓" : ""}`).join(" · ")}</p>`;
    $("#tlsStepCount").textContent = String(tlsStep + 1);
    $("#tlsPrev").disabled = tlsStep === 0;
    $("#tlsNext").disabled = tlsStep === steps.length - 1;
    drawTls();
  }

  function setTlsMode(mode) {
    stopTlsPlay();
    tlsMode = mode;
    tlsStep = 0;
    $$("#tlsModes .tab").forEach((b) => {
      const on = b.dataset.mode === mode;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
    $("#tlsModeLabel").textContent = DATA.tls.modes[mode].label;
    $("#tlsModeNote").textContent = DATA.tls.modes[mode].lede;
    renderTlsDetail();
  }

  function stopTlsPlay() {
    if (tlsTimer) { clearInterval(tlsTimer); tlsTimer = null; }
    const b = $("#tlsPlay");
    if (b) { b.textContent = "自动播放"; b.setAttribute("aria-pressed", "false"); }
  }

  function initTls() {
    const modes = $("#tlsModes");
    modes.innerHTML = Object.values(DATA.tls.modes).map((m) => `
      <button type="button" class="tab ${m.id === tlsMode ? "active" : ""}" role="tab" aria-selected="${m.id === tlsMode}" data-mode="${m.id}">${esc(m.label)}</button>`).join("");
    $$(".tab", modes).forEach((b) => b.addEventListener("click", () => setTlsMode(b.dataset.mode)));

    const keyTable = $("#keyTable");
    if (keyTable) {
      keyTable.innerHTML = DATA.tls.keySchedule.map((k) => `
        <tr>
          <td>${esc(k.stage)}</td>
          <td>${esc(k.formula)}</td>
          <td>${esc(k.output)}<div class="caption" style="margin-top:3px">${esc(k.note)}</div></td>
        </tr>`).join("");
    }

    $("#tlsPrev").addEventListener("click", () => {
      stopTlsPlay();
      if (tlsStep > 0) { tlsStep--; renderTlsDetail(); }
    });
    $("#tlsNext").addEventListener("click", () => {
      stopTlsPlay();
      if (tlsStep < tlsSteps().length - 1) { tlsStep++; renderTlsDetail(); }
    });
    $("#tlsReset").addEventListener("click", () => { stopTlsPlay(); tlsStep = 0; renderTlsDetail(); });
    $("#tlsPlay").addEventListener("click", () => {
      if (tlsTimer) { stopTlsPlay(); return; }
      const b = $("#tlsPlay");
      b.textContent = "暂停";
      b.setAttribute("aria-pressed", "true");
      tlsTimer = setInterval(() => {
        if (tlsStep >= tlsSteps().length - 1) { stopTlsPlay(); return; }
        tlsStep++;
        renderTlsDetail();
      }, 1400);
    });
    $("#tlsModeLabel").textContent = DATA.tls.modes[tlsMode].label;
    $("#tlsModeNote").textContent = DATA.tls.modes[tlsMode].lede;
    renderTlsDetail();
  }

  /* ───────────────────────── certificates ───────────────────────── */

  const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

  function parseOpensslDate(value) {
    const m = String(value).trim().match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})\s+GMT$/);
    if (!m) return new Date(NaN);
    return new Date(Date.UTC(Number(m[6]), MONTHS[m[1]], Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5])));
  }

  function normalizeDN(dn) {
    return String(dn).split(",").map((s) => s.trim()).filter(Boolean).join(",");
  }

  function hostnameMatches(pattern, host) {
    const p = String(pattern).trim().replace(/\.$/, "").toLowerCase();
    const h = String(host).trim().replace(/\.$/, "").toLowerCase();
    if (!p || !h) return false;
    if (!p.includes("*")) return p === h;
    if ((p.match(/\*/g) || []).length !== 1 || !p.startsWith("*.")) return false;
    const suffix = p.slice(1);
    if (!h.endsWith(suffix)) return false;
    const left = h.slice(0, -suffix.length);
    return Boolean(left) && !left.includes(".");
  }

  function validateChain(chain, host, now) {
    const checks = [];
    const leaf = chain[0];
    let hit = null;
    if (leaf) {
      for (const pattern of (leaf.san || [])) {
        if (hostnameMatches(pattern, host)) { hit = pattern; break; }
      }
    }
    checks.push({
      id: "hostname", ok: Boolean(hit),
      title: "主机名",
      detail: hit ? `${host} 命中 SAN ${hit}` : `${host} 不在 SAN 中`,
      note: "浏览器只匹配 SAN，不匹配 CN。通配符 *.example.com 只覆盖一级标签：匹配 www.example.com，不匹配 example.com 或 a.b.example.com。",
    });

    const bad = [];
    chain.forEach((cert, i) => {
      const start = parseOpensslDate(cert.not_before);
      const end = parseOpensslDate(cert.not_after);
      if (!(start <= now && now <= end)) bad.push(i);
    });
    checks.push({
      id: "validity", ok: bad.length === 0,
      title: "有效期",
      detail: bad.length ? `第 ${bad.join("、")} 张不在有效期内` : "所有证书都在有效期内",
      note: "Not Before / Not After 是 UTC。系统时钟错误、证书刚过期、或根证书太老，都会让浏览器拒绝连接。",
    });

    const links = [];
    for (let i = 0; i < chain.length - 1; i++) {
      links.push(normalizeDN(chain[i].issuer) === normalizeDN(chain[i + 1].subject));
    }
    const chainOk = chain.length > 1 && links.every(Boolean);
    checks.push({
      id: "chain", ok: chainOk,
      title: "签名链",
      detail: chainOk ? "每张的 Issuer 都等于下一张的 Subject" : "某一张的 Issuer 与下一张 Subject 不一致，链断了",
      note: "真实的验签要用签发者公钥验证证书上的签名；本页显示的是证书声明链接和抓包时的 openssl 验证结果。缺少中间证书是常见的“链不完整”。",
    });

    let trusted = false;
    let anchor = "";
    if (chain.length) {
      const root = chain[chain.length - 1];
      const anchors = (DATA.certs.trustAnchors || []).map(normalizeDN);
      if (root.self_signed && anchors.includes(normalizeDN(root.subject))) {
        trusted = true; anchor = root.subject_cn;
      } else if (anchors.includes(normalizeDN(root.issuer))) {
        trusted = true; anchor = root.issuer;
      }
    }
    checks.push({
      id: "trust", ok: trusted,
      title: "信任锚",
      detail: trusted ? `落在本地信任库：${anchor}` : "链末端没有落到本地信任库",
      note: "根证书不随连接下发，而是预装在系统/浏览器里。企业代理可以安装自己的根，这会让“锁”重新出现，但信任对象变了。",
    });

    return { ok: checks.every((c) => c.ok), checks, links };
  }

  let certPreset = "normal";
  let certSelected = 0;
  let certClock = false;

  function cloneChain() {
    return JSON.parse(JSON.stringify(DATA.certs.chain));
  }

  function presetChain(name) {
    const chain = cloneChain();
    if (name === "expired") {
      chain[0].not_after = "Jan 01 00:00:00 2025 GMT";
      chain[0].not_after_iso = "2025-01-01";
    } else if (name === "host") {
      chain[0].san = ["www.example.org"];
    } else if (name === "missing") {
      // Drop the first intermediate: leaf.issuer no longer equals next.subject.
      return [chain[0], ...chain.slice(2)];
    }
    return chain;
  }

  const PRESETS = [
    ["normal", "实测链"],
    ["expired", "已过期"],
    ["host", "主机名不符"],
    ["missing", "缺少中间证书"],
  ];

  function renderCerts() {
    const chain = presetChain(certPreset);
    if (certSelected >= chain.length) certSelected = 0;
    const now = certClock ? new Date(Date.UTC(2028, 5, 1)) : new Date(DATA.certs.reference);
    const result = validateChain(chain, DATA.certs.host, now);

    const chainBox = $("#certChain");
    chainBox.innerHTML = chain.map((cert, i) => {
      const end = parseOpensslDate(cert.not_after);
      const days = Math.round((end - now) / 86400000);
      const dayText = days >= 0 ? `${days} 天后到期` : `已过期 ${-days} 天`;
      return `${i > 0 ? '<div class="cert-link" aria-hidden="true"></div>' : ""}
        <button type="button" class="cert-card ${i === certSelected ? "active" : ""}" data-i="${i}" aria-pressed="${i === certSelected}">
          <div class="cert-top">
            <span class="cert-role">${esc(cert.role_label)} · ${String(i + 1).padStart(2, "0")}</span>
            <span class="badge ${days >= 0 ? "badge-ok" : "badge-bad"}">${dayText}</span>
          </div>
          <div class="cert-cn">${esc(cert.subject_cn || cert.subject)}</div>
          <div class="cert-meta">Issuer: ${esc(cert.issuer)}<br>${esc(cert.not_before_iso)} → ${esc(cert.not_after_iso)}</div>
        </button>`;
    }).join("");
    $$(".cert-card", chainBox).forEach((b) => b.addEventListener("click", () => {
      certSelected = Number(b.dataset.i);
      renderCerts();
    }));

    const cert = chain[certSelected];
    const isLeaf = certSelected === 0;
    const san = (cert.san && cert.san.length) ? cert.san.join(", ") : "（无 SAN，CA 证书通常不需要）";
    const revocation = cert.ocsp ? `OCSP ${cert.ocsp}` : cert.crl ? `CRL ${cert.crl}` : "未在证书中提供";
    const checksHtml = result.checks.map((c) => `
      <div class="check-row ${c.ok ? "check-ok" : "check-bad"}" role="button" tabindex="0" aria-expanded="false" data-check="${c.id}">
        <span class="check-ico" aria-hidden="true">${c.ok ? "✓" : "✕"}</span>
        <span><b>${esc(c.title)}</b><span class="check-detail">${esc(c.detail)}</span></span>
        <span class="badge ${c.ok ? "badge-ok" : "badge-bad"}">${c.ok ? "通过" : "失败"}</span>
        <span class="check-more">${esc(c.note)}</span>
      </div>`).join("");

    $("#certDetail").innerHTML = `
      <h3>${esc(cert.subject_cn || cert.subject)}</h3>
      <div class="subject">${esc(cert.subject)}</div>
      <dl class="kv">
        <dt>角色</dt><dd>${esc(cert.role_label)}（链中第 ${certSelected + 1} 张，共 ${chain.length} 张）${cert.cross_signed ? " · 交叉签名根" : ""}</dd>
        <dt>签发者</dt><dd>${esc(cert.issuer)}</dd>
        <dt>有效期</dt><dd>${esc(cert.not_before)} → ${esc(cert.not_after)}</dd>
        ${isLeaf ? `<dt>SAN</dt><dd>${esc(san)}</dd>` : ""}
        <dt>公钥 / 签名算法</dt><dd>${esc(cert.public_key)} ${cert.curve ? "· " + esc(cert.curve) : ""} / ${esc(cert.signature_algorithm)}</dd>
        <dt>序列号</dt><dd style="font-family:var(--mono);font-size:10px">${esc(cert.serial)}</dd>
        <dt>吊销检查</dt><dd>${esc(revocation)}</dd>
        ${cert.role_note ? `<dt>说明</dt><dd>${esc(cert.role_note)}</dd>` : ""}
      </dl>
      <div class="checks">${checksHtml}</div>`;

    $$("#certDetail .check-row").forEach((row) => {
      const toggle = () => {
        const open = row.classList.toggle("open");
        row.setAttribute("aria-expanded", String(open));
      };
      row.addEventListener("click", toggle);
      row.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(); }
      });
    });

    const verdict = $("#certVerdict");
    verdict.className = "verdict " + (result.ok ? "ok" : "bad");
    verdict.innerHTML = result.ok
      ? `<b>接受连接</b> · 4 项检查全部通过${DATA.certs.verify.code === 0 ? " · openssl 验证码 0 (ok)" : ""}`
      : `<b>拒绝连接</b> · ${result.checks.filter((c) => !c.ok).map((c) => c.title).join("、")} 未通过`;

    $("#certPresetLabel").textContent = PRESETS.find((p) => p[0] === certPreset)[1] + (certClock ? " · 2028" : "");
    $$("#certPresets .tab").forEach((b) => {
      const on = b.dataset.preset === certPreset;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
    });
  }

  function initCerts() {
    $("#certPresets").innerHTML = PRESETS.map(([id, label]) => `
      <button type="button" class="tab ${id === certPreset ? "active" : ""}" role="tab" aria-selected="${id === certPreset}" data-preset="${id}">${label}</button>`).join("");
    $$("#certPresets .tab").forEach((b) => b.addEventListener("click", () => {
      certPreset = b.dataset.preset;
      certSelected = 0;
      renderCerts();
    }));
    $("#clockToggle").addEventListener("change", (e) => {
      certClock = e.target.checked;
      renderCerts();
    });
    renderCerts();
  }

  /* ───────────────────────── HTTP ───────────────────────── */

  const RES_COLOR = { HTML: C.amber, CSS: C.sky, JS: C.green, "图片": C.rose, "字体": C.rose, JSON: C.purple };

  function lossFor(i, pct) {
    // Thresholds correspond to HTML, CSS, JS, image, font, JSON. A small
    // resource is lost first so the HOL difference is visible instead of
    // every big payload being hit at once.
    const thresholds = [0.05, 0.02, 0.09, 0.16, 0.22, 0.30];
    return pct / 100 > thresholds[i % thresholds.length];
  }

  function simulate(rtt, lossPct) {
    const res = DATA.http.resources;
    const bw = 8000; // bytes per ms at 64 Mbps
    const server = DATA.http.sim.server_ms;
    const R = rtt / 2;
    const lost = res.map((_, i) => lossFor(i, lossPct));

    // HTTP/1.1: two connections, requests serialised per connection.
    const h1 = [];
    const cursor = [0, 0];
    res.forEach((r, i) => {
      const c = i % 2;
      const start = cursor[c] + R;
      const srvEnd = start + server;
      const transfer = r.size / bw;
      let end = srvEnd + transfer + R;
      if (lost[i]) end += 300;
      cursor[c] = end;
      h1.push({ start: start, end, lost: lost[i] });
    });

    // HTTP/2: one TCP connection, all streams start together, shared bandwidth.
    const h2 = [];
    let cumulative = 0;
    const anyLoss = lost.some(Boolean);
    res.forEach((r, i) => {
      cumulative += r.size;
      let end = R + server + cumulative / bw;
      if (anyLoss) end += 300;
      h2.push({ start: R, end, lost: anyLoss, ownLoss: lost[i] });
    });

    // HTTP/3: QUIC streams; a loss delays only its own stream.
    const h3 = res.map((r, i) => {
      let end = R + server + r.size / bw;
      if (lost[i]) end += 300;
      return { start: R, end, lost: lost[i] };
    });

    const finish = (arr) => Math.max(...arr.map((x) => x.end));
    const median = (arr) => {
      const sorted = arr.map((x) => x.end).sort((a, b) => a - b);
      return sorted[Math.floor(sorted.length / 2)];
    };
    return {
      h1, h2, h3,
      finish1: finish(h1), finish2: finish(h2), finish3: finish(h3),
      median1: median(h1), median2: median(h2), median3: median(h3),
      lost,
    };
  }

  function drawHttp() {
    const canvas = $("#httpCanvas");
    if (!canvas) return;
    const rtt = Number($("#rttRange").value);
    const lossPct = Number($("#lossRange").value);
    const sim = simulate(rtt, lossPct);
    const g = fit(canvas, 330);
    if (!g) return;
    const { ctx, w, h } = g;
    const m = { l: 78, r: 12, t: 24, b: 24 };
    const laneH = (h - m.t - m.b) / 3;
    const maxT = Math.max(sim.finish1, sim.finish2, sim.finish3, 40);
    const niceMax = Math.ceil(maxT / 50) * 50;
    const X = (t) => m.l + (t / niceMax) * (w - m.l - m.r);
    const versions = [
      ["h1", "HTTP/1.1", "2 条 TCP", sim.h1],
      ["h2", "HTTP/2", "1 条 TCP", sim.h2],
      ["h3", "HTTP/3", "1 条 QUIC", sim.h3],
    ];

    ctx.strokeStyle = C.grid;
    ctx.lineWidth = 1;
    for (let t = 0; t <= niceMax; t += niceMax / 5) {
      const x = X(t);
      ctx.beginPath(); ctx.moveTo(x, m.t - 4); ctx.lineTo(x, h - m.b); ctx.stroke();
      text(ctx, `${Math.round(t)}`, x, h - 9, C.dim, "center", MONO_SM);
    }
    text(ctx, "ms", w - m.r, h - 9, C.dim, "right", MONO_SM);

    versions.forEach(([id, name, sub, arr], vi) => {
      const top = m.t + vi * laneH;
      if (vi > 0) {
        ctx.strokeStyle = C.gridStrong;
        ctx.beginPath(); ctx.moveTo(0, top); ctx.lineTo(w, top); ctx.stroke();
      }
      text(ctx, name, 8, top + laneH / 2 - 5, C.ink, "left", '11px "SFMono-Regular", Menlo, monospace');
      text(ctx, sub, 8, top + laneH / 2 + 8, C.dim, "left", MONO_SM);
      const rowH = Math.min(6, (laneH - 10) / arr.length);
      arr.forEach((bar, i) => {
        const y = top + 8 + i * (rowH + 2);
        const x = X(bar.start);
        const bw = Math.max(2, X(bar.end) - x);
        ctx.fillStyle = RES_COLOR[DATA.http.resources[i].type] || C.amber;
        ctx.globalAlpha = bar.lost ? 0.55 : 0.9;
        ctx.fillRect(x, y, bw, rowH);
        ctx.globalAlpha = 1;
        if (bar.lost) {
          ctx.strokeStyle = C.rose;
          ctx.lineWidth = 1;
          ctx.strokeRect(x + 0.5, y + 0.5, Math.max(1, bw - 1), Math.max(1, rowH - 1));
        }
      });
      const f = vi === 0 ? sim.finish1 : vi === 1 ? sim.finish2 : sim.finish3;
      text(ctx, `${Math.round(f)} ms`, w - m.r, top + 8, vi === 2 ? C.green : C.amber, "right", MONO_SM);
    });

    const blocked = {
      h1: sim.h1.filter((b) => b.lost).length,
      h2: sim.h2.filter((b) => b.lost).length,
      h3: sim.h3.filter((b) => b.lost).length,
    };
    $("#httpFinish").textContent = `${Math.round(sim.finish1)} / ${Math.round(sim.finish2)} / ${Math.round(sim.finish3)} ms`;
    $("#httpReadouts").innerHTML = `
      <span>HTTP/1.1 <b>${Math.round(sim.finish1)} ms</b></span>
      <span>HTTP/2 <b>${Math.round(sim.finish2)} ms</b></span>
      <span>HTTP/3 <b>${Math.round(sim.finish3)} ms</b></span>
      <span>中位完成 <b>${Math.round(sim.median1)} / ${Math.round(sim.median2)} / ${Math.round(sim.median3)} ms</b></span>
      <span>丢包 ${lossPct}%：1.1 ${blocked.h1}/6 · 2 ${blocked.h2}/6 · 3 ${blocked.h3}/6 条受影响</span>`;
  }

  function httpCode(kind) {
    if (kind === "h2") {
      return DATA.http.h2.preface + "\n\n" +
        DATA.http.h2.headers.map((h) => `${h.name}: ${h.value}    # ${h.hpack}`).join("\n") +
        "\n\n" + DATA.http.h2.frames.map((f) => `${f.type.padEnd(12)} stream=${f.stream} len=${f.len} ${f.flags}`).join("\n");
    }
    if (kind === "h3") {
      return DATA.http.h3.packet + "\n\n" +
        DATA.http.h3.frames.map((f) => `${f.type.padEnd(12)} len=${f.len}    # ${f.note}`).join("\n") +
        "\n\n" + DATA.http.h3.headers;
    }
    return DATA.http.request_h1.replace(/\r\n/g, "\n") + "\n" +
      DATA.http.response_h1.replace(/\r\n/g, "\n");
  }

  function initHttpCode() {
    const code = $("#httpCode");
    const note = $("#httpCodeNote");
    const render = (kind) => {
      code.textContent = httpCode(kind);
      note.textContent = kind === "h1"
        ? "HTTP/1.1 是文本：请求行、逐行头部、空行、body。头部不能压缩，重复字段要重复发送。"
        : kind === "h2"
          ? "HTTP/2 的语义相同，但传输是二进制帧；伪头以冒号开头，HPACK 压缩重复字段。"
          : "HTTP/3 把 HEADERS/DATA 放进 QUIC STREAM 帧；QPACK 处理头部压缩，丢包只影响所在流。";
      $$("#httpCodeTabs .tab").forEach((b) => {
        const on = b.dataset.http === kind;
        b.classList.toggle("active", on);
        b.setAttribute("aria-selected", String(on));
      });
    };
    $$("#httpCodeTabs .tab").forEach((b) => b.addEventListener("click", () => render(b.dataset.http)));
    render("h1");
  }

  function initHttp() {
    const loss = $("#lossRange");
    const rtt = $("#rttRange");
    const sync = () => {
      $("#lossOut").textContent = `${Number(loss.value).toFixed(1).replace(/\.0$/, "")}%`;
      $("#rttOut").textContent = `${rtt.value} ms`;
      drawHttp();
    };
    loss.addEventListener("input", sync);
    rtt.addEventListener("input", sync);
    $("#httpSimNote").textContent = DATA.http.sim.note;
    const h2 = $("#h2Frames");
    if (h2) h2.innerHTML = DATA.http.h2.frames.map((f) => `
      <tr><td>${esc(f.type)}</td><td>${f.stream}</td><td>${f.len} B</td><td>${esc(f.note)}</td></tr>`).join("");
    const h3 = $("#h3Frames");
    if (h3) h3.innerHTML = DATA.http.h3.frames.map((f) => `
      <tr><td>${esc(f.type)}</td><td>${f.len} B</td><td>${esc(f.note)}</td></tr>`).join("");
    initHttpCode();
    sync();
  }

  /* ───────────────────────── edge / timeline / summary ───────────────────────── */

  function initEdge() {
    const hops = $("#hopTable");
    if (hops) {
      hops.innerHTML = DATA.edge.hops.map((h) => `
        <tr><td>${esc(h.from)}</td><td>${esc(h.to)}</td><td>${esc(h.tls)}</td><td>${esc(h.sees)}</td></tr>`).join("");
    }
    const attacks = $("#attackList");
    if (attacks) {
      attacks.innerHTML = DATA.edge.attacks.map((a) => `
        <div class="attack"><h4>${esc(a.name)}</h4><p>${esc(a.how)} <b>防线：</b>${esc(a.defense)}</p></div>`).join("");
    }
    const hsts = $("#hstsNote");
    if (hsts) hsts.textContent = DATA.edge.hsts;
  }

  function initTimeline() {
    const wf = $("#waterfall");
    if (!wf) return;
    const total = DATA.timeline.total_ms;
    const ticks = [0, 0.25, 0.5, 0.75, 1].map((p) => Math.round(total * p));
    wf.innerHTML = `
      <div class="wf-axis"><span>阶段</span><span class="wf-ticks">${ticks.map((t) => `<span>${t} ms</span>`).join("")}</span></div>
      ${DATA.timeline.stages.map((s) => {
        const cls = s.name.includes("DNS") ? "b-dns" : s.name.includes("TCP") ? "b-tcp" : s.name.includes("TLS") ? "b-tls" : s.name.includes("请求") ? "b-req" : s.name.includes("处理") ? "b-wait" : s.name.includes("响应头") ? "b-resp" : "b-body";
        return `<div class="wf-row">
          <div class="wf-label">${esc(s.name)}<span>${s.bytes ? s.bytes + " B" : "—"}</span></div>
          <div class="wf-track" title="${esc(s.name)}：${s.dur} ms，${s.bytes} B">
            <div class="wf-bar ${cls}" style="left:${(s.start / total) * 100}%;width:${(s.dur / total) * 100}%"></div>
            <span class="wf-ms">${s.dur} ms</span>
          </div>
        </div>`;
      }).join("")}`;
    $("#timelineNote").textContent = DATA.timeline.note;
    const meta = $("#metaGrid");
    if (meta) {
      const cells = [
        ["目标", DATA.meta.target],
        ["协议 / 套件", `${DATA.meta.tls} · ${DATA.meta.cipher}`],
        ["密钥交换组", DATA.meta.group],
        ["握手字节 读 / 写", `${DATA.meta.handshake_read} / ${DATA.meta.handshake_written} B`],
        ["openssl 验证", `${DATA.meta.verify} (ok)`],
        ["ECH / SNI", DATA.meta.ech],
      ];
      meta.innerHTML = cells.map(([dt, dd]) => `<div class="meta-cell"><dt>${esc(dt)}</dt><dd>${esc(dd)}</dd></div>`).join("");
    }
  }

  function initSummary() {
    const g = $("#glossary");
    if (!g) return;
    g.innerHTML = DATA.glossary.map((item) => `<div><dt>${esc(item.term)}</dt><dd>${esc(item.def)}</dd></div>`).join("");
  }

  /* ───────────────────────── nav / resize ───────────────────────── */

  function initNav() {
    const links = $$(".topnav a");
    const sections = links.map((a) => $(a.getAttribute("href"))).filter(Boolean);
    if (!("IntersectionObserver" in window) || !sections.length) return;
    const obs = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (!e.isIntersecting) return;
        links.forEach((a) => a.classList.toggle("active", a.getAttribute("href") === "#" + e.target.id));
      });
    }, { rootMargin: "-20% 0px -70% 0px" });
    sections.forEach((s) => obs.observe(s));
  }

  function debounce(fn, wait) {
    let t = null;
    return (...args) => {
      clearTimeout(t);
      t = setTimeout(() => fn(...args), wait);
    };
  }

  function init() {
    renderLayers();
    initUrl();
    initDns();
    renderTcp();
    drawCwnd();
    renderEncap();
    initTls();
    initCerts();
    initHttp();
    initEdge();
    initTimeline();
    initSummary();
    initNav();

    const redraw = debounce(() => { drawCwnd(); drawTls(); drawHttp(); }, 120);
    window.addEventListener("resize", redraw);
    // Wait for the first layout/paint so canvases get their final width.
    setTimeout(() => { drawCwnd(); drawTls(); drawHttp(); }, 80);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
