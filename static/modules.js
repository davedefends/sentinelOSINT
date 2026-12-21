/* SentinelOSINT v2 — Ransomware, Exploits, Recon, File Triage, Detection Rules, MITRE, Graph & Alerts */

const modState = {
  generatedRules: null,
  activeRuleFmt: "sigma",
  lastBulkItems: [],
  lastIocValues: [],
};

// ---- 1. RELATIONSHIP SVG GRAPH RENDERER ----
function renderRelationshipGraph(graph) {
  if (!graph || !graph.nodes || graph.nodes.length <= 1) return "";
  const W = 760;
  const H = 290;
  const cx = W / 2;
  const cy = H / 2;
  const root = graph.nodes[0];
  const others = graph.nodes.slice(1, 20);
  const pos = { [root.id]: { x: cx, y: cy } };

  const rx = 270;
  const ry = 108;
  others.forEach((n, idx) => {
    const angle = (2 * Math.PI * idx) / others.length - Math.PI / 2;
    pos[n.id] = { x: cx + rx * Math.cos(angle), y: cy + ry * Math.sin(angle) };
  });

  const colorMap = {
    ip: "#38bdf8",
    domain: "#c084fc",
    url: "#fb923c",
    cve: "#f87171",
    malware: "#ef4444",
    source: "#22c55e",
    asn: "#60a5fa",
    port: "#facc15",
    geo: "#94a3b8",
  };

  const edgesSvg = graph.edges
    .filter((e) => pos[e.source] && pos[e.target])
    .map((e) => {
      const a = pos[e.source];
      const b = pos[e.target];
      const mx = (a.x + b.x) / 2;
      const my = (a.y + b.y) / 2;
      return `
        <line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" stroke="#26354d" stroke-width="1.4" />
        <text x="${mx}" y="${my - 3}" fill="#647892" font-size="9.5" text-anchor="middle" font-family="monospace">${esc(e.label)}</text>`;
    })
    .join("");

  const nodesSvg = [root, ...others]
    .map((n, idx) => {
      const p = pos[n.id];
      const fill = colorMap[n.kind] || "#38bdf8";
      const r = idx === 0 ? 18 : 11;
      const clickAttr = ["ip", "domain", "cve"].includes(n.kind) ? `data-lookup="${esc(n.label)}" style="cursor:pointer"` : "";
      return `
        <g ${clickAttr}>
          <circle cx="${p.x}" cy="${p.y}" r="${r}" fill="${fill}" fill-opacity="0.22" stroke="${fill}" stroke-width="2" />
          <text x="${p.x}" y="${p.y + r + 13}" fill="#e6edf6" font-size="${idx === 0 ? 11.5 : 10.5}" font-weight="${idx === 0 ? 700 : 500}" text-anchor="middle" font-family="monospace">${esc(n.label)}</text>
        </g>`;
    })
    .join("");

  return `
    <div class="graph-box">
      <div style="padding:8px 12px;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;align-items:center">
        <span class="muted"><strong>Interactive Relationship Graph</strong> (${graph.nodes.length} entities · click IP/Domain/CVE nodes to pivot)</span>
      </div>
      <svg viewBox="0 0 ${W} ${H}">${edgesSvg}${nodesSvg}</svg>
    </div>`;
}

// ---- 2. RANSOMWARE TRACKER ----
async function loadRansomware() {
  const q = $("#ransomSearch").value.trim();
  const group = $("#ransomGroupFilter").value.trim();
  const country = $("#ransomCountryFilter").value.trim();
  const data = await api(`/api/ransomware?${new URLSearchParams({ q, group, country, limit: "120" })}`);
  $("#ransomMetaBar").textContent = `Showing ${data.items.length} of ${data.total} ransomware victim claims`;
  renderBarChart($("#chartRansomViewGroups"), "Top Active Ransomware Groups", data.top_groups, () => "#ef4444");
  renderBarChart($("#chartRansomViewSectors"), "Most Targeted Sectors", data.top_sectors, () => "#f97316");

  const tbody = $("#ransomTableBody");
  if (!data.items.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No ransomware victim claims found yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.items
    .map(
      (r) => `
      <tr>
        <td><span class="badge badge-critical">${esc(r.group_name)}</span></td>
        <td>
          <strong>${esc(r.victim_name)}</strong>
          ${r.website ? `<div class="muted mono">${esc(state.defang ? defangValue(r.website) : r.website)}</div>` : ""}
          ${r.description ? `<div class="muted" style="max-width:420px;font-size:12px">${esc(r.description.slice(0, 150))}</div>` : ""}
        </td>
        <td>${esc(r.sector || "—")}</td>
        <td class="mono">${esc(r.country || "—")}</td>
        <td class="muted">${timeAgo(r.published || r.discovered)}</td>
        <td>
          <div class="row-actions">
            ${r.website ? `<button class="btn btn-xs btn-accent" data-lookup="${esc(r.website)}">Enrich</button>` : ""}
            <button class="btn btn-xs" data-save-wl='${esc(JSON.stringify({ item_type: "case", indicator: r.website || r.victim_name, title: `Ransomware (${r.group_name}): ${r.victim_name}`, severity: "CRITICAL", tags: ["ransomware", r.group_name] }))}'>★</button>
          </div>
        </td>
      </tr>`
    )
    .join("");
}

// ---- 3. EXPLOIT & POC RADAR ----
async function loadExploits() {
  const q = $("#exploitSearch").value.trim();
  const source = $("#exploitSourceFilter").value;
  const data = await api(`/api/exploits?${new URLSearchParams({ q, source, limit: "90" })}`);
  $("#exploitMetaBar").textContent = `Showing ${data.items.length} of ${data.total} public exploits & PoCs`;
  const tbody = $("#exploitTableBody");
  if (!data.items.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No exploits loaded yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.items
    .map(
      (e) => `
      <tr>
        <td><span class="badge ${e.source === "Exploit-DB" ? "badge-high" : "badge-ip"}">${esc(e.source)}</span></td>
        <td>${e.cve_id ? `<span class="badge badge-cve" data-lookup="${esc(e.cve_id)}">${esc(e.cve_id)}</span>` : "—"}</td>
        <td class="cell-desc">
          <a href="${esc(e.url)}" target="_blank" rel="noopener"><strong>${esc(e.title)}</strong></a>
          ${e.description ? `<div>${esc(e.description)}</div>` : ""}
        </td>
        <td class="mono">${e.stars ? `★ ${e.stars}` : "—"}</td>
        <td class="muted">${timeAgo(e.published)}</td>
        <td>
          <div class="row-actions">
            ${e.cve_id ? `<button class="btn btn-xs btn-accent" data-lookup="${esc(e.cve_id)}">Inspect CVE</button>` : ""}
            <a class="btn btn-xs" href="${esc(e.url)}" target="_blank" rel="noopener">Open ↗</a>
          </div>
        </td>
      </tr>`
    )
    .join("");
}

// ---- 4. BULK IOC TRIAGE ----
async function runBulkTriage() {
  const text = $("#bulkTriageInput").value.trim();
  if (!text) return toast("Paste at least one indicator", "error");
  const panel = $("#bulkTriageResultsPanel");
  panel.innerHTML = `<div class="empty-state">Running parallel triage across indicators...</div>`;
  try {
    const data = await api("/api/lookup/bulk", { method: "POST", body: JSON.stringify({ text }) });
    modState.lastBulkItems = data.items || [];
    if (!modState.lastBulkItems.length) {
      panel.innerHTML = `<div class="empty-state">No valid IPs, domains, URLs, hashes, or CVEs recognized.</div>`;
      return;
    }
    panel.innerHTML = `
      <div class="table-wrap">
        <table class="data-table">
          <thead>
            <tr>
              <th>Type</th>
              <th>Indicator</th>
              <th>Local IOC Hits</th>
              <th>Flags / Risk</th>
              <th>Open Ports</th>
              <th>ASN / Org / DNS</th>
              <th>CC</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            ${modState.lastBulkItems
              .map(
                (r) => `
              <tr>
                <td><span class="badge badge-${esc(r.type)}">${esc(r.type.toUpperCase())}</span></td>
                <td class="cell-mono">${esc(state.defang ? r.defanged : r.indicator)}</td>
                <td>${r.local_hits ? `<span class="badge badge-critical">${r.local_hits} (${esc(r.local_sources.join(", "))})</span>` : `<span class="badge badge-low">0</span>`}</td>
                <td><div class="tag-list">${(r.flags || []).map((f) => `<span class="badge badge-high">${esc(f)}</span>`).join("") || "—"}</div></td>
                <td class="mono">${(r.ports || []).slice(0, 8).join(", ") || "—"}</td>
                <td class="muted">${esc(r.org_or_dns || "—")}</td>
                <td class="mono">${esc(r.country || "—")}</td>
                <td><button class="btn btn-xs btn-accent" data-lookup="${esc(r.indicator)}">Full Enrich</button></td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>`;
    toast(`Triaged ${modState.lastBulkItems.length} indicators`, "ok");
  } catch (err) {
    panel.innerHTML = `<div class="warning-box">${esc(err.message)}</div>`;
  }
}

// ---- 5. RECON & SURFACE ----
async function runSurfaceInspect(target) {
  const out = $("#surfaceOutput");
  out.innerHTML = `<div class="empty-state">Inspecting TLS certificate, HTTP headers &amp; favicon hash for <strong class="mono">${esc(target)}</strong>...</div>`;
  try {
    const res = await api("/api/recon/web-surface", { method: "POST", body: JSON.stringify({ target }) });
    if (res.error) throw new Error(res.error);
    const fav = res.favicon || {};
    const favCard = fav.mmh3_hash !== undefined
      ? `<div class="enrichment-card">
          <h4>Favicon MurmurHash3 (Shodan Pivot)</h4>
          <div class="kv-list">
            <div class="kv-row"><span class="kv-k">MMH3 Hash</span><span class="kv-v">${fav.mmh3_hash}</span></div>
            <div class="kv-row"><span class="kv-k">Size</span><span class="kv-v">${fav.size_bytes} bytes</span></div>
            <div class="kv-row"><span class="kv-k">Shodan Query</span><span class="kv-v">${esc(fav.shodan_query)}</span></div>
          </div>
          <div class="tool-actions">
            <a class="btn btn-xs btn-accent" href="${esc(fav.shodan_url)}" target="_blank" rel="noopener">Search Shodan by Favicon ↗</a>
            <button class="btn btn-xs" data-copy="${esc(fav.shodan_query)}">Copy Query</button>
          </div>
        </div>`
      : kvCard("Favicon Hash", fav);

    const secHdrs = res.http && res.http.security_headers
      ? `<div class="enrichment-card">
          <h4>HTTP Security Headers · Grade ${esc(res.http.security_grade)}</h4>
          <div class="kv-list">
            ${Object.entries(res.http.security_headers)
              .map(([k, v]) => `<div class="kv-row"><span class="kv-k">${esc(k)}</span><span class="kv-v">${v ? `<span class="badge badge-ok">SET</span>` : `<span class="badge badge-critical">MISSING</span>`}</span></div>`)
              .join("")}
          </div>
        </div>`
      : "";

    const wk = res.well_known || {};
    out.innerHTML = `
      <div class="enrichment-grid">
        ${kvCard("TLS Certificate", res.tls)}
        ${kvCard("HTTP Response", res.http ? { status: res.http.status, final_url: res.http.final_url, server: res.http.server, powered_by: res.http.powered_by, grade: res.http.security_grade } : null)}
        ${secHdrs}
        ${favCard}
      </div>
      ${wk.security_txt ? `<div style="margin-top:12px"><div class="muted" style="margin-bottom:4px">/.well-known/security.txt</div><pre class="code-output">${esc(wk.security_txt)}</pre></div>` : ""}
      ${wk.robots_txt ? `<div style="margin-top:12px"><div class="muted" style="margin-bottom:4px">/robots.txt</div><pre class="code-output">${esc(wk.robots_txt)}</pre></div>` : ""}`;
  } catch (err) {
    out.innerHTML = `<div class="warning-box">${esc(err.message)}</div>`;
  }
}

async function runTyposquatScan(domain) {
  const out = $("#typoOutput");
  out.innerHTML = `<div class="empty-state">Generating lookalike permutations &amp; resolving DNS for <strong class="mono">${esc(domain)}</strong>...</div>`;
  try {
    const res = await api("/api/recon/typosquat", { method: "POST", body: JSON.stringify({ domain }) });
    if (res.error) throw new Error(res.error);
    out.innerHTML = `
      <div class="meta-bar">Checked ${res.checked} lookalike permutations · <strong style="color:#fca5a5">${res.active_count} actively resolve in DNS</strong></div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Status</th><th>Lookalike Domain</th><th>Mutation</th><th>Resolved IPs</th><th>Actions</th></tr></thead>
          <tbody>
            ${res.results
              .map(
                (r) => `
              <tr>
                <td>${r.active ? `<span class="badge badge-critical">ACTIVE</span>` : `<span class="badge">Unregistered</span>`}</td>
                <td class="cell-mono">${esc(state.defang ? r.defanged : r.domain)}</td>
                <td><span class="badge">${esc(r.kind)}</span></td>
                <td class="mono">${r.ips.join(", ") || "—"}</td>
                <td>
                  ${r.active ? `<button class="btn btn-xs btn-accent" data-lookup="${esc(r.domain)}">Enrich</button>
                  <button class="btn btn-xs" data-save-wl='${esc(JSON.stringify({ item_type: "ioc", indicator: r.domain, title: `Active lookalike of ${res.target} (${r.kind})`, severity: "HIGH", tags: ["typosquat", res.target] }))}'>★</button>` : "—"}
                </td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>`;
  } catch (err) {
    out.innerHTML = `<div class="warning-box">${esc(err.message)}</div>`;
  }
}

async function runUsernameCheck(username) {
  const out = $("#usernameOutput");
  out.innerHTML = `<div class="empty-state">Checking <strong class="mono">${esc(username)}</strong> across 12 public platforms...</div>`;
  try {
    const res = await api("/api/recon/username", { method: "POST", body: JSON.stringify({ username }) });
    if (res.error) throw new Error(res.error);
    out.innerHTML = `
      <div class="meta-bar">Found <strong>${res.found_count}</strong> matching profiles out of ${res.total_checked} checked platforms</div>
      <div class="dork-grid">
        ${res.results
          .map(
            (r) => `
          <div class="dork-card">
            <div style="display:flex;justify-content:space-between;align-items:center">
              <strong>${esc(r.platform)}</strong>
              <span class="badge ${r.status === "found" ? "badge-ok" : r.status === "not_found" ? "" : "badge-medium"}">${esc(r.status.toUpperCase())}</span>
            </div>
            <a class="mono" style="font-size:11.5px;word-break:break-all" href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.url)}</a>
          </div>`
          )
          .join("")}
      </div>`;
  } catch (err) {
    out.innerHTML = `<div class="warning-box">${esc(err.message)}</div>`;
  }
}

// ---- 6. LOCAL STATIC FILE TRIAGE ----
async function handleFileTriage(file) {
  if (!file) return;
  if (file.size > 10 * 1024 * 1024) {
    toast("File too large (max 10 MB for static triage)", "error");
    return;
  }
  const out = $("#fileTriageOutput");
  out.innerHTML = `<div class="empty-state">Analyzing <strong class="mono">${esc(file.name)}</strong> (${(file.size / 1024).toFixed(1)} KB) locally...</div>`;
  const reader = new FileReader();
  reader.onload = async () => {
    const b64 = String(reader.result).split(",")[1] || "";
    try {
      const res = await api("/api/tools/file-triage", {
        method: "POST",
        body: JSON.stringify({ filename: file.name, content_b64: b64 }),
      });
      const findings = (res.suspicious_findings || [])
        .map((f) => `<div class="warning-box">⚠ ${esc(f)}</div>`)
        .join("");
      const hits = res.local_ioc_hits || [];
      const pivots = (res.pivot_links || [])
        .map((p) => `<a class="btn btn-xs" href="${esc(p.url)}" target="_blank" rel="noopener">${esc(p.name)} ↗</a>`)
        .join("");
      const emb = res.embedded_iocs || {};
      const embList = Object.entries(emb)
        .filter(([, arr]) => arr && arr.length)
        .map(([k, arr]) => `<div><strong class="muted">${esc(k.toUpperCase())} (${arr.length}):</strong> ${arr.slice(0, 10).map((v) => `<span class="chip" data-lookup="${esc(v)}">${esc(v)}</span>`).join(" ")}</div>`)
        .join("");

      out.innerHTML = `
        ${findings}
        ${hits.length ? `<div class="warning-box">🚨 MATCHED ${hits.length} LOCAL MALWARE IOC(S)!</div>` : ""}
        <div class="pivot-bar" style="margin-bottom:12px">
          ${pivots}
          <button class="btn btn-xs btn-accent" data-save-wl='${esc(JSON.stringify({ item_type: "ioc", indicator: res.hashes.sha256, title: `Triaged Artifact: ${res.filename} (${res.file_type})`, severity: res.suspicious_findings.length ? "HIGH" : "MEDIUM", tags: ["file-triage"] }))}'>★ Save Hash to Watchlist</button>
        </div>
        <div class="enrichment-grid">
          ${kvCard("File Summary", { filename: res.filename, type: res.file_type, size_bytes: res.size_bytes, shannon_entropy: `${res.entropy} / 8.0` })}
          ${kvCard("Cryptographic Hashes", res.hashes)}
          ${Object.keys(res.pdf_metadata || {}).length ? kvCard("PDF Metadata", res.pdf_metadata) : ""}
        </div>
        ${embList ? `<div class="panel" style="margin-top:12px"><h4>Embedded Indicators Found in Strings</h4>${embList}</div>` : ""}
        ${(res.sample_strings || []).length ? `<div style="margin-top:12px"><div class="muted" style="margin-bottom:4px">Sample Printable Strings (first 40)</div><pre class="code-output">${esc(res.sample_strings.join("\n"))}</pre></div>` : ""}`;
    } catch (err) {
      out.innerHTML = `<div class="warning-box">${esc(err.message)}</div>`;
    }
  };
  reader.readAsDataURL(file);
}

// ---- 7. DETECTION RULE GENERATOR ----
async function runDetectionRules(indicatorsOverride = null, titleOverride = null) {
  if (indicatorsOverride) {
    switchView("toolkit");
    $$("[data-tooltab]").forEach((b) => b.classList.toggle("active", b.dataset.tooltab === "rules"));
    $$(".toolview").forEach((tv) => tv.classList.toggle("active", tv.id === "toolview-rules"));
    $("#rulesIocInput").value = indicatorsOverride.join("\n");
    if (titleOverride) $("#ruleNameInput").value = titleOverride;
  }
  const raw = $("#rulesIocInput").value.trim();
  if (!raw) return toast("Provide indicators to generate rules", "error");
  const rule_name = $("#ruleNameInput").value.trim() || "SentinelOSINT_Hunt";
  const res = await api("/api/tools/detection-rules", {
    method: "POST",
    body: JSON.stringify({ indicators: raw, rule_name }),
  });
  modState.generatedRules = res;
  $("#rulesSummaryTitle").textContent = `Generated Rules (${res.summary})`;
  $("#rulesCodeOutput").textContent = res[modState.activeRuleFmt] || "";
  toast("Detection rules generated across 6 formats", "ok");
}

// ---- 8. MITRE ATT&CK & APTs ----
async function loadMitre() {
  const q = $("#mitreSearch").value.trim();
  const tactic = $("#mitreTacticFilter").value;
  const data = await api(`/api/mitre?${new URLSearchParams({ q, tactic })}`);
  const sel = $("#mitreTacticFilter");
  if (sel.options.length <= 1 && data.tactics) {
    data.tactics.forEach((t) => {
      const opt = document.createElement("option");
      opt.value = t;
      opt.textContent = t;
      sel.appendChild(opt);
    });
  }
  $("#mitreTechList").innerHTML = (data.techniques || [])
    .map(
      (t) => `
      <div class="mitre-card">
        <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
          <h4><span class="badge badge-cve">${esc(t.id)}</span> ${esc(t.name)}</h4>
          <span class="badge">${esc(t.tactic)}</span>
        </div>
        <div class="mitre-detail">${esc(t.desc)}</div>
        <div class="mitre-detail"><strong>Detection:</strong> ${esc(t.detection)}</div>
        <div class="mitre-detail"><strong>Mitigation:</strong> ${esc(t.mitigation)}</div>
      </div>`
    )
    .join("") || `<div class="empty-state">No matching MITRE techniques.</div>`;

  $("#mitreActorList").innerHTML = (data.actors || [])
    .map(
      (a) => `
      <div class="mitre-card">
        <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
          <h4>${esc(a.name)}</h4>
          <span class="badge badge-high">${esc(a.origin)}</span>
        </div>
        <div class="mitre-detail"><strong>Targets:</strong> ${esc(a.targets)} · <strong>Motivation:</strong> ${esc(a.motivation)}</div>
        <div class="mitre-detail">${esc(a.notes)}</div>
        <div class="tag-list" style="margin-top:6px">${a.techniques.map((tid) => `<span class="chip" data-mitre-jump="${esc(tid)}">${esc(tid)}</span>`).join("")}</div>
      </div>`
    )
    .join("") || `<div class="empty-state">No matching threat actor profiles.</div>`;
}

// ---- 9. ALERTS & WEBHOOKS ----
async function loadAlerts() {
  const [rData, hData] = await Promise.all([api("/api/alerts/rules"), api("/api/alerts/hits")]);
  const rList = $("#alertRulesList");
  if (!rData.rules.length) {
    rList.innerHTML = `<div class="empty-state">No alert rules yet. Add a vendor, brand, or domain keyword on the left.</div>`;
  } else {
    rList.innerHTML = rData.rules
      .map(
        (r) => `
        <div class="compact-item">
          <div>
            <div class="compact-title">
              <input type="checkbox" ${r.enabled ? "checked" : ""} data-toggle-rule="${r.id}" style="margin-right:6px" />
              <strong>${esc(r.name)}</strong> ${sevBadge(r.severity)}
            </div>
            <div class="compact-meta">Keyword: <code class="mono">${esc(r.keyword)}</code> · Scope: ${esc(r.scope)} · Webhook: ${r.notify_webhook ? "ON" : "OFF"}</div>
          </div>
          <button class="btn btn-xs btn-danger" data-del-rule="${r.id}">Delete</button>
        </div>`
      )
      .join("");
  }

  const hList = $("#alertHitsList");
  if (!hData.hits.length) {
    hList.innerHTML = `<div class="empty-state">No matched alerts yet. Add a rule and click Evaluate All Rules Now.</div>`;
  } else {
    hList.innerHTML = hData.hits
      .map(
        (h) => `
        <div class="compact-item" style="${h.acknowledged ? "opacity:0.55" : "border-left:3px solid var(--critical)"}">
          <div>
            <div class="compact-title">${sevBadge(h.severity)} <span class="badge">${esc(h.item_type.toUpperCase())}</span> <strong>${esc(h.title)}</strong></div>
            <div class="compact-meta">Rule: ${esc(h.rule_name)} · ${timeAgo(h.created_at)}</div>
          </div>
          <div class="row-actions">
            ${h.item_type !== "news" && h.item_type !== "exploit" ? `<button class="btn btn-xs btn-accent" data-lookup="${esc(h.item_ref)}">Investigate</button>` : `<a class="btn btn-xs" href="${esc(h.item_ref)}" target="_blank" rel="noopener">Open ↗</a>`}
            ${!h.acknowledged ? `<button class="btn btn-xs" data-ack-hit="${h.id}">Ack</button>` : `<span class="badge badge-ok">Acked</span>`}
          </div>
        </div>`
      )
      .join("");
  }
}

// ---- Wire v2 events ----
window.addEventListener("DOMContentLoaded", () => {
  // Brief dropdown
  $("#briefMenuBtn").addEventListener("click", (e) => {
    e.stopPropagation();
    $("#briefMenu").classList.toggle("hidden");
  });
  document.addEventListener("click", () => $("#briefMenu").classList.add("hidden"));

  // Subtabs for Lookup, Recon, Rule Format
  $$("[data-lookuptab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      $$("[data-lookuptab]").forEach((b) => b.classList.toggle("active", b === btn));
      $$(".lookupview").forEach((v) => v.classList.toggle("active", v.id === `lookupview-${btn.dataset.lookuptab}`));
    })
  );
  $$("[data-recontab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      $$("[data-recontab]").forEach((b) => b.classList.toggle("active", b === btn));
      $$(".reconview").forEach((v) => v.classList.toggle("active", v.id === `reconview-${btn.dataset.recontab}`));
    })
  );
  $$("[data-rulefmt]").forEach((btn) =>
    btn.addEventListener("click", () => {
      modState.activeRuleFmt = btn.dataset.rulefmt;
      $$("[data-rulefmt]").forEach((b) => b.classList.toggle("active", b === btn));
      if (modState.generatedRules) {
        $("#rulesCodeOutput").textContent = modState.generatedRules[modState.activeRuleFmt] || "";
      }
    })
  );

  // Filters
  let t2;
  const deb2 = (fn) => () => { clearTimeout(t2); t2 = setTimeout(fn, 220); };
  $("#ransomSearch").addEventListener("input", deb2(loadRansomware));
  $("#ransomGroupFilter").addEventListener("input", deb2(loadRansomware));
  $("#ransomCountryFilter").addEventListener("input", deb2(loadRansomware));
  $("#ransomSyncBtn").addEventListener("click", () => triggerSync("ransomware"));

  $("#exploitSearch").addEventListener("input", deb2(loadExploits));
  $("#exploitSourceFilter").addEventListener("change", loadExploits);
  $("#exploitSyncBtn").addEventListener("click", () => triggerSync("exploit"));

  $("#mitreSearch").addEventListener("input", deb2(loadMitre));
  $("#mitreTacticFilter").addEventListener("change", loadMitre);

  // Bulk triage
  $("#bulkSampleBtn").addEventListener("click", () => {
    $("#bulkTriageInput").value = "1.1.1.1\n8.8.8.8\nscanme.nmap.org\nCVE-2024-3094";
  });
  $("#runBulkTriageBtn").addEventListener("click", runBulkTriage);
  $("#bulkToRulesBtn").addEventListener("click", () => {
    const vals = $("#bulkTriageInput").value.split(/[\r\n,;]+/).map((s) => s.trim()).filter(Boolean);
    if (!vals.length) return toast("Paste indicators first", "error");
    runDetectionRules(vals, "Bulk_Triage_Hunt");
  });
  $("#bulkExportCsvBtn").addEventListener("click", () => {
    if (!modState.lastBulkItems.length) return toast("Run bulk triage first", "error");
    const hdr = "indicator,type,local_hits,flags,ports,org_or_dns,country\n";
    const rows = modState.lastBulkItems
      .map((r) => [r.indicator, r.type, r.local_hits, (r.flags || []).join(";"), (r.ports || []).join(";"), `"${(r.org_or_dns || "").replace(/"/g, '""')}"`, r.country].join(","))
      .join("\n");
    const blob = new Blob([hdr + rows], { type: "text/csv" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "sentinel-bulk-triage.csv";
    a.click();
  });

  // Recon forms
  $("#surfaceForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runSurfaceInspect($("#surfaceInput").value.trim());
  });
  $("#typoForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runTyposquatScan($("#typoInput").value.trim());
  });
  $("#usernameForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runUsernameCheck($("#usernameInput").value.trim());
  });

  // File dropzone
  const dz = $("#fileDropzone");
  const fi = $("#fileTriageInput");
  dz.addEventListener("click", () => fi.click());
  fi.addEventListener("change", () => { if (fi.files[0]) handleFileTriage(fi.files[0]); });
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    if (e.dataTransfer.files[0]) handleFileTriage(e.dataTransfer.files[0]);
  });

  // Detection rules triggers
  $("#generateRulesBtn").addEventListener("click", () => runDetectionRules());
  $("#rulesLoadSampleBtn").addEventListener("click", () => {
    $("#rulesIocInput").value = "185.220.101.42\ncdn-update.evil-example.net\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    runDetectionRules();
  });
  $("#copyActiveRuleBtn").addEventListener("click", () => copyText($("#rulesCodeOutput").textContent));
  $("#extractedToRulesBtn").addEventListener("click", () => {
    if (!state.lastExtracted) return toast("Extract IOCs first", "error");
    const vals = [...(state.lastExtracted.ips || []), ...(state.lastExtracted.domains || []), ...(state.lastExtracted.sha256 || []), ...(state.lastExtracted.md5 || [])];
    if (!vals.length) return toast("No rule-compatible IOCs extracted", "error");
    runDetectionRules(vals, "Extracted_IOCs_Hunt");
  });
  $("#iocToRulesBtn").addEventListener("click", async () => {
    const qs = new URLSearchParams({ q: $("#iocSearch").value.trim(), type: $("#iocTypeFilter").value, source: $("#iocSourceFilter").value, limit: "40" });
    const data = await api(`/api/iocs?${qs}`);
    const vals = (data.items || []).map((i) => i.value);
    if (!vals.length) return toast("No filtered IOCs to convert", "error");
    runDetectionRules(vals, "IOC_Feed_Hunt");
  });
  $("#watchlistToRulesBtn").addEventListener("click", async () => {
    const data = await api("/api/watchlist");
    const vals = (data.items || []).map((w) => w.indicator);
    if (!vals.length) return toast("Watchlist is empty", "error");
    runDetectionRules(vals, "Watchlist_Case_Hunt");
  });

  // Alerts & Webhooks
  $("#addAlertRuleForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/alerts/rules", {
        method: "POST",
        body: JSON.stringify({
          name: $("#alertRuleName").value.trim(),
          keyword: $("#alertRuleKeyword").value.trim(),
          scope: $("#alertRuleScope").value,
          severity: $("#alertRuleSeverity").value,
          notify_webhook: $("#alertRuleWebhook").checked,
        }),
      });
      $("#alertRuleName").value = "";
      $("#alertRuleKeyword").value = "";
      toast(`Rule added (${res.evaluation?.new_hits || 0} immediate matches)`, "ok");
      loadAlerts();
      loadDashboard();
    } catch (err) {
      toast(err.message, "error");
    }
  });
  $("#runAlertEvalBtn").addEventListener("click", async () => {
    const res = await api("/api/alerts/evaluate", { method: "POST", body: JSON.stringify({ notify: true }) });
    toast(`Evaluated ${res.rules_checked} rules: ${res.new_hits} new hits`, "ok");
    loadAlerts();
    loadDashboard();
  });
  $("#ackAllAlertsBtn").addEventListener("click", async () => {
    await api("/api/alerts/ack", { method: "POST", body: JSON.stringify({}) });
    toast("All alerts acknowledged");
    loadAlerts();
    loadDashboard();
  });
  $("#testWebhookBtn").addEventListener("click", async () => {
    try {
      const res = await api("/api/alerts/test-webhook", { method: "POST", body: JSON.stringify({}) });
      toast(res.message, "ok");
    } catch (err) {
      toast(`Webhook failed: ${err.message}`, "error");
    }
  });

  // Delegated clicks for new modules
  document.addEventListener("click", async (e) => {
    const mj = e.target.closest("[data-mitre-jump]");
    if (mj) {
      $("#mitreSearch").value = mj.dataset.mitreJump;
      loadMitre();
      return;
    }
    const dr = e.target.closest("[data-del-rule]");
    if (dr) {
      await api(`/api/alerts/rules/${dr.dataset.delRule}`, { method: "DELETE" });
      toast("Alert rule deleted");
      loadAlerts();
      loadDashboard();
      return;
    }
    const ah = e.target.closest("[data-ack-hit]");
    if (ah) {
      await api("/api/alerts/ack", { method: "POST", body: JSON.stringify({ id: Number(ah.dataset.ackHit) }) });
      loadAlerts();
      loadDashboard();
      return;
    }
  });
  document.addEventListener("change", async (e) => {
    const tr = e.target.closest("[data-toggle-rule]");
    if (tr) {
      await api(`/api/alerts/rules/${tr.dataset.toggleRule}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: tr.checked }),
      });
      toast(`Alert rule ${tr.checked ? "enabled" : "disabled"}`);
    }
  });
});
