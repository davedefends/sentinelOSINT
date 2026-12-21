/* SentinelOSINT — Threat Intelligence & OSINT Workbench Frontend */

const state = {
  view: "overview",
  defang: true,
  feeds: [],
  dashboard: null,
  lastExtracted: null,
  syncPoller: null,
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function defangValue(val) {
  if (!val) return "";
  let s = String(val).trim();
  s = s.replace(/^https:\/\//i, "hxxps://")
       .replace(/^http:\/\//i, "hxxp://")
       .replace(/^ftp:\/\//i, "fxp://")
       .replace(/@/g, "[@]");
  if (s.includes("://")) {
    const idx = s.indexOf("://");
    const scheme = s.slice(0, idx);
    const rest = s.slice(idx + 3);
    const slash = rest.indexOf("/");
    if (slash === -1) return `${scheme}://${rest.replace(/\./g, "[.]")}`;
    return `${scheme}://${rest.slice(0, slash).replace(/\./g, "[.]")}${rest.slice(slash)}`;
  }
  return s.replace(/\./g, "[.]");
}

function displayIoc(val, type) {
  if (!state.defang) return val;
  if (["sha256", "md5", "sha1", "cve"].includes(type)) return val;
  return defangValue(val);
}

function timeAgo(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso.slice(0, 10);
  const diff = Math.floor((Date.now() - d.getTime()) / 1000);
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
  if (diff < 86400 * 14) return `${Math.floor(diff / 86400)}d ago`;
  return iso.slice(0, 10);
}

function toast(msg, kind = "info") {
  const el = document.createElement("div");
  el.className = `toast ${kind}`;
  el.textContent = msg;
  $("#toastContainer").appendChild(el);
  setTimeout(() => el.remove(), 3800);
}

async function copyText(text, label = "Copied to clipboard") {
  try {
    await navigator.clipboard.writeText(text);
    toast(label, "ok");
  } catch {
    toast("Clipboard copy unavailable", "error");
  }
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function sevBadge(sev) {
  const s = String(sev || "UNKNOWN").toUpperCase();
  const cls =
    s === "CRITICAL" ? "badge-critical" :
    s === "HIGH" ? "badge-high" :
    s === "MEDIUM" ? "badge-medium" :
    s === "LOW" ? "badge-low" : "";
  return `<span class="badge ${cls}">${esc(s)}</span>`;
}

function tlpBadge(tlp) {
  const t = String(tlp || "TLP:GREEN").toUpperCase();
  const cls =
    t.includes("RED") ? "badge-red" :
    t.includes("AMBER") ? "badge-amber" :
    t.includes("GREEN") ? "badge-green" : "badge-clear";
  return `<span class="badge ${cls}">${esc(t)}</span>`;
}

// Navigation
function switchView(viewName) {
  state.view = viewName;
  $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === viewName));
  $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${viewName}`));
  $("#sidebar").classList.remove("open");

  if (viewName === "overview") loadDashboard();
  else if (viewName === "news") loadNews();
  else if (viewName === "iocs") loadIocs();
  else if (viewName === "vulns") { loadKevs(); loadCves(); if (typeof loadExploits === "function") loadExploits(); }
  else if (viewName === "ransomware") { if (typeof loadRansomware === "function") loadRansomware(); }
  else if (viewName === "lookup") loadLookupHistory();
  else if (viewName === "toolkit") { if (typeof loadMitre === "function") loadMitre(); }
  else if (viewName === "watchlist") loadWatchlist();
  else if (viewName === "alerts") { if (typeof loadAlerts === "function") loadAlerts(); }
  else if (viewName === "settings") loadSettingsAndFeeds();
}

function updateSyncIndicator(sync) {
  if (!sync) return;
  const dot = $("#syncDot");
  const txt = $("#syncStatusText");
  const sub = $("#lastSyncTime");
  if (sync.running) {
    dot.className = "status-dot syncing";
    txt.textContent = "Syncing feeds...";
    $("#syncAllBtn").disabled = true;
  } else {
    dot.className = "status-dot";
    txt.textContent = "Feeds Online";
    $("#syncAllBtn").disabled = false;
  }
  if (sync.last_run) {
    sub.textContent = `Last sync: ${timeAgo(sync.last_run)}`;
  }
}

function renderBarChart(container, title, rows, colorFn) {
  if (!rows || !rows.length) {
    container.innerHTML = `<h4>${esc(title)}</h4><div class="muted">No data yet — click Sync Feeds.</div>`;
    return;
  }
  const max = Math.max(...rows.map((r) => r.count), 1);
  container.innerHTML =
    `<h4>${esc(title)}</h4>` +
    rows
      .slice(0, 7)
      .map((r) => {
        const pct = Math.max(4, Math.round((r.count / max) * 100));
        const col = colorFn ? colorFn(r.label) : "var(--accent)";
        return `
          <div class="bar-row">
            <div class="bar-meta">
              <span class="bar-label" title="${esc(r.label)}">${esc(r.label)}</span>
              <span class="bar-count">${r.count}</span>
            </div>
            <div class="bar-track"><div class="bar-fill" style="width:${pct}%;background:${col}"></div></div>
          </div>`;
      })
      .join("");
}

// 1. OVERVIEW
async function loadDashboard() {
  try {
    const data = await api("/api/dashboard");
    state.dashboard = data;
    state.feeds = data.feeds || [];
    const c = data.counts;

    $("#kpiNews").textContent = c.news.toLocaleString();
    $("#kpiIocs").textContent = c.iocs.toLocaleString();
    $("#kpiKevs").textContent = c.kevs.toLocaleString();
    $("#kpiKevRansom").textContent = `${c.kev_ransomware} linked to ransomware`;
    $("#kpiCves").textContent = `${c.cves} / ${c.exploits || 0}`;
    $("#kpiCveCrit").textContent = `${c.cve_critical} Critical CVEs · ${c.exploits || 0} PoCs`;
    if ($("#kpiRansom")) $("#kpiRansom").textContent = (c.ransomware || 0).toLocaleString();
    $("#kpiWatchlist").textContent = `${c.watchlist} / ${c.alerts_unacked || 0}`;
    $("#kpiFeedsHealth").textContent = `${c.feeds_ok}/${c.feeds_enabled} feeds healthy`;

    $("#badgeNews").textContent = c.news;
    $("#badgeIocs").textContent = c.iocs;
    $("#badgeVulns").textContent = c.kevs + c.cves + (c.exploits || 0);
    if ($("#badgeRansom")) $("#badgeRansom").textContent = c.ransomware || 0;
    $("#badgeWatchlist").textContent = c.watchlist;
    if ($("#badgeAlerts")) $("#badgeAlerts").textContent = c.alerts_unacked || 0;
    $("#badgeFeeds").textContent = `${c.feeds_ok}/${c.feeds_enabled}`;

    updateSyncIndicator(data.sync);
    populateNewsSourceFilter(state.feeds);

    const sevColor = (lbl) => {
      const s = String(lbl).toUpperCase();
      if (s === "CRITICAL") return "var(--critical)";
      if (s === "HIGH") return "var(--high)";
      if (s === "MEDIUM") return "var(--medium)";
      if (s === "LOW") return "var(--low)";
      return "#64748b";
    };

    renderBarChart($("#chartIocTypes"), "IOCs by Type", data.breakdowns.ioc_by_type);
    renderBarChart($("#chartTopMalware"), "Top Threat / Malware Types", data.breakdowns.top_malware, () => "#f97316");
    if ($("#chartRansomGroups")) renderBarChart($("#chartRansomGroups"), "Top Ransomware Groups", data.breakdowns.top_ransom_groups, () => "#ef4444");
    renderBarChart($("#chartCveSeverity"), "CVEs by Severity", data.breakdowns.cve_by_severity, sevColor);
    if ($("#chartNewsSources")) renderBarChart($("#chartNewsSources"), "News Volume by Source", data.breakdowns.news_by_source, () => "#38bdf8");

    // Recent news
    const newsEl = $("#overviewNewsList");
    if (!data.recent_news.length) {
      newsEl.innerHTML = `<div class="empty-state">Waiting for initial feed sync...</div>`;
    } else {
      newsEl.innerHTML = data.recent_news
        .map(
          (n) => `
          <div class="compact-item">
            <div>
              <a class="compact-title" href="${esc(n.link)}" target="_blank" rel="noopener">${esc(n.title)}</a>
              <div class="compact-meta">${esc(n.source_name)} · ${timeAgo(n.published)} ${n.cves.map((cv) => `<span class="badge badge-cve" data-lookup="${esc(cv)}">${esc(cv)}</span>`).join(" ")}</div>
            </div>
          </div>`
        )
        .join("");
    }

    // Recent KEVs
    const kevEl = $("#overviewKevList");
    if (!data.recent_kevs.length) {
      kevEl.innerHTML = `<div class="empty-state">Waiting for CISA KEV sync...</div>`;
    } else {
      kevEl.innerHTML = data.recent_kevs
        .map(
          (k) => `
          <div class="compact-item">
            <div>
              <div class="compact-title">
                <span class="badge badge-cve" data-lookup="${esc(k.cve_id)}">${esc(k.cve_id)}</span>
                ${esc(k.vendor)} ${esc(k.product)}
              </div>
              <div class="compact-meta">${esc(k.vulnerability_name)} · Added ${esc(k.date_added)}</div>
            </div>
            ${k.ransomware_use === "Known" ? `<span class="badge badge-critical">Ransomware</span>` : ""}
          </div>`
        )
        .join("");
    }

    // Recent Ransomware & Exploits on Overview
    const rList = $("#overviewRansomList");
    if (rList) {
      const rItems = data.recent_ransomware || [];
      rList.innerHTML = rItems.length
        ? rItems
            .map(
              (r) => `
            <div class="compact-item">
              <div>
                <div class="compact-title"><span class="badge badge-critical">${esc(r.group_name)}</span> ${esc(r.victim_name)}</div>
                <div class="compact-meta">${esc(r.sector || "Unknown sector")} · ${esc(r.country || "N/A")} · ${timeAgo(r.published || r.discovered)}</div>
              </div>
            </div>`
            )
            .join("")
        : `<div class="empty-state">Waiting for Ransomware.live sync...</div>`;
    }
    const eList = $("#overviewExploitList");
    if (eList) {
      const eItems = data.recent_exploits || [];
      eList.innerHTML = eItems.length
        ? eItems
            .map(
              (e) => `
            <div class="compact-item">
              <div>
                <a class="compact-title" href="${esc(e.url)}" target="_blank" rel="noopener">${esc(e.title)}</a>
                <div class="compact-meta">
                  <span class="badge">${esc(e.source)}</span>
                  ${e.cve_id ? `<span class="badge badge-cve" data-lookup="${esc(e.cve_id)}">${esc(e.cve_id)}</span>` : ""}
                  ${e.stars ? `★ ${e.stars}` : ""} · ${timeAgo(e.published)}
                </div>
              </div>
            </div>`
            )
            .join("")
        : `<div class="empty-state">Waiting for Exploit-DB / GitHub PoCs...</div>`;
    }

    // Recent IOCs table
    const iocTbody = $("#overviewIocTable");
    if (!data.recent_iocs.length) {
      iocTbody.innerHTML = `<tr><td colspan="7" class="empty-state">Waiting for abuse.ch IOC feeds...</td></tr>`;
    } else {
      iocTbody.innerHTML = data.recent_iocs
        .map((it) => renderIocRow(it, true))
        .join("");
    }
  } catch (err) {
    toast(`Dashboard load failed: ${err.message}`, "error");
  }
}

function populateNewsSourceFilter(feeds) {
  const sel = $("#newsSourceFilter");
  if (!sel) return;
  const current = sel.value;
  const newsFeeds = feeds.filter((f) => f.kind === "news");
  sel.innerHTML =
    `<option value="">All Sources</option>` +
    newsFeeds.map((f) => `<option value="${esc(f.id)}">${esc(f.name)}</option>`).join("");
  sel.value = current;
}

// 2. SECURITY NEWS
async function loadNews() {
  const q = $("#newsSearch").value.trim();
  const source = $("#newsSourceFilter").value;
  const tag = $("#newsTagFilter").value;
  const bookmarked = $("#newsBookmarkedOnly").checked;
  const qs = new URLSearchParams({ q, source, tag, bookmarked: String(bookmarked), limit: "90" });
  const data = await api(`/api/news?${qs}`);
  $("#newsMetaBar").textContent = `Showing ${data.items.length} of ${data.total} security news items`;
  const grid = $("#newsGrid");
  if (!data.items.length) {
    grid.innerHTML = `<div class="empty-state">No news articles matched your filters.</div>`;
    return;
  }
  grid.innerHTML = data.items
    .map(
      (n) => `
      <article class="news-card">
        <div class="news-top">
          <span class="news-source">${esc(n.source_name)}</span>
          <span>${timeAgo(n.published)}</span>
        </div>
        <a class="news-title" href="${esc(n.link)}" target="_blank" rel="noopener">${esc(n.title)}</a>
        <div class="news-summary">${esc(n.summary)}</div>
        <div class="tag-list">
          ${n.cves.map((cv) => `<span class="badge badge-cve" data-lookup="${esc(cv)}">${esc(cv)}</span>`).join("")}
          ${n.tags.map((t) => `<span class="badge">${esc(t)}</span>`).join("")}
        </div>
        <div class="news-footer">
          <button class="btn btn-xs ${n.bookmarked ? "btn-accent" : ""}" data-bookmark="${esc(n.id)}">
            ${n.bookmarked ? "★ Bookmarked" : "☆ Bookmark"}
          </button>
          <div class="row-actions">
            <button class="btn btn-xs" data-save-wl='${esc(JSON.stringify({ item_type: "news", indicator: n.link, title: n.title, tags: n.tags }))}'>+ Watchlist</button>
            <a class="btn btn-xs" href="${esc(n.link)}" target="_blank" rel="noopener">Read ↗</a>
          </div>
        </div>
      </article>`
    )
    .join("");
}

// 3. IOC FEED
function renderIocRow(it, compact = false) {
  const shown = displayIoc(it.value, it.ioc_type);
  const typeCls = `badge-${it.ioc_type}`;
  const actions = `
    <div class="row-actions">
      <button class="btn btn-xs btn-accent" data-lookup="${esc(it.value)}">Enrich</button>
      <button class="btn btn-xs" data-copy="${esc(shown)}" title="Copy indicator">Copy</button>
      <button class="btn btn-xs" data-save-wl='${esc(JSON.stringify({ item_type: "ioc", indicator: it.value, title: `${it.ioc_type.toUpperCase()} — ${it.malware || it.source}`, severity: it.confidence >= 85 ? "HIGH" : "MEDIUM", tags: it.tags }))}' title="Save to Watchlist">★</button>
    </div>`;

  if (compact) {
    return `
      <tr>
        <td><span class="badge ${typeCls}">${esc(it.ioc_type.toUpperCase())}</span></td>
        <td class="cell-mono">${esc(shown)}</td>
        <td>${esc(it.malware || it.threat_type || "—")}</td>
        <td>${esc(it.source)}</td>
        <td class="mono">${it.confidence}%</td>
        <td class="muted">${timeAgo(it.first_seen)}</td>
        <td>${actions}</td>
      </tr>`;
  }
  return `
    <tr>
      <td><span class="badge ${typeCls}">${esc(it.ioc_type.toUpperCase())}</span></td>
      <td class="cell-mono">${esc(shown)}</td>
      <td>${esc(it.malware || "—")}</td>
      <td class="muted">${esc(it.threat_type || "—")}</td>
      <td>${esc(it.source)}</td>
      <td class="mono">${it.confidence}%</td>
      <td><div class="tag-list">${(it.tags || []).slice(0, 4).map((t) => `<span class="badge">${esc(t)}</span>`).join("")}</div></td>
      <td class="muted">${timeAgo(it.first_seen)}</td>
      <td>${actions}</td>
    </tr>`;
}

async function loadIocs() {
  const q = $("#iocSearch").value.trim();
  const type = $("#iocTypeFilter").value;
  const source = $("#iocSourceFilter").value;
  const qs = new URLSearchParams({ q, type, source, limit: "150" });
  const data = await api(`/api/iocs?${qs}`);
  $("#iocMetaBar").textContent = `Showing ${data.items.length} of ${data.total} indicators · Display mode: ${state.defang ? "DEFANGED (safe)" : "LIVE"}`;
  const tbody = $("#iocTableBody");
  if (!data.items.length) {
    tbody.innerHTML = `<tr><td colspan="9" class="empty-state">No IOCs matched your filters.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.items.map((it) => renderIocRow(it, false)).join("");
}

// 4. VULNERABILITIES (KEV & CVE)
async function loadKevs() {
  const q = $("#kevSearch").value.trim();
  const ransomware = $("#kevRansomOnly").checked;
  const qs = new URLSearchParams({ q, ransomware: String(ransomware), limit: "100" });
  const data = await api(`/api/kevs?${qs}`);
  $("#kevMetaBar").textContent = `Showing ${data.items.length} of ${data.total} CISA Known Exploited Vulnerabilities`;
  const tbody = $("#kevTableBody");
  if (!data.items.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-state">No KEV records found.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.items
    .map(
      (k) => `
      <tr>
        <td>
          <span class="badge badge-cve" data-lookup="${esc(k.cve_id)}">${esc(k.cve_id)}</span>
          ${k.has_exploit ? `<span class="badge badge-poc">PoC</span>` : ""}
        </td>
        <td><strong>${esc(k.vendor)}</strong><div class="muted">${esc(k.product)}</div></td>
        <td class="cell-desc"><strong>${esc(k.vulnerability_name)}</strong><div>${esc(k.short_description)}</div></td>
        <td>${k.ransomware_use === "Known" ? `<span class="badge badge-critical">KNOWN</span>` : `<span class="badge">Unknown</span>`}</td>
        <td class="mono">${esc(k.date_added)}</td>
        <td class="mono">${esc(k.due_date)}</td>
        <td>
          <div class="row-actions">
            <button class="btn btn-xs btn-accent" data-lookup="${esc(k.cve_id)}">Inspect</button>
            <button class="btn btn-xs" data-save-wl='${esc(JSON.stringify({ item_type: "cve", indicator: k.cve_id, title: `${k.vendor} ${k.product}: ${k.vulnerability_name}`, severity: "CRITICAL", tags: ["cisa-kev"] }))}'>★</button>
          </div>
        </td>
      </tr>`
    )
    .join("");
}

async function loadCves() {
  const q = $("#cveSearch").value.trim();
  const severity = $("#cveSeverityFilter").value;
  const qs = new URLSearchParams({ q, severity, limit: "100" });
  const data = await api(`/api/cves?${qs}`);
  $("#cveMetaBar").textContent = `Showing ${data.items.length} of ${data.total} tracked CVEs`;
  const tbody = $("#cveTableBody");
  if (!data.items.length) {
    tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No CVEs loaded yet.</td></tr>`;
    return;
  }
  tbody.innerHTML = data.items
    .map((c) => {
      const epssStr =
        c.epss_score != null ? `${(c.epss_score * 100).toFixed(2)}% (P${Math.round((c.epss_percentile || 0) * 100)})` : "—";
      return `
      <tr>
        <td>
          <span class="badge badge-cve" data-lookup="${esc(c.cve_id)}">${esc(c.cve_id)}</span>
          ${c.in_kev ? `<span class="badge badge-critical">KEV</span>` : ""}
          ${c.has_exploit ? `<span class="badge badge-poc">PoC</span>` : ""}
        </td>
        <td>${sevBadge(c.severity)} <span class="mono">${c.cvss_score ? c.cvss_score.toFixed(1) : "—"}</span></td>
        <td class="mono">${esc(epssStr)}</td>
        <td class="cell-desc">${esc(c.description || "No description")}</td>
        <td class="muted">${timeAgo(c.published)}</td>
        <td>
          <div class="row-actions">
            <button class="btn btn-xs btn-accent" data-lookup="${esc(c.cve_id)}">Inspect</button>
            <button class="btn btn-xs" data-save-wl='${esc(JSON.stringify({ item_type: "cve", indicator: c.cve_id, title: c.description.slice(0, 100), severity: c.severity || "MEDIUM", tags: ["cve"] }))}'>★</button>
          </div>
        </td>
      </tr>`;
    })
    .join("");
}

// 5. OSINT LOOKUP LAB
async function runLookup(indicator) {
  if (!indicator) return;
  switchView("lookup");
  $("#lookupInput").value = indicator;
  const out = $("#lookupResultArea");
  out.innerHTML = `<div class="panel"><div class="empty-state">Running parallel OSINT queries for <strong class="mono">${esc(indicator)}</strong>...</div></div>`;
  try {
    const res = await api("/api/lookup", {
      method: "POST",
      body: JSON.stringify({ indicator }),
    });
    renderLookupResult(res);
    loadLookupHistory();
  } catch (err) {
    out.innerHTML = `<div class="panel"><div class="warning-box">Lookup error: ${esc(err.message)}</div></div>`;
  }
}

function kvCard(title, obj) {
  if (!obj) return "";
  if (obj.error) {
    return `<div class="enrichment-card"><h4>${esc(title)}</h4><div class="muted">${esc(obj.error)}</div></div>`;
  }
  const rows = Object.entries(obj)
    .filter(([, v]) => v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && !v.length))
    .map(([k, v]) => {
      const val = Array.isArray(v)
        ? v.slice(0, 15).join(", ")
        : typeof v === "object"
        ? JSON.stringify(v)
        : String(v);
      return `<div class="kv-row"><span class="kv-k">${esc(k)}</span><span class="kv-v">${esc(val)}</span></div>`;
    })
    .join("");
  return `<div class="enrichment-card"><h4>${esc(title)}</h4><div class="kv-list">${rows || '<span class="muted">No records</span>'}</div></div>`;
}

function renderLookupResult(res) {
  const out = $("#lookupResultArea");
  const hits = res.local_ioc_matches || [];
  const pivots = (res.pivot_links || [])
    .map((p) => `<a class="btn btn-xs" href="${esc(p.url)}" target="_blank" rel="noopener">${esc(p.name)} ↗</a>`)
    .join("");

  const cards = [];
  if (hits.length) {
    cards.push(`
      <div class="enrichment-card" style="border-color: rgba(239,68,68,0.5)">
        <h4 style="color:#fca5a5">⚠ Local Threat Intel Hits (${hits.length})</h4>
        <div class="kv-list">
          ${hits
            .map(
              (h) =>
                `<div class="kv-row"><span class="kv-k">${esc(h.source)}</span><span class="kv-v">${esc(h.malware || h.threat_type)} (${h.confidence}%)</span></div>`
            )
            .join("")}
        </div>
      </div>`);
  }

  if (res.type === "ip") {
    if (res.special_lists && (res.special_lists.tor_exit || res.special_lists.spamhaus_drop)) {
      cards.push(kvCard("⚠ Special Blocklist Flags", {
        tor_exit_node: res.special_lists.tor_exit ? "YES — Known Tor Exit" : "No",
        spamhaus_drop: res.special_lists.spamhaus_drop || "None",
      }));
    }
    cards.push(kvCard("Shodan InternetDB (Open Ports & Vulns)", res.shodan_internetdb));
    cards.push(kvCard("GreyNoise Community", res.greynoise));
    cards.push(kvCard("Geolocation & ASN", res.geolocation));
    cards.push(kvCard("RDAP Registry", res.rdap));
    if (res.ptr) cards.push(kvCard("Reverse DNS (PTR)", { ptr: res.ptr, ...res.ip_info }));
    if (res.censys) cards.push(kvCard("Censys", res.censys));
    if (res.abuseipdb) cards.push(kvCard("AbuseIPDB", res.abuseipdb));
    if (res.virustotal) cards.push(kvCard("VirusTotal", res.virustotal));
  } else if (res.type === "domain") {
    cards.push(kvCard("DNS & Email Auth (DoH)", res.dns));
    cards.push(kvCard("RDAP Registration", res.rdap));
    if (res.urlscan) {
      if (res.urlscan.error) {
        cards.push(kvCard("URLScan.io Telemetry", res.urlscan));
      } else {
        const scans = res.urlscan.recent_scans || [];
        cards.push(`
          <div class="enrichment-card">
            <h4>URLScan.io (${res.urlscan.total_scans || 0} historical scans)</h4>
            <div class="kv-list">
              ${scans.map((s) => `<div class="kv-row"><span class="kv-k">${esc(s.ip || s.country || "scan")}</span><span class="kv-v"><a href="${esc(s.result)}" target="_blank" rel="noopener">${esc((s.url || "").slice(0, 38))} ↗</a></span></div>`).join("") || '<span class="muted">No scans indexed</span>'}
            </div>
          </div>`);
      }
    }
    if (res.crtsh) {
      if (res.crtsh.error) {
        cards.push(kvCard("Certificate Transparency (crt.sh)", res.crtsh));
      } else {
        cards.push(`
          <div class="enrichment-card">
            <h4>Certificate Transparency (${res.crtsh.total_found || 0} subdomains)</h4>
            <div class="tag-list">${(res.crtsh.subdomains || []).slice(0, 24).map((s) => `<span class="chip" data-lookup="${esc(s)}">${esc(s)}</span>`).join("") || '<span class="muted">None found</span>'}</div>
          </div>`);
      }
    }
    if (res.virustotal) cards.push(kvCard("VirusTotal", res.virustotal));
  } else if (res.type === "cve") {
    if (res.cisa_kev) cards.push(kvCard("⚠ CISA KEV (Actively Exploited)", res.cisa_kev));
    if (res.exploits && res.exploits.length) {
      cards.push(`
        <div class="enrichment-card" style="border-color:rgba(239,68,68,0.45)">
          <h4 style="color:#fca5a5">Public Exploits &amp; PoCs (${res.exploits.length})</h4>
          <div class="kv-list">
            ${res.exploits.map((e) => `<div class="kv-row"><span class="kv-k">${esc(e.source)}</span><span class="kv-v"><a href="${esc(e.url)}" target="_blank" rel="noopener">${esc(e.title.slice(0, 42))} ↗</a></span></div>`).join("")}
          </div>
        </div>`);
    }
    cards.push(kvCard("NVD Vulnerability Details", res.nvd));
    cards.push(kvCard("FIRST EPSS Exploitation Probability", res.epss));
  } else if (res.type === "url") {
    cards.push(kvCard("Parsed URL", res.parsed));
    if (res.host_enrichment) {
      cards.push(kvCard("Host DNS / Geo", res.host_enrichment.dns || res.host_enrichment.geolocation));
      if (res.host_enrichment.shodan_internetdb) cards.push(kvCard("Host Shodan InternetDB", res.host_enrichment.shodan_internetdb));
    }
  } else if (res.type === "email") {
    cards.push(kvCard("Email Metadata", { domain: res.domain, gravatar_md5: res.gravatar_md5 }));
    if (res.hibp) cards.push(kvCard("Have I Been Pwned", res.hibp));
    cards.push(kvCard("Domain DNS / MX / DMARC", res.domain_dns));
  } else {
    cards.push(kvCard("Hash / Indicator Details", res.virustotal || { note: res.note || "Use external pivot links below." }));
  }

  const graphHtml = typeof renderRelationshipGraph === "function" ? renderRelationshipGraph(res.graph) : "";

  out.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <div>
          <span class="badge badge-${esc(res.type)}">${esc((res.type || "unknown").toUpperCase())}</span>
          <strong class="mono" style="margin-left:8px;font-size:15px">${esc(state.defang ? res.defanged : res.indicator)}</strong>
          ${hits.length ? `<span class="badge badge-critical" style="margin-left:8px">KNOWN MALICIOUS (${hits.length})</span>` : ""}
          ${res.special_lists?.tor_exit ? `<span class="badge badge-high" style="margin-left:6px">TOR EXIT</span>` : ""}
          ${res.special_lists?.spamhaus_drop ? `<span class="badge badge-critical" style="margin-left:6px">SPAMHAUS DROP</span>` : ""}
        </div>
        <div class="row-actions">
          <button class="btn btn-xs" data-copy="${esc(res.defanged)}">Copy Defanged</button>
          <button class="btn btn-xs btn-accent" data-save-wl='${esc(JSON.stringify({ item_type: res.type === "cve" ? "cve" : "ioc", indicator: res.indicator, title: `OSINT Enrichment: ${res.indicator}`, severity: hits.length ? "HIGH" : "MEDIUM" }))}'>★ Save to Watchlist</button>
        </div>
      </div>
      <div class="muted">External OSINT Pivots:</div>
      <div class="pivot-bar">${pivots}</div>
      ${graphHtml}
      <div class="enrichment-grid">${cards.join("")}</div>
    </div>`;
}

async function loadLookupHistory() {
  const data = await api("/api/lookup/history");
  const list = $("#lookupHistoryList");
  if (!data.items.length) {
    list.innerHTML = `<div class="muted">No lookups yet.</div>`;
    return;
  }
  list.innerHTML = data.items
    .map(
      (h) => `
      <div class="compact-item" style="cursor:pointer" data-lookup="${esc(h.indicator)}">
        <div>
          <div class="compact-title mono">${esc(displayIoc(h.indicator, h.indicator_type))}</div>
          <div class="compact-meta">${esc(h.summary)} · ${timeAgo(h.created_at)}</div>
        </div>
      </div>`
    )
    .join("");
}

// 6. ANALYST TOOLKIT
async function runExtractor() {
  const text = $("#extractorInput").value;
  if (!text.trim()) return toast("Paste text to extract IOCs", "error");
  const data = await api("/api/tools/extract", {
    method: "POST",
    body: JSON.stringify({ text }),
  });
  state.lastExtracted = data;
  const groups = [
    ["ips", "IP Addresses"],
    ["domains", "Domains"],
    ["urls", "URLs"],
    ["emails", "Emails"],
    ["sha256", "SHA-256 Hashes"],
    ["sha1", "SHA-1 Hashes"],
    ["md5", "MD5 Hashes"],
    ["cves", "CVE IDs"],
    ["mitre", "MITRE ATT&CK Techniques"],
  ];
  const html = groups
    .filter(([k]) => (data[k] || []).length > 0)
    .map(
      ([k, label]) => `
      <div style="margin-bottom:12px">
        <div class="muted" style="margin-bottom:5px"><strong>${label}</strong> (${data[k].length})</div>
        <div class="tag-list">
          ${data[k]
            .map(
              (v) =>
                `<span class="chip" data-lookup="${esc(v)}" title="Click to enrich">${esc(
                  state.defang && ["ips", "domains", "urls", "emails"].includes(k) ? defangValue(v) : v
                )}</span>`
            )
            .join("")}
        </div>
      </div>`
    )
    .join("");
  $("#extractorOutput").innerHTML = html || `<div class="empty-state">No indicators found in text.</div>`;
}

async function runDecoderOp(op) {
  const inp = $("#decoderInput").value;
  const out = $("#decoderOutput");
  try {
    if (op === "b64enc") out.textContent = btoa(unescape(encodeURIComponent(inp)));
    else if (op === "b64dec") out.textContent = decodeURIComponent(escape(atob(inp.trim())));
    else if (op === "urlenc") out.textContent = encodeURIComponent(inp);
    else if (op === "urldec") out.textContent = decodeURIComponent(inp);
    else if (op === "hexenc") {
      out.textContent = Array.from(new TextEncoder().encode(inp))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(" ");
    } else if (op === "hexdec") {
      const clean = inp.replace(/[^0-9a-fA-F]/g, "");
      const bytes = new Uint8Array(clean.match(/.{1,2}/g).map((h) => parseInt(h, 16)));
      out.textContent = new TextDecoder().decode(bytes);
    } else if (op === "rot13") {
      out.textContent = inp.replace(/[a-zA-Z]/g, (c) =>
        String.fromCharCode((c <= "Z" ? 90 : 122) >= (c = c.charCodeAt(0) + 13) ? c : c - 26)
      );
    } else if (op === "jwt") {
      const parts = inp.trim().split(".");
      if (parts.length < 2) throw new Error("Invalid JWT format (expected header.payload.sig)");
      const dec = (p) => JSON.parse(atob(p.replace(/-/g, "+").replace(/_/g, "/")));
      const header = dec(parts[0]);
      const payload = dec(parts[1]);
      let status = "No exp claim";
      if (payload.exp) {
        const expDate = new Date(payload.exp * 1000);
        status = expDate > new Date() ? `Valid until ${expDate.toISOString()}` : `EXPIRED at ${expDate.toISOString()}`;
      }
      out.textContent = `Status: ${status}\n\nHEADER:\n${JSON.stringify(header, null, 2)}\n\nPAYLOAD:\n${JSON.stringify(payload, null, 2)}`;
    } else if (op === "epoch") {
      const trimmed = inp.trim();
      if (/^\d{10,13}$/.test(trimmed)) {
        const ms = trimmed.length === 10 ? Number(trimmed) * 1000 : Number(trimmed);
        const d = new Date(ms);
        out.textContent = `UTC:   ${d.toISOString()}\nLocal: ${d.toString()}`;
      } else {
        const d = trimmed ? new Date(trimmed) : new Date();
        if (isNaN(d.getTime())) throw new Error("Unrecognized date or epoch");
        out.textContent = `Unix (s):  ${Math.floor(d.getTime() / 1000)}\nUnix (ms): ${d.getTime()}\nUTC:       ${d.toISOString()}`;
      }
    } else if (op === "hash") {
      const buf = new TextEncoder().encode(inp);
      const toHex = (ab) => Array.from(new Uint8Array(ab)).map((b) => b.toString(16).padStart(2, "0")).join("");
      const sha256 = toHex(await crypto.subtle.digest("SHA-256", buf));
      const sha1 = toHex(await crypto.subtle.digest("SHA-1", buf));
      out.textContent = `SHA-256: ${sha256}\nSHA-1:   ${sha1}\nLength:  ${buf.length} bytes`;
    }
  } catch (err) {
    out.textContent = `Error: ${err.message}`;
  }
}

async function runEmailAnalyzer() {
  const headers = $("#emailHeadersInput").value.trim();
  if (!headers) return toast("Paste raw SMTP headers first", "error");
  const res = await api("/api/tools/email-headers", {
    method: "POST",
    body: JSON.stringify({ headers }),
  });
  const warns = (res.warnings || [])
    .map((w) => `<div class="warning-box">⚠ ${esc(w)}</div>`)
    .join("");
  const authBadges = Object.entries(res.auth || {})
    .map(([k, v]) => {
      const cls = v === "pass" ? "badge-ok" : v === "not found" ? "" : "badge-critical";
      return `<span class="badge ${cls}">${esc(k)}: ${esc(v)}</span>`;
    })
    .join(" ");
  const hops = (res.hops || [])
    .map(
      (h) => `
      <div class="compact-item">
        <div>
          <div class="compact-title">Hop ${h.hop}: ${esc(h.from || "?")} → ${esc(h.by || "?")}</div>
          <div class="compact-meta mono">${h.ips.map((ip) => `<span class="chip" data-lookup="${esc(ip)}">${esc(ip)}</span>`).join(" ")}</div>
        </div>
      </div>`
    )
    .join("");
  $("#emailAnalysisOutput").innerHTML = `
    ${warns}
    <div style="margin-bottom:10px">${authBadges}</div>
    ${kvCard("Envelope Summary", res.summary)}
    <h4 style="margin:12px 0 8px;font-size:12px;color:var(--accent);text-transform:uppercase">Delivery Hops (Chronological)</h4>
    <div class="compact-list">${hops || '<div class="muted">No Received headers found.</div>'}</div>`;
}

function generateDorks() {
  const target = $("#dorkTargetInput").value.trim().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  if (!target) return toast("Enter a target domain", "error");
  const dorks = [
    { name: "Exposed Documents & Spreadsheets", q: `site:${target} filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:pptx`, engine: "google" },
    { name: "Config, Env & Backup Files", q: `site:${target} ext:env OR ext:yml OR ext:sql OR ext:bak OR ext:log OR ext:conf`, engine: "google" },
    { name: "Login & Admin Portals", q: `site:${target} inurl:login OR inurl:admin OR inurl:portal OR intitle:"Sign In"`, engine: "google" },
    { name: "Directory Listings", q: `site:${target} intitle:"index of"`, engine: "google" },
    { name: "Subdomain Discovery (Google)", q: `site:*.${target} -www.${target}`, engine: "google" },
    { name: "Cloud Storage Buckets", q: `site:s3.amazonaws.com "${target}" OR site:storage.googleapis.com "${target}" OR site:blob.core.windows.net "${target}"`, engine: "google" },
    { name: "GitHub Secrets & Code Mentions", q: `"${target}" (password OR api_key OR secret OR token)`, engine: "github" },
    { name: "Shodan Exposed Services", q: `hostname:"${target}"`, engine: "shodan" },
    { name: "Shodan SSL Cert Matches", q: `ssl:"${target}"`, engine: "shodan" },
    { name: "Censys Hosts", q: `services.tls.certificates.leaf.names: ${target}`, engine: "censys" },
    { name: "crt.sh Certificate Subdomains", q: `%.${target}`, engine: "crtsh" },
    { name: "Wayback Machine Archive", q: `*.${target}/*`, engine: "wayback" },
  ];
  const makeUrl = (d) => {
    const enc = encodeURIComponent(d.q);
    if (d.engine === "google") return `https://www.google.com/search?q=${enc}`;
    if (d.engine === "github") return `https://github.com/search?q=${enc}&type=code`;
    if (d.engine === "shodan") return `https://www.shodan.io/search?query=${enc}`;
    if (d.engine === "censys") return `https://search.censys.io/search?resource=hosts&q=${enc}`;
    if (d.engine === "crtsh") return `https://crt.sh/?q=${enc}`;
    return `https://web.archive.org/web/*/${encodeURIComponent(target)}`;
  };
  $("#dorksOutput").innerHTML = dorks
    .map(
      (d) => `
      <div class="dork-card">
        <div style="display:flex;justify-content:space-between;align-items:center">
          <strong>${esc(d.name)}</strong>
          <a class="btn btn-xs btn-accent" href="${makeUrl(d)}" target="_blank" rel="noopener">Launch ↗</a>
        </div>
        <div class="dork-query">${esc(d.q)}</div>
      </div>`
    )
    .join("");
}

// 7. WATCHLIST
async function loadWatchlist() {
  const q = $("#watchlistSearch").value.trim();
  const data = await api(`/api/watchlist?${new URLSearchParams({ q })}`);
  const grid = $("#watchlistGrid");
  if (!data.items.length) {
    grid.innerHTML = `<div class="empty-state">Your watchlist is empty. Click ★ on any IOC, CVE, news article, or OSINT lookup to track it here.</div>`;
    return;
  }
  grid.innerHTML = data.items
    .map(
      (w) => `
      <div class="wl-card">
        <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
          <div class="row-actions">${tlpBadge(w.tlp)} ${sevBadge(w.severity)} <span class="badge">${esc(w.item_type.toUpperCase())}</span></div>
          <span class="muted">${timeAgo(w.updated_at)}</span>
        </div>
        <strong>${esc(w.title || w.indicator)}</strong>
        <div class="mono" style="color:var(--accent);word-break:break-all">${esc(state.defang ? defangValue(w.indicator) : w.indicator)}</div>
        ${w.notes ? `<div class="muted" style="white-space:pre-wrap">${esc(w.notes)}</div>` : ""}
        <div class="tag-list">${(w.tags || []).map((t) => `<span class="badge">${esc(t)}</span>`).join("")}</div>
        <div class="news-footer">
          <div class="row-actions">
            <button class="btn btn-xs btn-accent" data-lookup="${esc(w.indicator)}">Enrich</button>
            <button class="btn btn-xs" data-edit-wl='${esc(JSON.stringify(w))}'>Edit</button>
          </div>
          <button class="btn btn-xs btn-danger" data-del-wl="${w.id}">Delete</button>
        </div>
      </div>`
    )
    .join("");
}

function openWatchlistModal(prefill = {}) {
  $("#wlEditId").value = prefill.id || "";
  $("#wlModalTitle").textContent = prefill.id ? "Edit Watchlist Entry" : "Save to Watchlist / Case";
  $("#wlType").value = prefill.item_type || "ioc";
  $("#wlTlp").value = prefill.tlp || "TLP:GREEN";
  $("#wlSeverity").value = prefill.severity || "MEDIUM";
  $("#wlIndicator").value = prefill.indicator || "";
  $("#wlTitle").value = prefill.title || "";
  $("#wlTags").value = Array.isArray(prefill.tags) ? prefill.tags.join(", ") : (prefill.tags || "");
  $("#wlNotes").value = prefill.notes || "";
  $("#watchlistModal").classList.remove("hidden");
}

// 8. SETTINGS & FEEDS
async function loadSettingsAndFeeds() {
  const [sData, fData] = await Promise.all([api("/api/settings"), api("/api/feeds")]);
  const s = sData.settings || {};
  const form = $("#settingsForm");
  for (const el of form.elements) {
    if (el.name && s[el.name] !== undefined) {
      el.value = s[el.name];
    }
  }
  const tbody = $("#feedsTableBody");
  tbody.innerHTML = (fData.feeds || [])
    .map(
      (f) => `
      <tr>
        <td><input type="checkbox" ${f.enabled ? "checked" : ""} data-toggle-feed="${esc(f.id)}" /></td>
        <td><strong>${esc(f.name)}</strong></td>
        <td><span class="badge">${esc(f.kind.toUpperCase())}</span></td>
        <td>
          <span class="badge ${f.last_status === "ok" ? "badge-ok" : f.last_status === "error" ? "badge-critical" : ""}">
            ${esc(f.last_status || "pending")}
          </span>
          ${f.last_error ? `<div class="muted" style="font-size:11px;max-width:220px">${esc(f.last_error)}</div>` : ""}
        </td>
        <td class="mono">${f.item_count || 0}</td>
        <td class="muted">${timeAgo(f.last_sync)}</td>
        <td class="cell-mono" style="max-width:260px">${esc(f.url)}</td>
      </tr>`
    )
    .join("");
}

// Sync trigger + polling
async function triggerSync(kind = null) {
  try {
    await api("/api/sync", { method: "POST", body: JSON.stringify({ kind, async: true }) });
    toast(kind ? `Syncing ${kind} feeds...` : "Syncing all threat intel feeds...", "info");
    updateSyncIndicator({ running: true });
    if (state.syncPoller) clearInterval(state.syncPoller);
    state.syncPoller = setInterval(async () => {
      const h = await api("/api/health");
      updateSyncIndicator(h.sync);
      if (!h.sync.running) {
        clearInterval(state.syncPoller);
        state.syncPoller = null;
        const sum = h.sync.last_summary || {};
        toast(`Sync complete: ${sum.items_ingested || 0} items from ${sum.feeds_ok || 0}/${sum.feeds_total || 0} feeds`, "ok");
        switchView(state.view);
      }
    }, 1800);
  } catch (err) {
    toast(`Sync failed: ${err.message}`, "error");
  }
}

// Global Search
async function runGlobalSearch(q) {
  if (!q.trim()) {
    $("#searchResultsPanel").classList.add("hidden");
    return;
  }
  const data = await api(`/api/search?q=${encodeURIComponent(q.trim())}`);
  $("#searchResultsTitle").textContent = `Global Search: "${q.trim()}"`;
  $("#searchPivotDirectBtn").dataset.lookup = q.trim();
  const body = $("#searchResultsBody");
  const blocks = [];

  if (data.iocs.length) {
    blocks.push(
      `<div class="enrichment-card"><h4>IOCs (${data.iocs.length})</h4>` +
        data.iocs.slice(0, 6).map((i) => `<div class="compact-meta mono" style="cursor:pointer;margin-bottom:5px" data-lookup="${esc(i.value)}">${esc(displayIoc(i.value, i.ioc_type))} <span class="badge">${esc(i.source)}</span></div>`).join("") +
        `</div>`
    );
  }
  if (data.kevs.length || data.cves.length) {
    blocks.push(
      `<div class="enrichment-card"><h4>Vulnerabilities (${data.kevs.length + data.cves.length})</h4>` +
        data.kevs.slice(0, 4).map((k) => `<div class="compact-meta" style="margin-bottom:5px"><span class="badge badge-cve" data-lookup="${esc(k.cve_id)}">${esc(k.cve_id)}</span> ${esc(k.vendor)} ${esc(k.product)}</div>`).join("") +
        data.cves.slice(0, 4).map((c) => `<div class="compact-meta" style="margin-bottom:5px"><span class="badge badge-cve" data-lookup="${esc(c.cve_id)}">${esc(c.cve_id)}</span> ${sevBadge(c.severity)}</div>`).join("") +
        `</div>`
    );
  }
  if (data.news.length) {
    blocks.push(
      `<div class="enrichment-card"><h4>Security News (${data.news.length})</h4>` +
        data.news.slice(0, 5).map((n) => `<div style="margin-bottom:6px"><a href="${esc(n.link)}" target="_blank" rel="noopener">${esc(n.title)}</a></div>`).join("") +
        `</div>`
    );
  }
  if (!blocks.length) {
    blocks.push(`<div class="muted">No local matches found. Click <strong>Run Live OSINT Lookup</strong> to investigate externally.</div>`);
  }
  body.innerHTML = blocks.join("");
  $("#searchResultsPanel").classList.remove("hidden");
}

// Event wiring
function wireEvents() {
  // Sidebar navigation
  $$(".nav-item").forEach((btn) =>
    btn.addEventListener("click", () => switchView(btn.dataset.view))
  );
  $("#menuToggle").addEventListener("click", () => $("#sidebar").classList.toggle("open"));

  // Defang toggle
  $("#defangToggleBtn").addEventListener("click", () => {
    state.defang = !state.defang;
    $("#defangToggleLabel").textContent = state.defang ? "Defang: ON" : "Defang: OFF";
    toast(state.defang ? "Safe defang mode enabled" : "Live (refanged) indicator display enabled");
    switchView(state.view);
  });

  // Sync buttons
  $("#syncAllBtn").addEventListener("click", () => triggerSync());
  $("#newsSyncBtn").addEventListener("click", () => triggerSync("news"));
  $("#vulnSyncBtn").addEventListener("click", () => triggerSync("vuln"));
  $("#settingsSyncBtn").addEventListener("click", () => triggerSync());

  // Global search & keyboard shortcut
  $("#globalSearchInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      runGlobalSearch(e.target.value);
    }
  });
  $("#globalPivotBtn").addEventListener("click", () => {
    const val = $("#globalSearchInput").value.trim();
    if (val) runLookup(val);
    else switchView("lookup");
  });
  $("#closeSearchResultsBtn").addEventListener("click", () => $("#searchResultsPanel").classList.add("hidden"));
  document.addEventListener("keydown", (e) => {
    if (e.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) {
      e.preventDefault();
      $("#globalSearchInput").focus();
    }
  });

  // Filters (debounced)
  let tmr;
  const deb = (fn) => () => { clearTimeout(tmr); tmr = setTimeout(fn, 220); };
  $("#newsSearch").addEventListener("input", deb(loadNews));
  $("#newsSourceFilter").addEventListener("change", loadNews);
  $("#newsTagFilter").addEventListener("change", loadNews);
  $("#newsBookmarkedOnly").addEventListener("change", loadNews);

  $("#iocSearch").addEventListener("input", deb(loadIocs));
  $("#iocTypeFilter").addEventListener("change", loadIocs);
  $("#iocSourceFilter").addEventListener("change", loadIocs);

  $("#kevSearch").addEventListener("input", deb(loadKevs));
  $("#kevRansomOnly").addEventListener("change", loadKevs);
  $("#cveSearch").addEventListener("input", deb(loadCves));
  $("#cveSeverityFilter").addEventListener("change", loadCves);
  $("#watchlistSearch").addEventListener("input", deb(loadWatchlist));

  // Subtabs
  $$("[data-subtab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      $$("[data-subtab]").forEach((b) => b.classList.toggle("active", b === btn));
      $$(".subview").forEach((sv) => sv.classList.toggle("active", sv.id === `subview-${btn.dataset.subtab}`));
    })
  );
  $$("[data-tooltab]").forEach((btn) =>
    btn.addEventListener("click", () => {
      $$("[data-tooltab]").forEach((b) => b.classList.toggle("active", b === btn));
      $$(".toolview").forEach((tv) => tv.classList.toggle("active", tv.id === `toolview-${btn.dataset.tooltab}`));
    })
  );

  // IOC Export dropdown
  $("#exportIocBtn").addEventListener("click", (e) => {
    e.stopPropagation();
    $("#exportIocMenu").classList.toggle("hidden");
  });
  document.addEventListener("click", () => $("#exportIocMenu").classList.add("hidden"));
  $$("#exportIocMenu a").forEach((a) =>
    a.addEventListener("click", (e) => {
      e.preventDefault();
      const qs = new URLSearchParams({
        format: a.dataset.export,
        defang: String(state.defang),
        q: $("#iocSearch").value.trim(),
        type: $("#iocTypeFilter").value,
        source: $("#iocSourceFilter").value,
      });
      window.open(`/api/iocs/export?${qs}`, "_blank");
    })
  );

  // Modals
  $("#openImportIocBtn").addEventListener("click", () => $("#importIocModal").classList.remove("hidden"));
  $("#openNewWatchlistBtn").addEventListener("click", () => openWatchlistModal());
  $$("[data-close-modal]").forEach((b) =>
    b.addEventListener("click", () => $(`#${b.dataset.closeModal}`).classList.add("hidden"))
  );

  $("#importIocForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/iocs/import", {
        method: "POST",
        body: JSON.stringify({
          source: $("#importSource").value,
          malware: $("#importMalware").value,
          tags: $("#importTags").value,
          text: $("#importText").value,
        }),
      });
      $("#importIocModal").classList.add("hidden");
      $("#importText").value = "";
      toast(`Imported ${res.imported} indicators into local IOC DB`, "ok");
      loadIocs();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  $("#watchlistForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const editId = $("#wlEditId").value;
    const payload = {
      item_type: $("#wlType").value,
      tlp: $("#wlTlp").value,
      severity: $("#wlSeverity").value,
      indicator: $("#wlIndicator").value.trim(),
      title: $("#wlTitle").value.trim(),
      tags: $("#wlTags").value.split(",").map((t) => t.trim()).filter(Boolean),
      notes: $("#wlNotes").value,
    };
    try {
      if (editId) {
        await api(`/api/watchlist/${editId}`, { method: "PATCH", body: JSON.stringify(payload) });
        toast("Watchlist entry updated", "ok");
      } else {
        await api("/api/watchlist", { method: "POST", body: JSON.stringify(payload) });
        toast("Saved to Watchlist", "ok");
      }
      $("#watchlistModal").classList.add("hidden");
      if (state.view === "watchlist") loadWatchlist();
      loadDashboard();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Lookup form
  $("#lookupForm").addEventListener("submit", (e) => {
    e.preventDefault();
    runLookup($("#lookupInput").value.trim());
  });
  $$("[data-example]").forEach((btn) =>
    btn.addEventListener("click", () => runLookup(btn.dataset.example))
  );

  // Toolkit wiring
  $("#runExtractBtn").addEventListener("click", runExtractor);
  $("#extractClearBtn").addEventListener("click", () => {
    $("#extractorInput").value = "";
    $("#extractorOutput").innerHTML = `<div class="empty-state">Cleared.</div>`;
  });
  $("#extractSampleBtn").addEventListener("click", () => {
    $("#extractorInput").value =
      "Incident Triage Report — Phishing payload delivered from hxxps://cdn-update[.]evil-example[.]net/dropper.exe " +
      "connecting to C2 185[.]220[.]101[.]42 and backup 45.155.205.11. Exploited CVE-2024-3094 using T1059.001 PowerShell.\n" +
      "SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n" +
      "Sender: billing-alert[@]evil-example[.]net";
    runExtractor();
  });
  $("#defangTextBtn").addEventListener("click", () => {
    const t = $("#extractorInput").value;
    $("#extractorInput").value = t
      .replace(/https:\/\//gi, "hxxps://")
      .replace(/http:\/\//gi, "hxxp://")
      .replace(/\./g, "[.]")
      .replace(/@/g, "[@]");
  });
  $("#refangTextBtn").addEventListener("click", () => {
    const t = $("#extractorInput").value;
    $("#extractorInput").value = t
      .replace(/hxxps:\/\//gi, "https://")
      .replace(/hxxp:\/\//gi, "http://")
      .replace(/\[\.\]/g, ".")
      .replace(/\[@\]/g, "@");
  });
  $("#importExtractedBtn").addEventListener("click", async () => {
    const text = $("#extractorInput").value;
    if (!text.trim()) return toast("Paste text first", "error");
    const res = await api("/api/iocs/import", {
      method: "POST",
      body: JSON.stringify({ text, source: "Toolkit Extractor", tags: ["extracted"] }),
    });
    toast(`Imported ${res.imported} IOCs into database`, "ok");
  });
  $("#copyExtractedBtn").addEventListener("click", () => {
    if (!state.lastExtracted) return;
    const all = Object.values(state.lastExtracted).flat().map((v) => (state.defang ? defangValue(v) : v));
    copyText(all.join("\n"), `Copied ${all.length} indicators`);
  });

  $$("[data-op]").forEach((b) => b.addEventListener("click", () => runDecoderOp(b.dataset.op)));
  $("#decoderSwapBtn").addEventListener("click", () => {
    $("#decoderInput").value = $("#decoderOutput").textContent;
  });
  $("#copyDecoderOutBtn").addEventListener("click", () => copyText($("#decoderOutput").textContent));

  $("#analyzeEmailBtn").addEventListener("click", runEmailAnalyzer);
  $("#emailSampleBtn").addEventListener("click", () => {
    $("#emailHeadersInput").value =
      "Delivered-To: analyst@corp.example\n" +
      "Received: by mx.corp.example with SMTP id abc123; Sun, 20 Dec 2026 14:12:00 -0500\n" +
      "Received: from mail-relay.suspicious-host.net (198.51.100.44) by mx.corp.example; Sun, 20 Dec 2026 14:11:55 -0500\n" +
      "Authentication-Results: mx.corp.example; spf=fail smtp.mailfrom=spoofed.biz; dkim=fail; dmarc=fail\n" +
      "Return-Path: <bounce@spoofed.biz>\n" +
      "From: \"IT Helpdesk\" <support@corp.example>\n" +
      "Reply-To: urgent-reset@external-collector.xyz\n" +
      "To: analyst@corp.example\n" +
      "Subject: Urgent: Password Reset Required\n" +
      "Date: Sun, 20 Dec 2026 14:11:50 -0500";
    runEmailAnalyzer();
  });

  $("#generateDorksBtn").addEventListener("click", generateDorks);
  $("#dorkTargetInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") generateDorks();
  });

  // Settings & Feeds forms
  $("#settingsForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {};
    for (const el of e.target.elements) {
      if (el.name) payload[el.name] = el.value.trim();
    }
    await api("/api/settings", { method: "POST", body: JSON.stringify(payload) });
    toast("Settings saved", "ok");
    loadSettingsAndFeeds();
  });

  $("#addFeedForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await api("/api/feeds", {
        method: "POST",
        body: JSON.stringify({
          name: $("#newFeedName").value.trim(),
          url: $("#newFeedUrl").value.trim(),
          kind: "news",
        }),
      });
      $("#newFeedName").value = "";
      $("#newFeedUrl").value = "";
      toast("Custom feed added — syncing...", "ok");
      loadSettingsAndFeeds();
      triggerSync("news");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Delegated click handlers across dynamic lists
  document.addEventListener("click", async (e) => {
    const goto = e.target.closest("[data-goto]");
    if (goto) { switchView(goto.dataset.goto); return; }

    const lookup = e.target.closest("[data-lookup]");
    if (lookup) { runLookup(lookup.dataset.lookup); return; }

    const copyBtn = e.target.closest("[data-copy]");
    if (copyBtn) { copyText(copyBtn.dataset.copy); return; }

    const bm = e.target.closest("[data-bookmark]");
    if (bm) {
      await api(`/api/news/${bm.dataset.bookmark}/bookmark`, { method: "POST" });
      loadNews();
      return;
    }

    const saveWl = e.target.closest("[data-save-wl]");
    if (saveWl) {
      openWatchlistModal(JSON.parse(saveWl.dataset.saveWl));
      return;
    }

    const editWl = e.target.closest("[data-edit-wl]");
    if (editWl) {
      openWatchlistModal(JSON.parse(editWl.dataset.editWl));
      return;
    }

    const delWl = e.target.closest("[data-del-wl]");
    if (delWl) {
      await api(`/api/watchlist/${delWl.dataset.delWl}`, { method: "DELETE" });
      toast("Deleted from Watchlist");
      loadWatchlist();
      loadDashboard();
      return;
    }
  });

  document.addEventListener("change", async (e) => {
    const tf = e.target.closest("[data-toggle-feed]");
    if (tf) {
      await api(`/api/feeds/${tf.dataset.toggleFeed}`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: tf.checked }),
      });
      toast(`Feed ${tf.checked ? "enabled" : "disabled"}`);
    }
  });
}

// Init
window.addEventListener("DOMContentLoaded", () => {
  wireEvents();
  loadDashboard();
  // Auto-refresh dashboard stats while initial sync may be running
  setTimeout(loadDashboard, 4000);
  setTimeout(loadDashboard, 10000);
});
