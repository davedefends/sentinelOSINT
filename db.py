"""
SentinelOSINT — SQLite persistence layer (v2).
Zero-dependency, thread-safe storage for security news, IOCs, CISA KEVs,
CVEs, ransomware victims, public exploits/PoCs, keyword alert rules & hits,
watchlist/cases, custom feeds, lookup history, and API key/webhook settings.
"""

import ipaddress
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sentinel.db")
_LOCK = threading.RLock()

DEFAULT_FEEDS = [
    # Security News feeds
    ("bleepingcomputer", "BleepingComputer", "news", "https://www.bleepingcomputer.com/feed/", 1),
    ("thehackernews", "The Hacker News", "news", "https://feeds.feedburner.com/TheHackersNews", 1),
    ("krebsonsecurity", "Krebs on Security", "news", "https://krebsonsecurity.com/feed/", 1),
    ("darkreading", "Dark Reading", "news", "https://www.darkreading.com/rss.xml", 1),
    ("cisa_advisories", "CISA Advisories", "news", "https://www.cisa.gov/cybersecurity-advisories/all.xml", 1),
    ("sans_isc", "SANS ISC Diary", "news", "https://isc.sans.edu/rssfeed_full.xml", 1),
    ("schneier", "Schneier on Security", "news", "https://www.schneier.com/feed/atom/", 1),
    ("securityweek", "SecurityWeek", "news", "https://feeds.feedburner.com/securityweek", 1),
    # Live Keyless IOC feeds
    ("openphish", "OpenPhish Live URLs", "ioc", "https://openphish.com/feed.txt", 1),
    ("threatview_domains", "ThreatView Malicious Domains", "ioc", "https://threatview.io/Downloads/DOMAIN-High-Confidence-Feed.txt", 1),
    ("threatview_md5", "ThreatView Malware Hashes (MD5)", "ioc", "https://threatview.io/Downloads/MD5-HASH-ALL.txt", 1),
    ("feodotracker", "abuse.ch Feodo Tracker", "ioc", "https://feodotracker.abuse.ch/downloads/ipblocklist.json", 1),
    ("sslbl", "abuse.ch SSLBL C2 IPs", "ioc", "https://sslbl.abuse.ch/blacklist/sslipblacklist_aggressive.csv", 1),
    ("et_compromised", "Emerging Threats Compromised IPs", "ioc", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", 1),
    ("ipsum_l3", "IPsum Multi-Feed IPs", "ioc", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt", 1),
    ("tor_exits", "Tor Project Exit Nodes", "ioc", "https://check.torproject.org/torbulkexitlist", 1),
    ("spamhaus_drop", "Spamhaus DROP Networks", "ioc", "https://www.spamhaus.org/drop/drop.txt", 1),
    # Vulnerability & Exploit feeds
    ("cisa_kev", "CISA KEV Catalog", "vuln", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 1),
    ("nvd_cves", "NVD / CIRCL Recent CVEs", "vuln", "https://services.nvd.nist.gov/rest/json/cves/2.0", 1),
    ("exploitdb_rss", "Exploit-DB Latest Exploits", "exploit", "https://www.exploit-db.com/rss.xml", 1),
    ("github_pocs", "GitHub CVE PoC Radar", "exploit", "https://api.github.com/search/repositories?q=CVE-2026+poc&sort=updated&order=desc&per_page=25", 1),
    # Ransomware tracker
    ("ransomware_live", "Ransomware.live Recent Victims", "ransomware", "https://api.ransomware.live/v2/recentvictims", 1),
]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_conn(db_path: Optional[str] = None) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path or DB_PATH, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def init_db(db_path: Optional[str] = None) -> None:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS feeds (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    url TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    last_sync TEXT,
                    last_status TEXT DEFAULT 'pending',
                    last_error TEXT DEFAULT '',
                    item_count INTEGER DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS news_items (
                    id TEXT PRIMARY KEY,
                    source_id TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    title TEXT NOT NULL,
                    link TEXT NOT NULL,
                    summary TEXT DEFAULT '',
                    published TEXT NOT NULL,
                    fetched_at TEXT NOT NULL,
                    tags TEXT DEFAULT '[]',
                    cves TEXT DEFAULT '[]',
                    bookmarked INTEGER DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_news_published ON news_items(published DESC);
                CREATE INDEX IF NOT EXISTS idx_news_source ON news_items(source_id);

                CREATE TABLE IF NOT EXISTS iocs (
                    id TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    ioc_type TEXT NOT NULL,
                    source TEXT NOT NULL,
                    malware TEXT DEFAULT '',
                    threat_type TEXT DEFAULT '',
                    confidence INTEGER DEFAULT 70,
                    tags TEXT DEFAULT '[]',
                    reference TEXT DEFAULT '',
                    first_seen TEXT NOT NULL,
                    fetched_at TEXT NOT NULL,
                    notes TEXT DEFAULT ''
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_ioc_val_src ON iocs(value, source);
                CREATE INDEX IF NOT EXISTS idx_ioc_type ON iocs(ioc_type);
                CREATE INDEX IF NOT EXISTS idx_ioc_source ON iocs(source);
                CREATE INDEX IF NOT EXISTS idx_ioc_first_seen ON iocs(first_seen DESC);

                CREATE TABLE IF NOT EXISTS kevs (
                    cve_id TEXT PRIMARY KEY,
                    vendor TEXT DEFAULT '',
                    product TEXT DEFAULT '',
                    vulnerability_name TEXT DEFAULT '',
                    date_added TEXT DEFAULT '',
                    due_date TEXT DEFAULT '',
                    short_description TEXT DEFAULT '',
                    required_action TEXT DEFAULT '',
                    ransomware_use TEXT DEFAULT 'Unknown',
                    notes TEXT DEFAULT '',
                    cwes TEXT DEFAULT '[]',
                    fetched_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_kev_date_added ON kevs(date_added DESC);

                CREATE TABLE IF NOT EXISTS cves (
                    cve_id TEXT PRIMARY KEY,
                    published TEXT DEFAULT '',
                    last_modified TEXT DEFAULT '',
                    description TEXT DEFAULT '',
                    cvss_score REAL DEFAULT 0.0,
                    severity TEXT DEFAULT 'UNKNOWN',
                    vector TEXT DEFAULT '',
                    epss_score REAL,
                    epss_percentile REAL,
                    references_json TEXT DEFAULT '[]',
                    in_kev INTEGER DEFAULT 0,
                    fetched_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cve_published ON cves(published DESC);
                CREATE INDEX IF NOT EXISTS idx_cve_score ON cves(cvss_score DESC);

                CREATE TABLE IF NOT EXISTS ransomware_victims (
                    id TEXT PRIMARY KEY,
                    victim_name TEXT NOT NULL,
                    group_name TEXT NOT NULL,
                    country TEXT DEFAULT '',
                    sector TEXT DEFAULT '',
                    discovered TEXT DEFAULT '',
                    published TEXT DEFAULT '',
                    website TEXT DEFAULT '',
                    description TEXT DEFAULT '',
                    source_url TEXT DEFAULT '',
                    fetched_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ransom_pub ON ransomware_victims(published DESC, discovered DESC);
                CREATE INDEX IF NOT EXISTS idx_ransom_grp ON ransomware_victims(group_name);

                CREATE TABLE IF NOT EXISTS exploits (
                    id TEXT PRIMARY KEY,
                    cve_id TEXT DEFAULT '',
                    title TEXT NOT NULL,
                    url TEXT NOT NULL,
                    source TEXT NOT NULL,
                    stars INTEGER DEFAULT 0,
                    published TEXT NOT NULL,
                    description TEXT DEFAULT '',
                    fetched_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_exploit_cve ON exploits(cve_id);
                CREATE INDEX IF NOT EXISTS idx_exploit_pub ON exploits(published DESC);

                CREATE TABLE IF NOT EXISTS alert_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    keyword TEXT NOT NULL,
                    scope TEXT DEFAULT 'all',
                    severity TEXT DEFAULT 'HIGH',
                    notify_webhook INTEGER DEFAULT 1,
                    enabled INTEGER DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alert_hits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id INTEGER NOT NULL,
                    rule_name TEXT NOT NULL,
                    severity TEXT DEFAULT 'HIGH',
                    item_type TEXT NOT NULL,
                    item_ref TEXT NOT NULL,
                    title TEXT NOT NULL,
                    matched_text TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    acknowledged INTEGER DEFAULT 0,
                    UNIQUE(rule_id, item_type, item_ref)
                );
                CREATE INDEX IF NOT EXISTS idx_alert_hits_created ON alert_hits(created_at DESC);

                CREATE TABLE IF NOT EXISTS watchlist (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    item_type TEXT NOT NULL,
                    indicator TEXT NOT NULL,
                    title TEXT DEFAULT '',
                    tlp TEXT DEFAULT 'TLP:GREEN',
                    severity TEXT DEFAULT 'MEDIUM',
                    tags TEXT DEFAULT '[]',
                    notes TEXT DEFAULT '',
                    metadata TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_watchlist_created ON watchlist(created_at DESC);

                CREATE TABLE IF NOT EXISTS lookup_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    indicator TEXT NOT NULL,
                    indicator_type TEXT NOT NULL,
                    summary TEXT DEFAULT '',
                    result_json TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            for fid, name, kind, url, enabled in DEFAULT_FEEDS:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO feeds (id, name, kind, url, enabled)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (fid, name, kind, url, enabled),
                )
            default_settings = {
                "defang_by_default": "true",
                "auto_refresh_minutes": "15",
                "virustotal_api_key": "",
                "abuseipdb_api_key": "",
                "otx_api_key": "",
                "shodan_api_key": "",
                "nvd_api_key": "",
                "urlscan_api_key": "",
                "greynoise_api_key": "",
                "censys_api_id": "",
                "censys_api_secret": "",
                "hibp_api_key": "",
                "webhook_url": "",
                "webhook_type": "slack",
            }
            for k, v in default_settings.items():
                conn.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v)
                )
            conn.commit()
        finally:
            conn.close()


def _is_secret_key(k: str) -> bool:
    return k.endswith("_api_key") or k.endswith("_api_secret") or k == "webhook_url"


def get_settings(db_path: Optional[str] = None, mask_secrets: bool = False) -> Dict[str, str]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            out = {r["key"]: r["value"] for r in rows}
            if mask_secrets:
                for k in list(out.keys()):
                    if _is_secret_key(k) and out[k]:
                        val = out[k]
                        out[k + "_configured"] = "true"
                        if k == "webhook_url":
                            out[k] = val[:24] + "..." + val[-6:] if len(val) > 34 else "****"
                        else:
                            out[k] = (val[:4] + "..." + val[-4:]) if len(val) > 8 else "****"
                    elif _is_secret_key(k):
                        out[k + "_configured"] = "false"
            return out
        finally:
            conn.close()


def update_settings(updates: Dict[str, Any], db_path: Optional[str] = None) -> None:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            for k, v in updates.items():
                if k.endswith("_configured"):
                    continue
                val_str = str(v) if v is not None else ""
                if _is_secret_key(k) and ("..." in val_str or val_str == "****"):
                    continue
                conn.execute(
                    "INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)",
                    (k, val_str),
                )
            conn.commit()
        finally:
            conn.close()


def get_feeds(db_path: Optional[str] = None, kind: Optional[str] = None) -> List[Dict[str, Any]]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            if kind:
                rows = conn.execute(
                    "SELECT * FROM feeds WHERE kind = ? ORDER BY name", (kind,)
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM feeds ORDER BY kind, name").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def upsert_feed(
    feed_id: str, name: str, kind: str, url: str, enabled: int = 1, db_path: Optional[str] = None
) -> None:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            conn.execute(
                """
                INSERT INTO feeds (id, name, kind, url, enabled)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name,
                    kind=excluded.kind,
                    url=excluded.url,
                    enabled=excluded.enabled
                """,
                (feed_id, name, kind, url, enabled),
            )
            conn.commit()
        finally:
            conn.close()


def toggle_feed(feed_id: str, enabled: int, db_path: Optional[str] = None) -> None:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            conn.execute("UPDATE feeds SET enabled = ? WHERE id = ?", (enabled, feed_id))
            conn.commit()
        finally:
            conn.close()


def delete_feed(feed_id: str, db_path: Optional[str] = None) -> None:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            conn.execute("DELETE FROM feeds WHERE id = ?", (feed_id,))
            conn.commit()
        finally:
            conn.close()


def update_feed_status(
    feed_id: str,
    status: str,
    item_count: int = 0,
    error: str = "",
    db_path: Optional[str] = None,
) -> None:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            conn.execute(
                """
                UPDATE feeds
                SET last_sync = ?, last_status = ?, last_error = ?, item_count = ?
                WHERE id = ?
                """,
                (utc_now_iso(), status, error[:500], item_count, feed_id),
            )
            conn.commit()
        finally:
            conn.close()


# ---- News ----
def upsert_news_items(items: List[Dict[str, Any]], db_path: Optional[str] = None) -> int:
    if not items:
        return 0
    with _LOCK:
        conn = get_conn(db_path)
        try:
            now = utc_now_iso()
            count = 0
            for item in items:
                conn.execute(
                    """
                    INSERT INTO news_items
                        (id, source_id, source_name, title, link, summary, published, fetched_at, tags, cves)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        title=excluded.title,
                        summary=excluded.summary,
                        tags=excluded.tags,
                        cves=excluded.cves,
                        fetched_at=excluded.fetched_at
                    """,
                    (
                        item["id"],
                        item["source_id"],
                        item["source_name"],
                        item["title"],
                        item["link"],
                        item.get("summary", ""),
                        item.get("published", now),
                        now,
                        json.dumps(item.get("tags", [])),
                        json.dumps(item.get("cves", [])),
                    ),
                )
                count += 1
            conn.commit()
            return count
        finally:
            conn.close()


def query_news(
    q: str = "",
    source: str = "",
    tag: str = "",
    bookmarked_only: bool = False,
    limit: int = 80,
    offset: int = 0,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            where = []
            params: List[Any] = []
            if q:
                where.append("(title LIKE ? OR summary LIKE ? OR cves LIKE ? OR source_name LIKE ?)")
                like = f"%{q}%"
                params.extend([like, like, like, like])
            if source:
                where.append("source_id = ?")
                params.append(source)
            if tag:
                where.append("tags LIKE ?")
                params.append(f'%"{tag}"%')
            if bookmarked_only:
                where.append("bookmarked = 1")
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            total = conn.execute(f"SELECT COUNT(*) FROM news_items{clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM news_items{clause} ORDER BY published DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            ).fetchall()
            items = []
            for r in rows:
                d = dict(r)
                d["tags"] = json.loads(d.get("tags") or "[]")
                d["cves"] = json.loads(d.get("cves") or "[]")
                items.append(d)
            return {"total": total, "items": items}
        finally:
            conn.close()


def toggle_news_bookmark(news_id: str, db_path: Optional[str] = None) -> int:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            row = conn.execute("SELECT bookmarked FROM news_items WHERE id = ?", (news_id,)).fetchone()
            if not row:
                return 0
            new_val = 0 if row["bookmarked"] else 1
            conn.execute("UPDATE news_items SET bookmarked = ? WHERE id = ?", (new_val, news_id))
            conn.commit()
            return new_val
        finally:
            conn.close()


# ---- IOCs ----
def upsert_iocs(items: List[Dict[str, Any]], db_path: Optional[str] = None) -> int:
    if not items:
        return 0
    with _LOCK:
        conn = get_conn(db_path)
        try:
            now = utc_now_iso()
            count = 0
            for item in items:
                conn.execute(
                    """
                    INSERT INTO iocs
                        (id, value, ioc_type, source, malware, threat_type, confidence, tags, reference, first_seen, fetched_at, notes)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(value, source) DO UPDATE SET
                        malware=CASE WHEN excluded.malware != '' THEN excluded.malware ELSE iocs.malware END,
                        threat_type=CASE WHEN excluded.threat_type != '' THEN excluded.threat_type ELSE iocs.threat_type END,
                        confidence=MAX(iocs.confidence, excluded.confidence),
                        tags=excluded.tags,
                        reference=CASE WHEN excluded.reference != '' THEN excluded.reference ELSE iocs.reference END,
                        fetched_at=excluded.fetched_at
                    """,
                    (
                        item["id"],
                        item["value"],
                        item["ioc_type"],
                        item["source"],
                        item.get("malware", ""),
                        item.get("threat_type", ""),
                        int(item.get("confidence", 70)),
                        json.dumps(item.get("tags", [])),
                        item.get("reference", ""),
                        item.get("first_seen", now),
                        now,
                        item.get("notes", ""),
                    ),
                )
                count += 1
            conn.commit()
            return count
        finally:
            conn.close()


def query_iocs(
    q: str = "",
    ioc_type: str = "",
    source: str = "",
    malware: str = "",
    limit: int = 120,
    offset: int = 0,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            where = []
            params: List[Any] = []
            if q:
                where.append("(value LIKE ? OR malware LIKE ? OR threat_type LIKE ? OR tags LIKE ? OR source LIKE ?)")
                like = f"%{q}%"
                params.extend([like, like, like, like, like])
            if ioc_type:
                where.append("ioc_type = ?")
                params.append(ioc_type)
            if source:
                where.append("source = ?")
                params.append(source)
            if malware:
                where.append("malware LIKE ?")
                params.append(f"%{malware}%")
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            total = conn.execute(f"SELECT COUNT(*) FROM iocs{clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM iocs{clause} ORDER BY first_seen DESC, fetched_at DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            ).fetchall()
            items = []
            for r in rows:
                d = dict(r)
                d["tags"] = json.loads(d.get("tags") or "[]")
                items.append(d)
            return {"total": total, "items": items}
        finally:
            conn.close()


def find_local_iocs(indicator: str, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            rows = conn.execute(
                "SELECT * FROM iocs WHERE value = ? OR value LIKE ? LIMIT 25",
                (indicator, f"%{indicator}%"),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["tags"] = json.loads(d.get("tags") or "[]")
                out.append(d)
            return out
        finally:
            conn.close()


def check_ip_special_lists(ip_str: str, db_path: Optional[str] = None) -> Dict[str, Any]:
    """Check if an IP is a known Tor exit node or falls inside a Spamhaus DROP CIDR."""
    flags = {"tor_exit": False, "spamhaus_drop": None}
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return flags
    with _LOCK:
        conn = get_conn(db_path)
        try:
            tor = conn.execute(
                "SELECT 1 FROM iocs WHERE source = 'TorExit' AND value = ? LIMIT 1",
                (ip_str,),
            ).fetchone()
            if tor:
                flags["tor_exit"] = True
            if ip_obj.version == 4:
                cidrs = conn.execute(
                    "SELECT value FROM iocs WHERE source = 'SpamhausDROP'"
                ).fetchall()
                for row in cidrs:
                    try:
                        net = ipaddress.ip_network(row["value"], strict=False)
                        if ip_obj in net:
                            flags["spamhaus_drop"] = row["value"]
                            break
                    except ValueError:
                        continue
            return flags
        finally:
            conn.close()


# ---- KEVs & CVEs ----
def upsert_kevs(items: List[Dict[str, Any]], db_path: Optional[str] = None) -> int:
    if not items:
        return 0
    with _LOCK:
        conn = get_conn(db_path)
        try:
            now = utc_now_iso()
            count = 0
            for item in items:
                conn.execute(
                    """
                    INSERT INTO kevs
                        (cve_id, vendor, product, vulnerability_name, date_added, due_date,
                         short_description, required_action, ransomware_use, notes, cwes, fetched_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        vendor=excluded.vendor,
                        product=excluded.product,
                        vulnerability_name=excluded.vulnerability_name,
                        date_added=excluded.date_added,
                        due_date=excluded.due_date,
                        short_description=excluded.short_description,
                        required_action=excluded.required_action,
                        ransomware_use=excluded.ransomware_use,
                        notes=excluded.notes,
                        cwes=excluded.cwes,
                        fetched_at=excluded.fetched_at
                    """,
                    (
                        item["cve_id"],
                        item.get("vendor", ""),
                        item.get("product", ""),
                        item.get("vulnerability_name", ""),
                        item.get("date_added", ""),
                        item.get("due_date", ""),
                        item.get("short_description", ""),
                        item.get("required_action", ""),
                        item.get("ransomware_use", "Unknown"),
                        item.get("notes", ""),
                        json.dumps(item.get("cwes", [])),
                        now,
                    ),
                )
                count += 1
            conn.execute("UPDATE cves SET in_kev = 1 WHERE cve_id IN (SELECT cve_id FROM kevs)")
            conn.commit()
            return count
        finally:
            conn.close()


def query_kevs(
    q: str = "",
    ransomware_only: bool = False,
    limit: int = 80,
    offset: int = 0,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            where = []
            params: List[Any] = []
            if q:
                where.append(
                    "(cve_id LIKE ? OR vendor LIKE ? OR product LIKE ? OR vulnerability_name LIKE ? OR short_description LIKE ?)"
                )
                like = f"%{q}%"
                params.extend([like, like, like, like, like])
            if ransomware_only:
                where.append("LOWER(ransomware_use) = 'known'")
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            total = conn.execute(f"SELECT COUNT(*) FROM kevs{clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM kevs{clause} ORDER BY date_added DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            ).fetchall()
            exp_cves = {
                r[0] for r in conn.execute("SELECT DISTINCT cve_id FROM exploits WHERE cve_id != ''").fetchall()
            }
            items = []
            for r in rows:
                d = dict(r)
                d["cwes"] = json.loads(d.get("cwes") or "[]")
                d["has_exploit"] = d["cve_id"] in exp_cves
                items.append(d)
            return {"total": total, "items": items}
        finally:
            conn.close()


def upsert_cves(items: List[Dict[str, Any]], db_path: Optional[str] = None) -> int:
    if not items:
        return 0
    with _LOCK:
        conn = get_conn(db_path)
        try:
            now = utc_now_iso()
            kev_ids = {r[0] for r in conn.execute("SELECT cve_id FROM kevs").fetchall()}
            count = 0
            for item in items:
                cve_id = item["cve_id"]
                in_kev = 1 if (cve_id in kev_ids or item.get("in_kev")) else 0
                conn.execute(
                    """
                    INSERT INTO cves
                        (cve_id, published, last_modified, description, cvss_score, severity,
                         vector, epss_score, epss_percentile, references_json, in_kev, fetched_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cve_id) DO UPDATE SET
                        last_modified=excluded.last_modified,
                        description=CASE WHEN excluded.description != '' THEN excluded.description ELSE cves.description END,
                        cvss_score=CASE WHEN excluded.cvss_score > 0 THEN excluded.cvss_score ELSE cves.cvss_score END,
                        severity=CASE WHEN excluded.severity != 'UNKNOWN' THEN excluded.severity ELSE cves.severity END,
                        vector=CASE WHEN excluded.vector != '' THEN excluded.vector ELSE cves.vector END,
                        epss_score=COALESCE(excluded.epss_score, cves.epss_score),
                        epss_percentile=COALESCE(excluded.epss_percentile, cves.epss_percentile),
                        references_json=excluded.references_json,
                        in_kev=MAX(cves.in_kev, excluded.in_kev),
                        fetched_at=excluded.fetched_at
                    """,
                    (
                        cve_id,
                        item.get("published", ""),
                        item.get("last_modified", ""),
                        item.get("description", ""),
                        float(item.get("cvss_score") or 0.0),
                        item.get("severity", "UNKNOWN"),
                        item.get("vector", ""),
                        item.get("epss_score"),
                        item.get("epss_percentile"),
                        json.dumps(item.get("references", [])),
                        in_kev,
                        now,
                    ),
                )
                count += 1
            conn.commit()
            return count
        finally:
            conn.close()


def query_cves(
    q: str = "",
    severity: str = "",
    limit: int = 80,
    offset: int = 0,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            where = []
            params: List[Any] = []
            if q:
                where.append("(cve_id LIKE ? OR description LIKE ?)")
                like = f"%{q}%"
                params.extend([like, like])
            if severity:
                where.append("UPPER(severity) = UPPER(?)")
                params.append(severity)
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            total = conn.execute(f"SELECT COUNT(*) FROM cves{clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM cves{clause} ORDER BY published DESC, cvss_score DESC LIMIT ? OFFSET ?",
                params + [limit, offset],
            ).fetchall()
            exp_cves = {
                r[0] for r in conn.execute("SELECT DISTINCT cve_id FROM exploits WHERE cve_id != ''").fetchall()
            }
            items = []
            for r in rows:
                d = dict(r)
                d["references"] = json.loads(d.pop("references_json", "[]") or "[]")
                d["has_exploit"] = d["cve_id"] in exp_cves
                items.append(d)
            return {"total": total, "items": items}
        finally:
            conn.close()


# ---- Ransomware Victims ----
def upsert_ransomware_victims(items: List[Dict[str, Any]], db_path: Optional[str] = None) -> int:
    if not items:
        return 0
    with _LOCK:
        conn = get_conn(db_path)
        try:
            now = utc_now_iso()
            count = 0
            for item in items:
                conn.execute(
                    """
                    INSERT INTO ransomware_victims
                        (id, victim_name, group_name, country, sector, discovered, published,
                         website, description, source_url, fetched_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        country=CASE WHEN excluded.country != '' THEN excluded.country ELSE ransomware_victims.country END,
                        sector=CASE WHEN excluded.sector != '' THEN excluded.sector ELSE ransomware_victims.sector END,
                        description=CASE WHEN excluded.description != '' THEN excluded.description ELSE ransomware_victims.description END,
                        fetched_at=excluded.fetched_at
                    """,
                    (
                        item["id"],
                        item["victim_name"],
                        item["group_name"],
                        item.get("country", ""),
                        item.get("sector", ""),
                        item.get("discovered", ""),
                        item.get("published", now),
                        item.get("website", ""),
                        item.get("description", ""),
                        item.get("source_url", ""),
                        now,
                    ),
                )
                count += 1
            conn.commit()
            return count
        finally:
            conn.close()


def query_ransomware(
    q: str = "",
    group: str = "",
    country: str = "",
    sector: str = "",
    limit: int = 100,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            where = []
            params: List[Any] = []
            if q:
                where.append("(victim_name LIKE ? OR group_name LIKE ? OR sector LIKE ? OR description LIKE ? OR website LIKE ?)")
                like = f"%{q}%"
                params.extend([like, like, like, like, like])
            if group:
                where.append("LOWER(group_name) = LOWER(?)")
                params.append(group)
            if country:
                where.append("UPPER(country) = UPPER(?)")
                params.append(country)
            if sector:
                where.append("LOWER(sector) LIKE LOWER(?)")
                params.append(f"%{sector}%")
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            total = conn.execute(f"SELECT COUNT(*) FROM ransomware_victims{clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM ransomware_victims{clause} ORDER BY published DESC, discovered DESC LIMIT ?",
                params + [limit],
            ).fetchall()
            top_groups = [
                {"label": r["group_name"], "count": r["c"]}
                for r in conn.execute(
                    "SELECT group_name, COUNT(*) as c FROM ransomware_victims GROUP BY group_name ORDER BY c DESC LIMIT 10"
                ).fetchall()
            ]
            top_sectors = [
                {"label": r["sector"], "count": r["c"]}
                for r in conn.execute(
                    "SELECT sector, COUNT(*) as c FROM ransomware_victims WHERE sector != '' AND LOWER(sector) != 'not found' GROUP BY sector ORDER BY c DESC LIMIT 8"
                ).fetchall()
            ]
            return {
                "total": total,
                "items": [dict(r) for r in rows],
                "top_groups": top_groups,
                "top_sectors": top_sectors,
            }
        finally:
            conn.close()


# ---- Exploits & PoCs ----
def upsert_exploits(items: List[Dict[str, Any]], db_path: Optional[str] = None) -> int:
    if not items:
        return 0
    with _LOCK:
        conn = get_conn(db_path)
        try:
            now = utc_now_iso()
            count = 0
            for item in items:
                conn.execute(
                    """
                    INSERT INTO exploits
                        (id, cve_id, title, url, source, stars, published, description, fetched_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        stars=MAX(exploits.stars, excluded.stars),
                        description=CASE WHEN excluded.description != '' THEN excluded.description ELSE exploits.description END,
                        fetched_at=excluded.fetched_at
                    """,
                    (
                        item["id"],
                        item.get("cve_id", ""),
                        item["title"],
                        item["url"],
                        item["source"],
                        int(item.get("stars", 0)),
                        item.get("published", now),
                        item.get("description", ""),
                        now,
                    ),
                )
                count += 1
            conn.commit()
            return count
        finally:
            conn.close()


def query_exploits(
    q: str = "", source: str = "", cve_id: str = "", limit: int = 80, db_path: Optional[str] = None
) -> Dict[str, Any]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            where = []
            params: List[Any] = []
            if q:
                where.append("(cve_id LIKE ? OR title LIKE ? OR description LIKE ?)")
                like = f"%{q}%"
                params.extend([like, like, like])
            if source:
                where.append("source = ?")
                params.append(source)
            if cve_id:
                where.append("UPPER(cve_id) = UPPER(?)")
                params.append(cve_id)
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            total = conn.execute(f"SELECT COUNT(*) FROM exploits{clause}", params).fetchone()[0]
            rows = conn.execute(
                f"SELECT * FROM exploits{clause} ORDER BY published DESC, stars DESC LIMIT ?",
                params + [limit],
            ).fetchall()
            return {"total": total, "items": [dict(r) for r in rows]}
        finally:
            conn.close()


# ---- Alert Rules & Hits ----
def list_alert_rules(db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            rows = conn.execute("SELECT * FROM alert_rules ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def add_alert_rule(data: Dict[str, Any], db_path: Optional[str] = None) -> int:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            cur = conn.execute(
                """
                INSERT INTO alert_rules (name, keyword, scope, severity, notify_webhook, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data.get("name", "").strip() or data.get("keyword", "").strip(),
                    data.get("keyword", "").strip(),
                    data.get("scope", "all"),
                    data.get("severity", "HIGH"),
                    1 if data.get("notify_webhook", True) else 0,
                    1,
                    utc_now_iso(),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)
        finally:
            conn.close()


def toggle_alert_rule(rule_id: int, enabled: int, db_path: Optional[str] = None) -> bool:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            cur = conn.execute("UPDATE alert_rules SET enabled = ? WHERE id = ?", (enabled, rule_id))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def delete_alert_rule(rule_id: int, db_path: Optional[str] = None) -> bool:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            conn.execute("DELETE FROM alert_hits WHERE rule_id = ?", (rule_id,))
            cur = conn.execute("DELETE FROM alert_rules WHERE id = ?", (rule_id,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def list_alert_hits(unacked_only: bool = False, limit: int = 100, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            clause = " WHERE acknowledged = 0" if unacked_only else ""
            rows = conn.execute(
                f"SELECT * FROM alert_hits{clause} ORDER BY created_at DESC, id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def record_alert_hit(
    rule_id: int,
    rule_name: str,
    severity: str,
    item_type: str,
    item_ref: str,
    title: str,
    matched_text: str,
    db_path: Optional[str] = None,
) -> bool:
    """Insert a deduplicated alert hit. Returns True if this is a brand-new hit."""
    with _LOCK:
        conn = get_conn(db_path)
        try:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO alert_hits
                    (rule_id, rule_name, severity, item_type, item_ref, title, matched_text, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (rule_id, rule_name, severity, item_type, item_ref, title[:220], matched_text[:280], utc_now_iso()),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def ack_alert_hit(hit_id: Optional[int] = None, db_path: Optional[str] = None) -> None:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            if hit_id is None:
                conn.execute("UPDATE alert_hits SET acknowledged = 1")
            else:
                conn.execute("UPDATE alert_hits SET acknowledged = 1 WHERE id = ?", (hit_id,))
            conn.commit()
        finally:
            conn.close()


# ---- Watchlist & History ----
def list_watchlist(q: str = "", item_type: str = "", db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            where = []
            params: List[Any] = []
            if q:
                where.append("(indicator LIKE ? OR title LIKE ? OR notes LIKE ? OR tags LIKE ?)")
                like = f"%{q}%"
                params.extend([like, like, like, like])
            if item_type:
                where.append("item_type = ?")
                params.append(item_type)
            clause = (" WHERE " + " AND ".join(where)) if where else ""
            rows = conn.execute(
                f"SELECT * FROM watchlist{clause} ORDER BY updated_at DESC", params
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["tags"] = json.loads(d.get("tags") or "[]")
                d["metadata"] = json.loads(d.get("metadata") or "{}")
                out.append(d)
            return out
        finally:
            conn.close()


def add_watchlist_item(data: Dict[str, Any], db_path: Optional[str] = None) -> int:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            now = utc_now_iso()
            cur = conn.execute(
                """
                INSERT INTO watchlist
                    (item_type, indicator, title, tlp, severity, tags, notes, metadata, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    data.get("item_type", "ioc"),
                    data.get("indicator", "").strip(),
                    data.get("title", "").strip(),
                    data.get("tlp", "TLP:GREEN"),
                    data.get("severity", "MEDIUM"),
                    json.dumps(data.get("tags", [])),
                    data.get("notes", ""),
                    json.dumps(data.get("metadata", {})),
                    now,
                    now,
                ),
            )
            conn.commit()
            return int(cur.lastrowid)
        finally:
            conn.close()


def update_watchlist_item(item_id: int, data: Dict[str, Any], db_path: Optional[str] = None) -> bool:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            existing = conn.execute("SELECT * FROM watchlist WHERE id = ?", (item_id,)).fetchone()
            if not existing:
                return False
            now = utc_now_iso()
            conn.execute(
                """
                UPDATE watchlist
                SET title = ?, tlp = ?, severity = ?, tags = ?, notes = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    data.get("title", existing["title"]),
                    data.get("tlp", existing["tlp"]),
                    data.get("severity", existing["severity"]),
                    json.dumps(data["tags"]) if "tags" in data else existing["tags"],
                    data.get("notes", existing["notes"]),
                    now,
                    item_id,
                ),
            )
            conn.commit()
            return True
        finally:
            conn.close()


def delete_watchlist_item(item_id: int, db_path: Optional[str] = None) -> bool:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            cur = conn.execute("DELETE FROM watchlist WHERE id = ?", (item_id,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


def record_lookup(
    indicator: str, indicator_type: str, summary: str, result: Dict[str, Any], db_path: Optional[str] = None
) -> None:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            conn.execute(
                """
                INSERT INTO lookup_history (indicator, indicator_type, summary, result_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (indicator, indicator_type, summary, json.dumps(result), utc_now_iso()),
            )
            conn.execute(
                """
                DELETE FROM lookup_history
                WHERE id NOT IN (SELECT id FROM lookup_history ORDER BY id DESC LIMIT 100)
                """
            )
            conn.commit()
        finally:
            conn.close()


def get_lookup_history(limit: int = 20, db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            rows = conn.execute(
                "SELECT id, indicator, indicator_type, summary, created_at FROM lookup_history ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def get_dashboard_stats(db_path: Optional[str] = None) -> Dict[str, Any]:
    with _LOCK:
        conn = get_conn(db_path)
        try:
            news_total = conn.execute("SELECT COUNT(*) FROM news_items").fetchone()[0]
            ioc_total = conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
            kev_total = conn.execute("SELECT COUNT(*) FROM kevs").fetchone()[0]
            kev_ransomware = conn.execute(
                "SELECT COUNT(*) FROM kevs WHERE LOWER(ransomware_use) = 'known'"
            ).fetchone()[0]
            cve_total = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
            cve_critical = conn.execute(
                "SELECT COUNT(*) FROM cves WHERE UPPER(severity) = 'CRITICAL' OR cvss_score >= 9.0"
            ).fetchone()[0]
            ransom_total = conn.execute("SELECT COUNT(*) FROM ransomware_victims").fetchone()[0]
            exploit_total = conn.execute("SELECT COUNT(*) FROM exploits").fetchone()[0]
            watchlist_total = conn.execute("SELECT COUNT(*) FROM watchlist").fetchone()[0]
            alerts_unacked = conn.execute(
                "SELECT COUNT(*) FROM alert_hits WHERE acknowledged = 0"
            ).fetchone()[0]

            ioc_by_type = [
                {"label": r["ioc_type"], "count": r["c"]}
                for r in conn.execute(
                    "SELECT ioc_type, COUNT(*) as c FROM iocs GROUP BY ioc_type ORDER BY c DESC"
                ).fetchall()
            ]
            top_malware = [
                {"label": r["malware"], "count": r["c"]}
                for r in conn.execute(
                    """
                    SELECT malware, COUNT(*) as c FROM iocs
                    WHERE malware != '' AND LOWER(malware) != 'unknown'
                    GROUP BY malware ORDER BY c DESC LIMIT 8
                    """
                ).fetchall()
            ]
            cve_by_severity = [
                {"label": r["severity"], "count": r["c"]}
                for r in conn.execute(
                    "SELECT severity, COUNT(*) as c FROM cves GROUP BY severity ORDER BY c DESC"
                ).fetchall()
            ]
            news_by_source = [
                {"label": r["source_name"], "count": r["c"]}
                for r in conn.execute(
                    "SELECT source_name, COUNT(*) as c FROM news_items GROUP BY source_name ORDER BY c DESC LIMIT 8"
                ).fetchall()
            ]
            top_ransom_groups = [
                {"label": r["group_name"], "count": r["c"]}
                for r in conn.execute(
                    "SELECT group_name, COUNT(*) as c FROM ransomware_victims GROUP BY group_name ORDER BY c DESC LIMIT 7"
                ).fetchall()
            ]
            feeds = [dict(r) for r in conn.execute("SELECT * FROM feeds ORDER BY kind, name").fetchall()]
            feeds_ok = sum(1 for f in feeds if f["last_status"] == "ok")
            feeds_enabled = sum(1 for f in feeds if f["enabled"])

            recent_news = []
            for r in conn.execute("SELECT * FROM news_items ORDER BY published DESC LIMIT 8").fetchall():
                d = dict(r)
                d["tags"] = json.loads(d.get("tags") or "[]")
                d["cves"] = json.loads(d.get("cves") or "[]")
                recent_news.append(d)

            recent_iocs = []
            for r in conn.execute("SELECT * FROM iocs ORDER BY first_seen DESC, fetched_at DESC LIMIT 10").fetchall():
                d = dict(r)
                d["tags"] = json.loads(d.get("tags") or "[]")
                recent_iocs.append(d)

            recent_kevs = []
            for r in conn.execute("SELECT * FROM kevs ORDER BY date_added DESC LIMIT 6").fetchall():
                d = dict(r)
                d["cwes"] = json.loads(d.get("cwes") or "[]")
                recent_kevs.append(d)

            recent_ransomware = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM ransomware_victims ORDER BY published DESC, discovered DESC LIMIT 6"
                ).fetchall()
            ]
            recent_exploits = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM exploits ORDER BY published DESC, stars DESC LIMIT 6"
                ).fetchall()
            ]

            return {
                "counts": {
                    "news": news_total,
                    "iocs": ioc_total,
                    "kevs": kev_total,
                    "kev_ransomware": kev_ransomware,
                    "cves": cve_total,
                    "cve_critical": cve_critical,
                    "ransomware": ransom_total,
                    "exploits": exploit_total,
                    "watchlist": watchlist_total,
                    "alerts_unacked": alerts_unacked,
                    "feeds_ok": feeds_ok,
                    "feeds_enabled": feeds_enabled,
                },
                "breakdowns": {
                    "ioc_by_type": ioc_by_type,
                    "top_malware": top_malware,
                    "cve_by_severity": cve_by_severity,
                    "news_by_source": news_by_source,
                    "top_ransom_groups": top_ransom_groups,
                },
                "recent_news": recent_news,
                "recent_iocs": recent_iocs,
                "recent_kevs": recent_kevs,
                "recent_ransomware": recent_ransomware,
                "recent_exploits": recent_exploits,
                "feeds": feeds,
            }
        finally:
            conn.close()
