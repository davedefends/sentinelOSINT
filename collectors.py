"""
SentinelOSINT — Concurrent Threat Intel & Security News Feed Collectors.
Ingests RSS/Atom security news, abuse.ch IOC feeds, CISA KEV, NVD/CIRCL CVEs,
and FIRST EPSS scores into SQLite.
"""

import csv
import email.utils
import hashlib
import html
import io
import json
import re
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import db
import osint_engine

USER_AGENT = "SentinelOSINT/1.0 (+local-security-workbench)"

TAG_KEYWORDS = {
    "Ransomware": ["ransomware", "lockbit", "blackcat", "clop", "akira", "play ransomware", "extortion", "ransomhub"],
    "Zero-Day": ["zero-day", "0-day", "zero day", "actively exploited", "in-the-wild"],
    "APT / Nation-State": ["apt", "lazarus", "cozy bear", "fancy bear", "volt typhoon", "salt typhoon", "nation-state", "espionage", "sandworm", "kimsuky"],
    "Vulnerability": ["cve-", "vulnerability", "rce", "remote code execution", "privilege escalation", "patch tuesday", "flaw", "buffer overflow", "sql injection"],
    "Malware": ["malware", "trojan", "infostealer", "stealer", "botnet", "rat ", "backdoor", "loader", "lumma", "redline", "cobalt strike"],
    "Phishing": ["phishing", "credential", "smishing", "vishing", "social engineering", "bec", "aitm"],
    "Data Breach": ["data breach", "leaked", "exposed database", "stolen data", "records exposed", "compromised"],
    "Supply Chain": ["supply chain", "npm", "pypi", "package", "dependency", "compromised library", "typosquat"],
    "Cloud / Identity": ["aws", "azure", "gcp", "okta", "entra", "active directory", "kubernetes", "docker", "iam", "oauth"],
}

_SYNC_LOCK = threading.Lock()
_SYNC_STATE: Dict[str, Any] = {
    "running": False,
    "last_run": None,
    "last_summary": {},
}


def get_sync_state() -> Dict[str, Any]:
    return dict(_SYNC_STATE)


def fetch_url_text(
    url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 18
) -> Tuple[Optional[str], Optional[str]]:
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            data = resp.read()
            return data.decode("utf-8", errors="replace"), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.reason}"
    except Exception as e:
        return None, str(e)


def strip_html(raw: str) -> str:
    if not raw:
        return ""
    s = html.unescape(raw)
    s = re.sub(r"<script[^>]*>.*?</script>", " ", s, flags=re.IGNORECASE | re.DOTALL)
    s = re.sub(r"<style[^>]*>.*?</style>", " ", s, flags=re.IGNORECASE | re.DOTALL)
    s = re.sub(r"<[^>]+>", " ", s)
    s = re.sub(r"\s+", " ", s).strip()
    return s


def normalize_date(raw: Optional[str]) -> str:
    if not raw:
        return db.utc_now_iso()
    s = raw.strip()
    # Try RFC 2822 (RSS pubDate)
    try:
        dt = email.utils.parsedate_to_datetime(s)
        if dt is not None:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except Exception:
        pass
    # Try ISO 8601 variants
    cleaned = s.replace("Z", "+00:00")
    for fmt in (
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%dT%H:%M:%S.%f%z",
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ):
        try:
            dt = datetime.strptime(cleaned, fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except Exception:
            continue
    return db.utc_now_iso()


def auto_tag_text(title: str, summary: str) -> Tuple[List[str], List[str]]:
    blob = f"{title} {summary}"
    lower = blob.lower()
    tags = []
    for tag, kws in TAG_KEYWORDS.items():
        if any(kw in lower for kw in kws):
            tags.append(tag)
    cves = sorted(set(m.upper() for m in osint_engine.RE_CVE.findall(blob)))
    if cves and "Vulnerability" not in tags:
        tags.append("Vulnerability")
    return tags, cves


def _local_tag(tag_name: str) -> str:
    return tag_name.split("}", 1)[-1].lower() if "}" in tag_name else tag_name.lower()


def parse_rss_or_atom(xml_text: str, source_id: str, source_name: str) -> List[Dict[str, Any]]:
    """Parse RSS 2.0 or Atom XML into normalized news_items dicts."""
    items: List[Dict[str, Any]] = []
    # Sanitize stray control chars
    xml_clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", xml_text).strip()
    root = ET.fromstring(xml_clean)
    root_name = _local_tag(root.tag)

    entries = []
    if root_name == "feed":
        entries = [el for el in root if _local_tag(el.tag) == "entry"]
    else:
        channel = next((el for el in root if _local_tag(el.tag) == "channel"), root)
        entries = [el for el in channel if _local_tag(el.tag) == "item"]

    for entry in entries[:45]:
        title = ""
        link = ""
        summary = ""
        pub = ""
        for child in entry:
            cname = _local_tag(child.tag)
            text = (child.text or "").strip()
            if cname == "title" and not title:
                title = strip_html(text)
            elif cname == "link":
                href = child.attrib.get("href", "").strip()
                rel = child.attrib.get("rel", "alternate")
                if href and (not link or rel == "alternate"):
                    link = href
                elif text and not link:
                    link = text
            elif cname in ("description", "summary", "content", "encoded") and not summary:
                summary = strip_html(text)
            elif cname in ("pubdate", "published", "updated", "date") and not pub:
                pub = text

        if not title or not link:
            continue
        summary = summary[:480] + ("..." if len(summary) > 480 else "")
        tags, cves = auto_tag_text(title, summary)
        nid = hashlib.sha256(f"{source_id}|{link}".encode("utf-8")).hexdigest()[:24]
        items.append(
            {
                "id": nid,
                "source_id": source_id,
                "source_name": source_name,
                "title": title,
                "link": link,
                "summary": summary,
                "published": normalize_date(pub),
                "tags": tags,
                "cves": cves,
            }
        )
    return items


def sync_news_feed(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=15)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    try:
        items = parse_rss_or_atom(raw, feed["id"], feed["name"])
        count = db.upsert_news_items(items, db_path=db_path)
        db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
        return {"id": feed["id"], "status": "ok", "count": count}
    except Exception as e:
        db.update_feed_status(feed["id"], "error", 0, str(e), db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": str(e), "count": 0}


def _make_ioc_id(value: str, source: str) -> str:
    return hashlib.sha256(f"{source}|{value}".encode("utf-8")).hexdigest()[:24]


def sync_urlhaus(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=20)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    lines = [ln for ln in raw.splitlines() if ln.strip() and not ln.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(lines[:180])))
    items = []
    for row in reader:
        if len(row) < 7:
            continue
        # id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
        url_val = row[2].strip()
        if not url_val.startswith("http"):
            continue
        status = row[3].strip()
        threat = row[5].strip() or "malware_download"
        tags = [t.strip() for t in row[6].split(",") if t.strip() and t.strip().lower() != "none"]
        if status:
            tags.append(status)
        ref = row[7].strip() if len(row) > 7 else ""
        malware = tags[0] if tags else ""
        items.append(
            {
                "id": _make_ioc_id(url_val, "URLhaus"),
                "value": url_val,
                "ioc_type": "url",
                "source": "URLhaus",
                "malware": malware,
                "threat_type": threat,
                "confidence": 90 if status == "online" else 75,
                "tags": tags[:6],
                "reference": ref,
                "first_seen": normalize_date(row[1]),
            }
        )
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_threatfox(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=20)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    lines = [ln for ln in raw.splitlines() if ln.strip() and not ln.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(lines[:200])), skipinitialspace=True)
    items = []
    for row in reader:
        if len(row) < 9:
            continue
        # first_seen_utc, ioc_id, ioc_value, ioc_type, threat_type, fk_malware, malware_alias, malware_printable, last_seen_utc, confidence_level, reference, tags, anonymous, reporter
        first_seen = row[0].strip()
        raw_val = row[2].strip()
        tf_type = row[3].strip().lower()
        threat_type = row[4].strip()
        malware = (row[7].strip() if len(row) > 7 and row[7].strip() else row[5].strip())
        conf = 75
        if len(row) > 9:
            try:
                conf = int(row[9].strip())
            except ValueError:
                conf = 75
        ref = row[10].strip() if len(row) > 10 else ""
        tags = []
        if len(row) > 11 and row[11].strip() and row[11].strip().lower() != "none":
            tags = [t.strip() for t in row[11].split(",") if t.strip()]

        val = raw_val
        if tf_type == "ip:port" and ":" in raw_val:
            val = raw_val.split(":", 1)[0]
            ioc_type = "ip"
        elif tf_type == "domain":
            ioc_type = "domain"
        elif tf_type == "url":
            ioc_type = "url"
        elif tf_type in ("sha256_hash", "sha256"):
            ioc_type = "sha256"
        elif tf_type in ("md5_hash", "md5"):
            ioc_type = "md5"
        else:
            val, ioc_type = osint_engine.classify_indicator(raw_val)

        if not val or ioc_type == "unknown":
            continue
        items.append(
            {
                "id": _make_ioc_id(val, "ThreatFox"),
                "value": val,
                "ioc_type": ioc_type,
                "source": "ThreatFox",
                "malware": malware,
                "threat_type": threat_type,
                "confidence": conf,
                "tags": tags[:6],
                "reference": ref,
                "first_seen": normalize_date(first_seen),
            }
        )
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_feodotracker(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=18)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    try:
        data = json.loads(raw)
        if not isinstance(data, list):
            data = []
    except Exception as e:
        db.update_feed_status(feed["id"], "error", 0, str(e), db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": str(e), "count": 0}

    items = []
    for entry in data[:150]:
        ip = str(entry.get("ip_address", "")).strip()
        if not ip:
            continue
        malware = str(entry.get("malware", "") or "Botnet C2").strip()
        port = entry.get("port")
        country = entry.get("country") or ""
        tags = ["botnet_c2"]
        if port:
            tags.append(f"port:{port}")
        if country:
            tags.append(f"cc:{country}")
        items.append(
            {
                "id": _make_ioc_id(ip, "FeodoTracker"),
                "value": ip,
                "ioc_type": "ip",
                "source": "FeodoTracker",
                "malware": malware,
                "threat_type": "botnet_cc",
                "confidence": 92 if entry.get("status") == "online" else 80,
                "tags": tags,
                "reference": "https://feodotracker.abuse.ch/",
                "first_seen": normalize_date(entry.get("first_seen")),
            }
        )
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_sslbl(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=18)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    lines = [ln for ln in raw.splitlines() if ln.strip() and not ln.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(lines[:120])))
    items = []
    for row in reader:
        if len(row) < 2:
            continue
        first_seen = row[0].strip()
        ip = row[1].strip()
        port = row[2].strip() if len(row) > 2 else ""
        if not osint_engine.RE_IPV4.fullmatch(ip):
            continue
        tags = ["ssl_blacklist", "c2"]
        if port:
            tags.append(f"port:{port}")
        items.append(
            {
                "id": _make_ioc_id(ip, "SSLBL"),
                "value": ip,
                "ioc_type": "ip",
                "source": "SSLBL",
                "malware": "Malicious SSL C2",
                "threat_type": "c2_server",
                "confidence": 85,
                "tags": tags,
                "reference": "https://sslbl.abuse.ch/",
                "first_seen": normalize_date(first_seen),
            }
        )
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_malwarebazaar(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=20)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    lines = [ln for ln in raw.splitlines() if ln.strip() and not ln.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(lines[:150])), skipinitialspace=True)
    items = []
    for row in reader:
        if len(row) < 9:
            continue
        # first_seen_utc, sha256_hash, md5_hash, sha1_hash, reporter, file_name, file_type_guess, mime_type, signature, ...
        first_seen = row[0].strip()
        sha256 = row[1].strip().lower()
        if not osint_engine.RE_SHA256.fullmatch(sha256):
            continue
        file_name = row[5].strip() if len(row) > 5 else ""
        file_type = row[6].strip() if len(row) > 6 else ""
        signature = row[8].strip() if len(row) > 8 and row[8].strip().lower() != "n/a" else ""
        tags = []
        if file_type and file_type.lower() != "n/a":
            tags.append(file_type)
        if file_name and file_name.lower() != "n/a":
            tags.append(file_name[:40])
        items.append(
            {
                "id": _make_ioc_id(sha256, "MalwareBazaar"),
                "value": sha256,
                "ioc_type": "sha256",
                "source": "MalwareBazaar",
                "malware": signature or "Malware Sample",
                "threat_type": "payload_hash",
                "confidence": 95,
                "tags": tags[:5],
                "reference": f"https://bazaar.abuse.ch/sample/{sha256}/",
                "first_seen": normalize_date(first_seen),
            }
        )
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_cisa_kev(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=22)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    try:
        data = json.loads(raw)
        vulns = data.get("vulnerabilities") or []
    except Exception as e:
        db.update_feed_status(feed["id"], "error", 0, str(e), db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": str(e), "count": 0}

    items = []
    for v in vulns:
        cve_id = v.get("cveID", "").strip()
        if not cve_id:
            continue
        items.append(
            {
                "cve_id": cve_id,
                "vendor": v.get("vendorProject", ""),
                "product": v.get("product", ""),
                "vulnerability_name": v.get("vulnerabilityName", ""),
                "date_added": v.get("dateAdded", ""),
                "due_date": v.get("dueDate", ""),
                "short_description": v.get("shortDescription", ""),
                "required_action": v.get("requiredAction", ""),
                "ransomware_use": v.get("knownRansomwareCampaignUse", "Unknown"),
                "notes": v.get("notes", ""),
                "cwes": v.get("cwes") or [],
            }
        )
    count = db.upsert_kevs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def _enrich_cves_with_epss(items: List[Dict[str, Any]]) -> None:
    cve_ids = [it["cve_id"] for it in items[:40] if it.get("cve_id")]
    if not cve_ids:
        return
    url = "https://api.first.org/data/v1/epss?cve=" + ",".join(cve_ids)
    data, err = osint_engine.http_get_json(url, timeout=10)
    if err or not isinstance(data, dict):
        return
    epss_map = {}
    for row in data.get("data") or []:
        cid = row.get("cve")
        if cid:
            try:
                epss_map[cid] = (float(row.get("epss", 0)), float(row.get("percentile", 0)))
            except Exception:
                pass
    for it in items:
        if it["cve_id"] in epss_map:
            it["epss_score"], it["epss_percentile"] = epss_map[it["cve_id"]]


def sync_openphish(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=18)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    now = db.utc_now_iso()
    items = []
    for ln in raw.splitlines()[:150]:
        u = ln.strip()
        if not u.startswith(("http://", "https://")):
            continue
        items.append(
            {
                "id": _make_ioc_id(u, "OpenPhish"),
                "value": u,
                "ioc_type": "url",
                "source": "OpenPhish",
                "malware": "Phishing Kit",
                "threat_type": "phishing_url",
                "confidence": 88,
                "tags": ["phishing", "active"],
                "reference": "https://openphish.com/",
                "first_seen": now,
            }
        )
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_threatview_domains(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=18)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    now = db.utc_now_iso()
    items = []
    for ln in raw.splitlines():
        d = ln.strip().lower()
        if not d or d.startswith("#") or "." not in d:
            continue
        items.append(
            {
                "id": _make_ioc_id(d, "ThreatView"),
                "value": d,
                "ioc_type": "domain",
                "source": "ThreatView",
                "malware": "Malicious Domain",
                "threat_type": "c2_or_phishing",
                "confidence": 85,
                "tags": ["high-confidence", "domain"],
                "reference": "https://threatview.io/",
                "first_seen": now,
            }
        )
        if len(items) >= 150:
            break
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_plain_ip_list(
    feed: Dict[str, Any],
    source_label: str,
    malware_label: str,
    threat_type: str,
    tags: List[str],
    confidence: int = 80,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=18)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    now = db.utc_now_iso()
    items = []
    for ln in raw.splitlines():
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        ip = s.split()[0]
        if not osint_engine.RE_IPV4.fullmatch(ip):
            continue
        items.append(
            {
                "id": _make_ioc_id(ip, source_label),
                "value": ip,
                "ioc_type": "ip",
                "source": source_label,
                "malware": malware_label,
                "threat_type": threat_type,
                "confidence": confidence,
                "tags": tags,
                "reference": feed["url"],
                "first_seen": now,
            }
        )
        if len(items) >= 120:
            break
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_threatview_md5(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=18)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    now = db.utc_now_iso()
    items = []
    for ln in raw.splitlines():
        h = ln.strip().lower()
        if not osint_engine.RE_MD5.fullmatch(h):
            continue
        items.append(
            {
                "id": _make_ioc_id(h, "ThreatView"),
                "value": h,
                "ioc_type": "md5",
                "source": "ThreatView",
                "malware": "Malware Payload",
                "threat_type": "malware_hash",
                "confidence": 85,
                "tags": ["hash", "malware"],
                "reference": "https://threatview.io/",
                "first_seen": now,
            }
        )
        if len(items) >= 120:
            break
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_tor_exits(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=18)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    now = db.utc_now_iso()
    items = []
    for ln in raw.splitlines():
        ip = ln.strip()
        if not osint_engine.RE_IPV4.fullmatch(ip):
            continue
        items.append(
            {
                "id": _make_ioc_id(ip, "TorExit"),
                "value": ip,
                "ioc_type": "ip",
                "source": "TorExit",
                "malware": "Tor Exit Node",
                "threat_type": "anonymizer",
                "confidence": 95,
                "tags": ["tor_exit", "anonymizer"],
                "reference": "https://check.torproject.org/",
                "first_seen": now,
            }
        )
        if len(items) >= 250:
            break
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_spamhaus_drop(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=18)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    now = db.utc_now_iso()
    items = []
    for ln in raw.splitlines():
        s = ln.strip()
        if not s or s.startswith(";"):
            continue
        parts = s.split(";")
        cidr = parts[0].strip()
        sbl = parts[1].strip() if len(parts) > 1 else ""
        if "/" not in cidr:
            continue
        items.append(
            {
                "id": _make_ioc_id(cidr, "SpamhausDROP"),
                "value": cidr,
                "ioc_type": "cidr",
                "source": "SpamhausDROP",
                "malware": "Hijacked / Criminal Netblock",
                "threat_type": "spamhaus_drop",
                "confidence": 98,
                "tags": ["spamhaus_drop", sbl] if sbl else ["spamhaus_drop"],
                "reference": "https://www.spamhaus.org/drop/",
                "first_seen": now,
            }
        )
        if len(items) >= 200:
            break
    count = db.upsert_iocs(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_ransomware_live(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=20)
    if err or not raw:
        raw, err = fetch_url_text("https://api.ransomware.live/recentvictims", timeout=18)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    try:
        arr = json.loads(raw)
        if not isinstance(arr, list):
            arr = []
    except Exception as e:
        db.update_feed_status(feed["id"], "error", 0, str(e), db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": str(e), "count": 0}

    items = []
    for entry in arr[:120]:
        victim = str(entry.get("victim") or entry.get("post_title") or "").strip()
        group = str(entry.get("group") or entry.get("group_name") or "Unknown").strip()
        if not victim:
            continue
        pub = normalize_date(entry.get("attackdate") or entry.get("published") or entry.get("discovered"))
        disc = normalize_date(entry.get("discovered") or entry.get("attackdate"))
        vid = hashlib.sha256(f"{group}|{victim}".encode("utf-8")).hexdigest()[:24]
        items.append(
            {
                "id": vid,
                "victim_name": victim[:180],
                "group_name": group[:80],
                "country": str(entry.get("country") or "").strip().upper()[:8],
                "sector": str(entry.get("activity") or entry.get("sector") or "").strip()[:80],
                "discovered": disc,
                "published": pub,
                "website": str(entry.get("website") or entry.get("domain") or "").strip()[:160],
                "description": strip_html(str(entry.get("description") or ""))[:400],
                "source_url": str(entry.get("permalink") or entry.get("post_url") or "https://www.ransomware.live/").strip(),
            }
        )
    count = db.upsert_ransomware_victims(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_exploitdb_rss(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(feed["url"], timeout=18)
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    try:
        parsed = parse_rss_or_atom(raw, feed["id"], "Exploit-DB")
    except Exception as e:
        db.update_feed_status(feed["id"], "error", 0, str(e), db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": str(e), "count": 0}
    items = []
    for it in parsed[:45]:
        cve = it["cves"][0] if it["cves"] else ""
        items.append(
            {
                "id": hashlib.sha256(f"edb|{it['link']}".encode()).hexdigest()[:24],
                "cve_id": cve,
                "title": it["title"][:200],
                "url": it["link"],
                "source": "Exploit-DB",
                "stars": 0,
                "published": it["published"],
                "description": it["summary"][:320],
            }
        )
    count = db.upsert_exploits(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_github_pocs(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    raw, err = fetch_url_text(
        feed["url"], headers={"Accept": "application/vnd.github+json"}, timeout=18
    )
    if err or not raw:
        db.update_feed_status(feed["id"], "error", 0, err or "Empty response", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}
    try:
        data = json.loads(raw)
        repos = data.get("items") or []
    except Exception as e:
        db.update_feed_status(feed["id"], "error", 0, str(e), db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": str(e), "count": 0}

    items = []
    for r in repos[:30]:
        full_name = r.get("full_name", "")
        desc = r.get("description") or ""
        blob = f"{full_name} {desc}"
        cves = osint_engine.RE_CVE.findall(blob)
        cve_id = cves[0].upper() if cves else ""
        url = r.get("html_url", "")
        if not url:
            continue
        items.append(
            {
                "id": hashlib.sha256(f"gh|{url}".encode()).hexdigest()[:24],
                "cve_id": cve_id,
                "title": full_name[:180],
                "url": url,
                "source": "GitHub PoC",
                "stars": int(r.get("stargazers_count") or 0),
                "published": normalize_date(r.get("updated_at") or r.get("created_at")),
                "description": desc[:320],
            }
        )
    count = db.upsert_exploits(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_cves(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    settings = db.get_settings(db_path=db_path)
    headers = {}
    if settings.get("nvd_api_key"):
        headers["apiKey"] = settings["nvd_api_key"]

    # Query last 14 days so NVD returns brand-new recent CVEs instead of 1999 records
    now_dt = datetime.now(timezone.utc)
    start_dt = now_dt - timedelta(days=14)
    base_url = feed["url"].split("?", 1)[0]
    nvd_url = (
        f"{base_url}?pubStartDate={start_dt.strftime('%Y-%m-%dT%H:%M:%S.000')}"
        f"&pubEndDate={now_dt.strftime('%Y-%m-%dT%H:%M:%S.000')}&resultsPerPage=60"
    )

    items: List[Dict[str, Any]] = []
    raw, err = fetch_url_text(nvd_url, headers=headers, timeout=20)
    if not err and raw:
        try:
            data = json.loads(raw)
            for entry in data.get("vulnerabilities") or []:
                cve = entry.get("cve", {})
                cve_id = cve.get("id", "")
                if not cve_id:
                    continue
                descs = cve.get("descriptions") or []
                desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
                metrics = cve.get("metrics") or {}
                score, severity, vector = 0.0, "UNKNOWN", ""
                for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
                    mlist = metrics.get(mkey)
                    if mlist:
                        cvss = mlist[0].get("cvssData", {})
                        score = float(cvss.get("baseScore") or 0.0)
                        severity = (
                            cvss.get("baseSeverity")
                            or mlist[0].get("baseSeverity")
                            or "UNKNOWN"
                        )
                        if score >= 9.0:
                            severity = "CRITICAL"
                        elif severity == "UNKNOWN" and score > 0:
                            severity = "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
                        vector = cvss.get("vectorString", "")
                        break
                refs = [r.get("url") for r in (cve.get("references") or [])[:6] if r.get("url")]
                items.append(
                    {
                        "cve_id": cve_id,
                        "published": normalize_date(cve.get("published")),
                        "last_modified": normalize_date(cve.get("lastModified")),
                        "description": desc[:700],
                        "cvss_score": score,
                        "severity": severity,
                        "vector": vector,
                        "references": refs,
                    }
                )
        except Exception as e:
            err = str(e)

    # Fallback to CIRCL vulnerability-lookup CVE-only endpoint if NVD rate-limited
    if not items:
        fb_raw, fb_err = fetch_url_text(
            "https://vulnerability.circl.lu/api/vulnerability/last/60?source=cve", timeout=20
        )
        if not fb_err and fb_raw:
            try:
                arr = json.loads(fb_raw)
                if isinstance(arr, list):
                    for entry in arr:
                        meta = entry.get("cveMetadata") or {}
                        cve_id = meta.get("cveId") or entry.get("id") or ""
                        if not cve_id.startswith("CVE-"):
                            for al in entry.get("aliases") or []:
                                if isinstance(al, str) and al.startswith("CVE-"):
                                    cve_id = al
                                    break
                        if not cve_id.startswith("CVE-"):
                            continue
                        cna = (entry.get("containers") or {}).get("cna") or {}
                        descs = cna.get("descriptions") or []
                        desc = next((d.get("value", "") for d in descs if d.get("value")), "") or entry.get("summary", "") or entry.get("details", "")
                        score, severity, vector = 0.0, "UNKNOWN", ""
                        for m in cna.get("metrics") or []:
                            for k in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
                                if k in m:
                                    score = float(m[k].get("baseScore") or 0.0)
                                    severity = m[k].get("baseSeverity") or "UNKNOWN"
                                    if score >= 9.0:
                                        severity = "CRITICAL"
                                    vector = m[k].get("vectorString", "")
                                    break
                        refs = [r.get("url") for r in (cna.get("references") or [])[:6] if r.get("url")]
                        items.append(
                            {
                                "cve_id": cve_id,
                                "published": normalize_date(meta.get("datePublished") or entry.get("published")),
                                "last_modified": normalize_date(meta.get("dateUpdated") or entry.get("modified")),
                                "description": desc[:700],
                                "cvss_score": score,
                                "severity": severity,
                                "vector": vector,
                                "references": refs,
                            }
                        )
                    err = None
            except Exception as e:
                err = str(e)

    if not items:
        db.update_feed_status(feed["id"], "error", 0, err or "No CVEs fetched", db_path=db_path)
        return {"id": feed["id"], "status": "error", "error": err, "count": 0}

    _enrich_cves_with_epss(items)
    count = db.upsert_cves(items, db_path=db_path)
    db.update_feed_status(feed["id"], "ok", count, "", db_path=db_path)
    return {"id": feed["id"], "status": "ok", "count": count}


def sync_single_feed(feed: Dict[str, Any], db_path: Optional[str] = None) -> Dict[str, Any]:
    fid = feed["id"]
    kind = feed["kind"]
    if kind == "news":
        return sync_news_feed(feed, db_path=db_path)
    if fid == "openphish":
        return sync_openphish(feed, db_path=db_path)
    if fid == "threatview_domains":
        return sync_threatview_domains(feed, db_path=db_path)
    if fid == "threatview_md5":
        return sync_threatview_md5(feed, db_path=db_path)
    if fid == "tor_exits":
        return sync_tor_exits(feed, db_path=db_path)
    if fid == "spamhaus_drop":
        return sync_spamhaus_drop(feed, db_path=db_path)
    if fid == "ransomware_live":
        return sync_ransomware_live(feed, db_path=db_path)
    if fid == "exploitdb_rss":
        return sync_exploitdb_rss(feed, db_path=db_path)
    if fid == "github_pocs":
        return sync_github_pocs(feed, db_path=db_path)
    if fid == "et_compromised":
        return sync_plain_ip_list(
            feed,
            source_label="EmergingThreats",
            malware_label="Compromised Host",
            threat_type="attacker_ip",
            tags=["compromised", "scanner"],
            confidence=82,
            db_path=db_path,
        )
    if fid == "ipsum_l3":
        return sync_plain_ip_list(
            feed,
            source_label="IPsum",
            malware_label="Multi-Feed Malicious IP",
            threat_type="malicious_ip",
            tags=["multi-blocklist", "level-3+"],
            confidence=86,
            db_path=db_path,
        )
    if fid == "urlhaus":
        return sync_urlhaus(feed, db_path=db_path)
    if fid == "threatfox":
        return sync_threatfox(feed, db_path=db_path)
    if fid == "feodotracker":
        return sync_feodotracker(feed, db_path=db_path)
    if fid == "sslbl":
        return sync_sslbl(feed, db_path=db_path)
    if fid == "malwarebazaar":
        return sync_malwarebazaar(feed, db_path=db_path)
    if fid == "cisa_kev":
        return sync_cisa_kev(feed, db_path=db_path)
    if fid == "nvd_cves":
        return sync_cves(feed, db_path=db_path)
    # Generic custom feed fallback: treat as RSS news
    return sync_news_feed(feed, db_path=db_path)


def sync_all_feeds(
    kind: Optional[str] = None, db_path: Optional[str] = None
) -> Dict[str, Any]:
    if not _SYNC_LOCK.acquire(blocking=False):
        return {"status": "already_running", "results": []}
    _SYNC_STATE["running"] = True
    results = []
    try:
        feeds = [f for f in db.get_feeds(db_path=db_path, kind=kind) if f["enabled"]]
        with ThreadPoolExecutor(max_workers=8) as ex:
            futs = {ex.submit(sync_single_feed, f, db_path): f["id"] for f in feeds}
            for fut in as_completed(futs):
                try:
                    results.append(fut.result())
                except Exception as e:
                    results.append({"id": futs[fut], "status": "error", "error": str(e), "count": 0})
        ok_count = sum(1 for r in results if r.get("status") == "ok")
        total_items = sum(int(r.get("count", 0)) for r in results)
        summary = {
            "status": "completed",
            "feeds_total": len(results),
            "feeds_ok": ok_count,
            "items_ingested": total_items,
            "completed_at": db.utc_now_iso(),
            "results": results,
        }
        # Evaluate keyword alert rules against freshly ingested intel
        try:
            import recon_tools
            summary["alerts"] = recon_tools.evaluate_all_alert_rules(db_path=db_path, dispatch_webhooks=True)
        except Exception as e:
            summary["alerts_error"] = str(e)
        _SYNC_STATE["last_run"] = summary["completed_at"]
        _SYNC_STATE["last_summary"] = summary
        return summary
    finally:
        _SYNC_STATE["running"] = False
        _SYNC_LOCK.release()
