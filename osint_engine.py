"""
SentinelOSINT — OSINT Enrichment, Extraction, Defanging, Email Analysis & Export Engine.
Uses free keyless public OSINT endpoints (Shodan InternetDB, Cloudflare DoH,
RDAP, ip-api, crt.sh, FIRST EPSS, NVD/CIRCL) plus optional user-configured
API keys (VirusTotal, AbuseIPDB, AlienVault OTX, Shodan).
"""

import base64
import csv
import email
import hashlib
import io
import ipaddress
import json
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import db

USER_AGENT = "SentinelOSINT/1.0 (+local-security-workbench)"

# Regex patterns for IOC extraction
RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
RE_MITRE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
RE_SHA1 = re.compile(r"\b[a-fA-F0-9]{40}\b")
RE_MD5 = re.compile(r"\b[a-fA-F0-9]{32}\b")
RE_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
RE_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'\]\)]+", re.IGNORECASE)
RE_EMAIL = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,24}\b")
RE_DOMAIN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,24})\b"
)

COMMON_NON_DOMAIN_TLDS = {
    "exe", "dll", "pdf", "doc", "docx", "xls", "xlsx", "zip", "rar", "7z",
    "png", "jpg", "jpeg", "gif", "svg", "js", "ts", "py", "sh", "bat", "ps1",
    "json", "xml", "yaml", "yml", "csv", "txt", "log", "html", "htm", "css",
    "php", "asp", "aspx", "jsp", "elf", "bin", "dat", "tmp", "cfg", "ini",
}


def http_get_json(
    url: str, headers: Optional[Dict[str, str]] = None, timeout: int = 10
) -> Tuple[Optional[Any], Optional[str]]:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return json.loads(raw), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.reason}"
    except Exception as e:
        return None, str(e)


def refang(text: str) -> str:
    """Convert defanged indicators back to standard form."""
    s = text
    s = re.sub(r"\bhxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"\bhxxp://", "http://", s, flags=re.IGNORECASE)
    s = re.sub(r"\bfxp://", "ftp://", s, flags=re.IGNORECASE)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    s = s.replace("[:]", ":").replace("(:)", ":")
    s = s.replace("[@]", "@").replace("(@)", "@").replace("[at]", "@")
    return s


def defang(indicator: str) -> str:
    """Safely defang URLs, IPs, domains, and emails for analyst handling."""
    s = indicator.strip()
    s = re.sub(r"^https://", "hxxps://", s, flags=re.IGNORECASE)
    s = re.sub(r"^http://", "hxxp://", s, flags=re.IGNORECASE)
    s = re.sub(r"^ftp://", "fxp://", s, flags=re.IGNORECASE)
    s = s.replace("@", "[@]")
    # Replace dots in host/IP portion
    if "://" in s:
        scheme, rest = s.split("://", 1)
        parts = rest.split("/", 1)
        host = parts[0].replace(".", "[.]")
        return f"{scheme}://{host}" + (f"/{parts[1]}" if len(parts) > 1 else "")
    return s.replace(".", "[.]")


def classify_indicator(raw: str) -> Tuple[str, str]:
    """Return (normalized_value, indicator_type)."""
    val = refang(raw.strip())
    if not val:
        return "", "unknown"
    if RE_CVE.fullmatch(val):
        return val.upper(), "cve"
    if RE_URL.fullmatch(val):
        return val, "url"
    if RE_EMAIL.fullmatch(val):
        return val.lower(), "email"
    try:
        ipaddress.ip_address(val)
        return val, "ip"
    except ValueError:
        pass
    if RE_SHA256.fullmatch(val):
        return val.lower(), "sha256"
    if RE_SHA1.fullmatch(val):
        return val.lower(), "sha1"
    if RE_MD5.fullmatch(val):
        return val.lower(), "md5"
    if RE_DOMAIN.fullmatch(val) and "." in val:
        return val.lower().rstrip("."), "domain"
    return val, "unknown"


def extract_iocs(text: str) -> Dict[str, List[str]]:
    """Extract and deduplicate IOCs, CVEs, and MITRE ATT&CK IDs from raw text."""
    clean = refang(text)
    urls = sorted(set(m.rstrip(".,;)]\"'") for m in RE_URL.findall(clean)))
    emails = sorted(set(m.lower() for m in RE_EMAIL.findall(clean)))
    cves = sorted(set(m.upper() for m in RE_CVE.findall(clean)))
    mitre = sorted(set(m.upper() for m in RE_MITRE.findall(clean)))
    sha256s = sorted(set(m.lower() for m in RE_SHA256.findall(clean)))

    # Exclude substrings of longer hashes
    sha256_blob = " ".join(sha256s)
    sha1s = sorted(
        set(m.lower() for m in RE_SHA1.findall(clean) if m.lower() not in sha256_blob)
    )
    longer_blob = sha256_blob + " " + " ".join(sha1s)
    md5s = sorted(
        set(m.lower() for m in RE_MD5.findall(clean) if m.lower() not in longer_blob)
    )

    ips = []
    for ip in sorted(set(RE_IPV4.findall(clean))):
        try:
            ipaddress.ip_address(ip)
            ips.append(ip)
        except ValueError:
            pass

    # Extract domains excluding filenames and email local parts
    email_domains = {e.split("@", 1)[1] for e in emails}
    url_hosts = set()
    for u in urls:
        parsed = urllib.parse.urlparse(u)
        if parsed.hostname:
            url_hosts.add(parsed.hostname.lower())

    domains = set(email_domains) | {
        h for h in url_hosts if not RE_IPV4.fullmatch(h) and "." in h
    }
    for d in RE_DOMAIN.findall(clean):
        dl = d.lower().rstrip(".")
        tld = dl.rsplit(".", 1)[-1]
        if tld in COMMON_NON_DOMAIN_TLDS:
            continue
        if RE_IPV4.fullmatch(dl):
            continue
        domains.add(dl)

    return {
        "ips": ips,
        "domains": sorted(domains),
        "urls": urls,
        "emails": emails,
        "sha256": sha256s,
        "sha1": sha1s,
        "md5": md5s,
        "cves": cves,
        "mitre": mitre,
    }


def build_pivot_links(indicator: str, ind_type: str) -> List[Dict[str, str]]:
    """Build quick-launch external OSINT pivot links for an analyst."""
    enc = urllib.parse.quote(indicator, safe="")
    links: List[Dict[str, str]] = []
    if ind_type == "ip":
        links = [
            {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/ip-address/{enc}"},
            {"name": "Shodan", "url": f"https://www.shodan.io/host/{enc}"},
            {"name": "Censys", "url": f"https://search.censys.io/hosts/{enc}"},
            {"name": "AbuseIPDB", "url": f"https://www.abuseipdb.com/check/{enc}"},
            {"name": "GreyNoise", "url": f"https://viz.greynoise.io/ip/{enc}"},
            {"name": "AlienVault OTX", "url": f"https://otx.alienvault.com/indicator/ip/{enc}"},
            {"name": "Talos Intel", "url": f"https://talosintelligence.com/reputation_center/lookup?search={enc}"},
            {"name": "BGPView", "url": f"https://bgpview.io/ip/{enc}"},
        ]
    elif ind_type == "domain":
        links = [
            {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/domain/{enc}"},
            {"name": "URLScan.io", "url": f"https://urlscan.io/search/#domain:{enc}"},
            {"name": "crt.sh", "url": f"https://crt.sh/?q=%25.{enc}"},
            {"name": "Shodan", "url": f"https://www.shodan.io/search?query=hostname:{enc}"},
            {"name": "Censys", "url": f"https://search.censys.io/search?resource=hosts&q={enc}"},
            {"name": "AlienVault OTX", "url": f"https://otx.alienvault.com/indicator/domain/{enc}"},
            {"name": "SecurityTrails", "url": f"https://securitytrails.com/domain/{enc}/dns"},
            {"name": "Wayback Machine", "url": f"https://web.archive.org/web/*/{enc}"},
        ]
    elif ind_type == "url":
        b64 = base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
        links = [
            {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/url/{b64}"},
            {"name": "URLScan.io", "url": f"https://urlscan.io/search/#{enc}"},
            {"name": "URLhaus", "url": f"https://urlhaus.abuse.ch/browse.php?search={enc}"},
            {"name": "CheckPhish", "url": "https://checkphish.bolster.ai/"},
        ]
    elif ind_type in ("md5", "sha1", "sha256"):
        links = [
            {"name": "VirusTotal", "url": f"https://www.virustotal.com/gui/file/{enc}"},
            {"name": "MalwareBazaar", "url": f"https://bazaar.abuse.ch/browse.php?search={enc}"},
            {"name": "Hybrid Analysis", "url": f"https://www.hybrid-analysis.com/search?query={enc}"},
            {"name": "ANY.RUN", "url": f"https://app.any.run/submissions/#filehash:{enc}"},
            {"name": "AlienVault OTX", "url": f"https://otx.alienvault.com/indicator/file/{enc}"},
        ]
    elif ind_type == "cve":
        links = [
            {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{enc}"},
            {"name": "MITRE CVE", "url": f"https://cve.mitre.org/cgi-bin/cvename.cgi?name={enc}"},
            {"name": "GitHub PoCs", "url": f"https://github.com/search?q={enc}&type=repositories"},
            {"name": "Exploit-DB", "url": f"https://www.exploit-db.com/search?cve={enc}"},
            {"name": "CISA KEV", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
        ]
    elif ind_type == "email":
        dom = indicator.split("@", 1)[-1]
        links = [
            {"name": "Have I Been Pwned", "url": f"https://haveibeenpwned.com/account/{enc}"},
            {"name": "Epieos", "url": f"https://epieos.com/?q={enc}"},
            {"name": "Domain VirusTotal", "url": f"https://www.virustotal.com/gui/domain/{urllib.parse.quote(dom)}"},
            {"name": "MXToolbox", "url": f"https://mxtoolbox.com/SuperTool.aspx?action=mx:{urllib.parse.quote(dom)}"},
        ]
    return links


def doh_query(domain: str, rtype: str) -> List[str]:
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type={rtype}"
    data, err = http_get_json(url, headers={"Accept": "application/dns-json"}, timeout=6)
    if err or not isinstance(data, dict):
        return []
    answers = data.get("Answer") or []
    return [str(a.get("data", "")).strip('"') for a in answers if a.get("data")]


def _lookup_ip(ip: str, settings: Dict[str, str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"indicator": ip, "type": "ip"}
    try:
        ip_obj = ipaddress.ip_address(ip)
        out["ip_info"] = {
            "version": ip_obj.version,
            "is_private": ip_obj.is_private,
            "is_global": ip_obj.is_global,
            "is_reserved": ip_obj.is_reserved,
            "is_multicast": ip_obj.is_multicast,
        }
    except ValueError:
        pass

    def get_ptr():
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return None

    def get_internetdb():
        data, err = http_get_json(f"https://internetdb.shodan.io/{ip}", timeout=7)
        return data if not err else {"error": err}

    def get_geo():
        data, err = http_get_json(
            f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,regionName,city,isp,org,as,asname,reverse,proxy,hosting",
            timeout=7,
        )
        return data if not err else {"error": err}

    def get_rdap():
        data, err = http_get_json(f"https://rdap.arin.net/registry/ip/{ip}", timeout=7)
        if err or not isinstance(data, dict):
            return {"error": err or "Unavailable"}
        return {
            "name": data.get("name"),
            "handle": data.get("handle"),
            "country": data.get("country"),
            "startAddress": data.get("startAddress"),
            "endAddress": data.get("endAddress"),
            "type": data.get("type"),
        }

    def get_abuseipdb():
        key = settings.get("abuseipdb_api_key", "")
        if not key:
            return None
        data, err = http_get_json(
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
            headers={"Key": key, "Accept": "application/json"},
            timeout=8,
        )
        return data.get("data") if (isinstance(data, dict) and "data" in data) else {"error": err}

    def get_vt():
        key = settings.get("virustotal_api_key", "")
        if not key:
            return None
        data, err = http_get_json(
            f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
            headers={"x-apikey": key},
            timeout=8,
        )
        if isinstance(data, dict) and "data" in data:
            attrs = data["data"].get("attributes", {})
            return {
                "last_analysis_stats": attrs.get("last_analysis_stats"),
                "reputation": attrs.get("reputation"),
                "as_owner": attrs.get("as_owner"),
                "country": attrs.get("country"),
            }
        return {"error": err}

    def get_greynoise():
        headers = {}
        if settings.get("greynoise_api_key"):
            headers["key"] = settings["greynoise_api_key"]
        data, err = http_get_json(
            f"https://api.greynoise.io/v3/community/{ip}", headers=headers, timeout=7
        )
        if not err and isinstance(data, dict):
            return {
                "noise": data.get("noise"),
                "riot": data.get("riot"),
                "classification": data.get("classification"),
                "name": data.get("name"),
                "last_seen": data.get("last_seen"),
                "message": data.get("message"),
            }
        if err and "404" in err:
            return {"status": "Not observed in GreyNoise internet background noise or RIOT"}
        return {"note": err or "Unavailable"}

    def get_censys():
        cid = settings.get("censys_api_id", "")
        csec = settings.get("censys_api_secret", "")
        if not (cid and csec):
            return None
        tok = base64.b64encode(f"{cid}:{csec}".encode()).decode()
        data, err = http_get_json(
            f"https://search.censys.io/api/v2/hosts/{ip}",
            headers={"Authorization": f"Basic {tok}"},
            timeout=8,
        )
        if isinstance(data, dict) and "result" in data:
            r = data["result"]
            svcs = [f"{s.get('port')}/{s.get('service_name')}" for s in (r.get("services") or [])[:12]]
            return {
                "services": svcs,
                "asn": (r.get("autonomous_system") or {}).get("name"),
                "country": (r.get("location") or {}).get("country"),
            }
        return {"error": err}

    tasks = {
        "ptr": get_ptr,
        "shodan_internetdb": get_internetdb,
        "geolocation": get_geo,
        "rdap": get_rdap,
        "greynoise": get_greynoise,
        "abuseipdb": get_abuseipdb,
        "virustotal": get_vt,
        "censys": get_censys,
    }
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = {ex.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                res = fut.result()
                if res is not None:
                    out[name] = res
            except Exception as e:
                out[name] = {"error": str(e)}
    out["special_lists"] = db.check_ip_special_lists(ip)
    return out


def _lookup_domain(domain: str, settings: Dict[str, str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"indicator": domain, "type": "domain"}

    def get_dns():
        records = {}
        for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
            recs = doh_query(domain, rtype)
            if recs:
                records[rtype] = recs
        dmarc = doh_query(f"_dmarc.{domain}", "TXT")
        if dmarc:
            records["DMARC"] = dmarc
        # Fallback A lookup via stdlib socket if DoH blocked
        if "A" not in records:
            try:
                ips = sorted({info[4][0] for info in socket.getaddrinfo(domain, None)})
                if ips:
                    records["A/AAAA (local)"] = ips
            except Exception:
                pass
        return records

    def get_rdap():
        data, err = http_get_json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}", timeout=8)
        if err or not isinstance(data, dict):
            return {"error": err or "Unavailable"}
        events = {e.get("eventAction"): e.get("eventDate") for e in (data.get("events") or [])}
        nameservers = [ns.get("ldhName") for ns in (data.get("nameservers") or []) if ns.get("ldhName")]
        return {
            "handle": data.get("handle"),
            "status": data.get("status", []),
            "events": events,
            "nameservers": nameservers[:8],
        }

    def get_crtsh():
        data, err = http_get_json(
            f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json", timeout=9
        )
        if err or not isinstance(data, list):
            return {"error": err or "Unavailable"}
        subs = set()
        for entry in data[:250]:
            name_val = entry.get("name_value", "")
            for line in name_val.splitlines():
                line = line.strip().lower().lstrip("*.")
                if line and line.endswith(domain):
                    subs.add(line)
        sorted_subs = sorted(subs)
        return {"total_found": len(sorted_subs), "subdomains": sorted_subs[:40]}

    def get_vt():
        key = settings.get("virustotal_api_key", "")
        if not key:
            return None
        data, err = http_get_json(
            f"https://www.virustotal.com/api/v3/domains/{urllib.parse.quote(domain)}",
            headers={"x-apikey": key},
            timeout=8,
        )
        if isinstance(data, dict) and "data" in data:
            attrs = data["data"].get("attributes", {})
            return {
                "last_analysis_stats": attrs.get("last_analysis_stats"),
                "reputation": attrs.get("reputation"),
                "registrar": attrs.get("registrar"),
                "categories": attrs.get("categories"),
            }
        return {"error": err}

    def get_urlscan():
        headers = {}
        if settings.get("urlscan_api_key"):
            headers["API-Key"] = settings["urlscan_api_key"]
        data, err = http_get_json(
            f"https://urlscan.io/api/v1/search/?q=domain:{urllib.parse.quote(domain)}&size=5",
            headers=headers,
            timeout=8,
        )
        if err or not isinstance(data, dict):
            return {"error": err or "Unavailable"}
        scans = []
        for r in (data.get("results") or [])[:5]:
            task = r.get("task") or {}
            page = r.get("page") or {}
            scans.append(
                {
                    "url": task.get("url", ""),
                    "time": task.get("time", ""),
                    "ip": page.get("ip", ""),
                    "country": page.get("country", ""),
                    "result": r.get("result", ""),
                    "screenshot": r.get("screenshot", ""),
                }
            )
        return {"total_scans": data.get("total", len(scans)), "recent_scans": scans}

    tasks = {"dns": get_dns, "rdap": get_rdap, "crtsh": get_crtsh, "urlscan": get_urlscan, "virustotal": get_vt}
    with ThreadPoolExecutor(max_workers=5) as ex:
        futs = {ex.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futs):
            name = futs[fut]
            try:
                res = fut.result()
                if res is not None:
                    out[name] = res
            except Exception as e:
                out[name] = {"error": str(e)}
    return out


def _lookup_cve(cve_id: str, settings: Dict[str, str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"indicator": cve_id, "type": "cve"}

    def get_epss():
        data, err = http_get_json(f"https://api.first.org/data/v1/epss?cve={cve_id}", timeout=7)
        if isinstance(data, dict) and data.get("data"):
            row = data["data"][0]
            return {
                "epss": float(row.get("epss", 0)),
                "percentile": float(row.get("percentile", 0)),
                "date": row.get("date"),
            }
        return {"error": err or "Not found"}

    def get_nvd():
        headers = {}
        if settings.get("nvd_api_key"):
            headers["apiKey"] = settings["nvd_api_key"]
        data, err = http_get_json(
            f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}",
            headers=headers,
            timeout=10,
        )
        if isinstance(data, dict) and data.get("vulnerabilities"):
            vuln = data["vulnerabilities"][0].get("cve", {})
            descs = vuln.get("descriptions") or []
            desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")
            metrics = vuln.get("metrics") or {}
            score, severity, vector = 0.0, "UNKNOWN", ""
            for mkey in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
                mlist = metrics.get(mkey)
                if mlist:
                    cvss = mlist[0].get("cvssData", {})
                    score = float(cvss.get("baseScore") or 0.0)
                    severity = cvss.get("baseSeverity") or mlist[0].get("baseSeverity") or "UNKNOWN"
                    vector = cvss.get("vectorString", "")
                    break
            refs = [r.get("url") for r in (vuln.get("references") or [])[:10] if r.get("url")]
            return {
                "published": vuln.get("published"),
                "lastModified": vuln.get("lastModified"),
                "description": desc,
                "cvss_score": score,
                "severity": severity,
                "vector": vector,
                "references": refs,
            }
        return {"error": err or "Not found"}

    def get_local_kev():
        res = db.query_kevs(q=cve_id, limit=1)
        for item in res["items"]:
            if item["cve_id"].upper() == cve_id.upper():
                return item
        return None

    with ThreadPoolExecutor(max_workers=3) as ex:
        f_epss = ex.submit(get_epss)
        f_nvd = ex.submit(get_nvd)
        f_kev = ex.submit(get_local_kev)
        out["epss"] = f_epss.result()
        out["nvd"] = f_nvd.result()
        kev = f_kev.result()
        if kev:
            out["cisa_kev"] = kev
    exps = db.query_exploits(cve_id=cve_id, limit=10)["items"]
    if exps:
        out["exploits"] = exps
    return out


def _lookup_hash(h: str, htype: str, settings: Dict[str, str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"indicator": h, "type": htype}
    vt_key = settings.get("virustotal_api_key", "")
    if vt_key:
        data, err = http_get_json(
            f"https://www.virustotal.com/api/v3/files/{h}",
            headers={"x-apikey": vt_key},
            timeout=8,
        )
        if isinstance(data, dict) and "data" in data:
            attrs = data["data"].get("attributes", {})
            out["virustotal"] = {
                "last_analysis_stats": attrs.get("last_analysis_stats"),
                "meaningful_name": attrs.get("meaningful_name"),
                "type_description": attrs.get("type_description"),
                "size": attrs.get("size"),
                "sha256": attrs.get("sha256"),
                "md5": attrs.get("md5"),
            }
        else:
            out["virustotal"] = {"error": err}
    else:
        out["virustotal"] = {
            "note": "Add a free VirusTotal API key in Settings for live hash detonation telemetry."
        }
    return out


def enrich_indicator(raw_indicator: str, db_path: Optional[str] = None) -> Dict[str, Any]:
    """Run full OSINT enrichment for any indicator."""
    val, ind_type = classify_indicator(raw_indicator)
    if not val:
        return {"error": "Empty indicator"}
    settings = db.get_settings(db_path=db_path)

    result: Dict[str, Any]
    if ind_type == "ip":
        result = _lookup_ip(val, settings)
    elif ind_type == "domain":
        result = _lookup_domain(val, settings)
    elif ind_type == "url":
        parsed = urllib.parse.urlparse(val)
        host = parsed.hostname or ""
        result = {
            "indicator": val,
            "type": "url",
            "parsed": {
                "scheme": parsed.scheme,
                "hostname": host,
                "port": parsed.port,
                "path": parsed.path,
                "query": parsed.query,
            },
        }
        if host:
            h_val, h_type = classify_indicator(host)
            if h_type == "ip":
                result["host_enrichment"] = _lookup_ip(h_val, settings)
            elif h_type == "domain":
                result["host_enrichment"] = _lookup_domain(h_val, settings)
    elif ind_type == "cve":
        result = _lookup_cve(val, settings)
    elif ind_type in ("md5", "sha1", "sha256"):
        result = _lookup_hash(val, ind_type, settings)
    elif ind_type == "email":
        dom = val.split("@", 1)[1]
        md5_hash = hashlib.md5(val.encode()).hexdigest()
        hibp = None
        if settings.get("hibp_api_key"):
            hdata, herr = http_get_json(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{urllib.parse.quote(val)}?truncateResponse=true",
                headers={"hibp-api-key": settings["hibp_api_key"], "user-agent": USER_AGENT},
                timeout=8,
            )
            if not herr and isinstance(hdata, list):
                hibp = {"breach_count": len(hdata), "breaches": [b.get("Name") for b in hdata[:20]]}
            elif herr and "404" in herr:
                hibp = {"breach_count": 0, "status": "No known breaches"}
            else:
                hibp = {"error": herr}
        result = {
            "indicator": val,
            "type": "email",
            "domain": dom,
            "gravatar_md5": md5_hash,
            "domain_dns": _lookup_domain(dom, settings).get("dns", {}),
            **({"hibp": hibp} if hibp else {}),
        }
    else:
        result = {"indicator": val, "type": "unknown", "note": "Unrecognized indicator format"}

    local_matches = db.find_local_iocs(val, db_path=db_path)
    result["defanged"] = defang(val)
    result["local_ioc_matches"] = local_matches
    result["pivot_links"] = build_pivot_links(val, ind_type)
    result["looked_up_at"] = db.utc_now_iso()
    try:
        import recon_tools
        result["graph"] = recon_tools.build_relationship_graph(result)
    except Exception:
        result["graph"] = {"nodes": [], "edges": []}

    # Build concise summary for history
    summary_parts = [ind_type.upper()]
    if local_matches:
        summary_parts.append(f"{len(local_matches)} local IOC hit(s)")
    if ind_type == "ip" and isinstance(result.get("shodan_internetdb"), dict):
        ports = result["shodan_internetdb"].get("ports") or []
        if ports:
            summary_parts.append(f"{len(ports)} open ports")
    if ind_type == "cve" and isinstance(result.get("nvd"), dict) and result["nvd"].get("severity"):
        summary_parts.append(f"CVSS {result['nvd'].get('cvss_score')} ({result['nvd'].get('severity')})")
    db.record_lookup(val, ind_type, " · ".join(summary_parts), result, db_path=db_path)
    return result


def analyze_email_headers(raw_headers: str) -> Dict[str, Any]:
    """Parse raw SMTP email headers for phishing/spoofing investigation."""
    msg = email.message_from_string(raw_headers.strip())
    headers_summary = {
        "from": msg.get("From", ""),
        "to": msg.get("To", ""),
        "reply_to": msg.get("Reply-To", ""),
        "return_path": msg.get("Return-Path", ""),
        "subject": msg.get("Subject", ""),
        "date": msg.get("Date", ""),
        "message_id": msg.get("Message-ID", ""),
        "x_originating_ip": msg.get("X-Originating-IP", ""),
    }

    auth_results = msg.get_all("Authentication-Results", []) + msg.get_all("Received-SPF", [])
    auth_blob = "\n".join(auth_results)
    auth_parsed = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}\s*=\s*([a-zA-Z0-9_\-]+)", auth_blob, re.IGNORECASE)
        auth_parsed[mech.upper()] = m.group(1).lower() if m else "not found"

    received_headers = msg.get_all("Received", [])
    hops = []
    hop_ips: List[str] = []
    # Received headers are top-to-bottom (newest to oldest); reverse for chronological path
    for idx, rec in enumerate(reversed(received_headers), start=1):
        clean_rec = re.sub(r"\s+", " ", rec).strip()
        ips = sorted(set(RE_IPV4.findall(clean_rec)))
        hop_ips.extend(ips)
        from_m = re.search(r"from\s+([^\s(]+)", clean_rec, re.IGNORECASE)
        by_m = re.search(r"by\s+([^\s(]+)", clean_rec, re.IGNORECASE)
        hops.append(
            {
                "hop": idx,
                "from": from_m.group(1) if from_m else "",
                "by": by_m.group(1) if by_m else "",
                "ips": ips,
                "raw": clean_rec,
            }
        )

    warnings: List[str] = []
    from_emails = RE_EMAIL.findall(headers_summary["from"])
    reply_emails = RE_EMAIL.findall(headers_summary["reply_to"])
    rp_emails = RE_EMAIL.findall(headers_summary["return_path"])
    if from_emails and reply_emails:
        if from_emails[0].split("@")[-1].lower() != reply_emails[0].split("@")[-1].lower():
            warnings.append(
                f"Reply-To domain ({reply_emails[0]}) differs from From domain ({from_emails[0]})."
            )
    if from_emails and rp_emails:
        if from_emails[0].split("@")[-1].lower() != rp_emails[0].split("@")[-1].lower():
            warnings.append(
                f"Return-Path ({rp_emails[0]}) differs from From address ({from_emails[0]})."
            )
    for mech, val in auth_parsed.items():
        if val in ("fail", "softfail", "permerror", "temperror"):
            warnings.append(f"{mech} check reported '{val}'.")

    return {
        "summary": headers_summary,
        "auth": auth_parsed,
        "auth_raw": auth_results,
        "hops": hops,
        "extracted_ips": sorted(set(hop_ips)),
        "warnings": warnings,
    }


def export_iocs_csv(items: List[Dict[str, Any]], defanged: bool = False) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["value", "ioc_type", "source", "malware", "threat_type", "confidence", "first_seen", "tags", "reference"]
    )
    for it in items:
        val = defang(it["value"]) if defanged else it["value"]
        writer.writerow(
            [
                val,
                it.get("ioc_type", ""),
                it.get("source", ""),
                it.get("malware", ""),
                it.get("threat_type", ""),
                it.get("confidence", 0),
                it.get("first_seen", ""),
                ",".join(it.get("tags") or []),
                it.get("reference", ""),
            ]
        )
    return buf.getvalue()


def export_iocs_stix21(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Generate a valid STIX 2.1 Bundle JSON for SIEM / TIP ingestion."""
    objects = []
    now = db.utc_now_iso()
    for it in items:
        val = it["value"].replace("'", "\\'")
        itype = it.get("ioc_type", "unknown")
        if itype == "ip":
            pattern = f"[ipv4-addr:value = '{val}']"
        elif itype == "domain":
            pattern = f"[domain-name:value = '{val}']"
        elif itype == "url":
            pattern = f"[url:value = '{val}']"
        elif itype == "sha256":
            pattern = f"[file:hashes.'SHA-256' = '{val}']"
        elif itype == "md5":
            pattern = f"[file:hashes.MD5 = '{val}']"
        elif itype == "sha1":
            pattern = f"[file:hashes.'SHA-1' = '{val}']"
        else:
            pattern = f"[x-sentinel:value = '{val}']"

        labels = list(it.get("tags") or [])
        if it.get("malware"):
            labels.append(it["malware"])
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, it['value'] + it.get('source', ''))}",
                "created": it.get("first_seen") or now,
                "modified": now,
                "name": f"{itype.upper()}: {it['value'][:80]}",
                "description": f"Source: {it.get('source', '')} | Threat: {it.get('threat_type', '')}",
                "indicator_types": ["malicious-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": it.get("first_seen") or now,
                "confidence": int(it.get("confidence", 70)),
                "labels": sorted(set(l for l in labels if l)),
            }
        )
    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


def export_watchlist_markdown(items: List[Dict[str, Any]]) -> str:
    lines = [
        "# SentinelOSINT Investigation & Watchlist Report",
        f"Generated: {db.utc_now_iso()}",
        f"Total Items: {len(items)}",
        "",
    ]
    for it in items:
        lines.append(f"## [{it.get('tlp', 'TLP:GREEN')}] {it.get('title') or it.get('indicator')}")
        lines.append(f"- **Type:** `{it.get('item_type', '')}`")
        lines.append(f"- **Indicator (Defanged):** `{defang(it.get('indicator', ''))}`")
        lines.append(f"- **Severity:** {it.get('severity', 'MEDIUM')}")
        tags = it.get("tags") or []
        if tags:
            lines.append(f"- **Tags:** {', '.join(tags)}")
        if it.get("notes"):
            lines.append(f"- **Analyst Notes:** {it['notes']}")
        lines.append(f"- **Updated:** {it.get('updated_at', '')}")
        lines.append("")
    return "\n".join(lines)
