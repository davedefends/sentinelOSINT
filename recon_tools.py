"""
SentinelOSINT — Advanced Recon, Attack Surface, Detection Engineering,
Static File Triage, MITRE ATT&CK, Relationship Graph, Alerting & Daily Brief Engine.
Zero external dependencies (Python 3 stdlib only).
"""

import base64
import hashlib
import html
import json
import math
import re
import socket
import ssl
import struct
import urllib.error
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import db
import osint_engine

USER_AGENT = "SentinelOSINT/2.0 (+local-security-workbench)"

# ============================================================
# 1. MITRE ATT&CK TECHNIQUES & APT THREAT ACTOR CATALOG
# ============================================================

MITRE_TECHNIQUES: List[Dict[str, Any]] = [
    {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access", "desc": "Adversaries exploit weaknesses in internet-facing web servers, VPN appliances, or edge devices.", "mitigation": "Patch CISA KEVs promptly, deploy WAF, isolate DMZ workloads, enforce least privilege.", "detection": "Monitor WAF/web error spikes, anomalous child processes spawned by web servers (w3wp, httpd, nginx)."},
    {"id": "T1133", "name": "External Remote Services", "tactic": "Initial Access", "desc": "Leveraging VPNs, Citrix, RDP, or SSH portals with valid or stolen credentials.", "mitigation": "Require phishing-resistant MFA (FIDO2), disable direct RDP, restrict management portals by IP.", "detection": "Alert on impossible travel, unfamiliar ASNs/Tor exits authenticating to VPN/RDP."},
    {"id": "T1566.001", "name": "Phishing: Spearphishing Attachment", "tactic": "Initial Access", "desc": "Sending malicious email attachments (ISO, LNK, OneNote, macro Office docs, archives) to execute payloads.", "mitigation": "Enforce DMARC reject, strip dangerous attachment types, disable Office macros from the internet.", "detection": "Monitor email gateways and Office/browser processes spawning script interpreters."},
    {"id": "T1566.002", "name": "Phishing: Spearphishing Link", "tactic": "Initial Access", "desc": "Directing targets to adversary-in-the-middle (AiTM) credential harvesting pages or malware downloads.", "mitigation": "FIDO2 MFA (immune to AiTM), URL rewriting/sandboxing, DNS filtering.", "detection": "Inspect proxy/DNS logs for newly registered domains and typosquatted login pages."},
    {"id": "T1078", "name": "Valid Accounts", "tactic": "Defense Evasion / Initial Access", "desc": "Abusing compromised local, domain, or cloud accounts to blend into normal activity.", "mitigation": "Privileged Access Management (PAM), MFA, rotate credentials, monitor infostealer logs.", "detection": "Correlate anomalous sign-in times, new MFA device registrations, and unusual API tokens."},
    {"id": "T1059.001", "name": "Command and Scripting Interpreter: PowerShell", "tactic": "Execution", "desc": "Abusing PowerShell (often with -enc / -nop / -w hidden / IEX) to execute in-memory payloads.", "mitigation": "Enable Constrained Language Mode, AMSI, Script Block Logging (Event ID 4104).", "detection": "Alert on encoded PowerShell commands, download cradles, and non-admin PowerShell execution."},
    {"id": "T1059.003", "name": "Windows Command Shell", "tactic": "Execution", "desc": "Executing commands via cmd.exe for discovery, staging, or launching secondary payloads.", "mitigation": "Application allowlisting (AppLocker/WDAC), restrict script execution.", "detection": "Monitor process creation (Sysmon Event 1 / 4688) for suspicious parent-child chains."},
    {"id": "T1218", "name": "System Binary Proxy Execution (LOLBins)", "tactic": "Defense Evasion", "desc": "Abusing signed OS binaries (mshta, rundll32, regsvr32, certutil, msiexec) to bypass defenses.", "mitigation": "Block unnecessary LOLBins via WDAC/ASR rules.", "detection": "Monitor mshta/rundll32/certutil making outbound HTTP connections or loading remote paths."},
    {"id": "T1053.005", "name": "Scheduled Task/Job: Scheduled Task", "tactic": "Persistence", "desc": "Creating Windows scheduled tasks (schtasks / Task Scheduler) for persistence or privilege escalation.", "mitigation": "Restrict task creation permissions; audit scheduled tasks.", "detection": "Monitor Event ID 4698 / Sysmon 1 for schtasks /create pointing to Temp/AppData/ProgramData."},
    {"id": "T1547.001", "name": "Registry Run Keys / Startup Folder", "tactic": "Persistence", "desc": "Adding entries to Run/RunOnce registry keys or Startup folders to persist across reboots.", "mitigation": "Monitor autoruns baseline, enforce least privilege.", "detection": "Sysmon Event ID 13 monitoring HKCU/HKLM\\...\\CurrentVersion\\Run modifications."},
    {"id": "T1003.001", "name": "OS Credential Dumping: LSASS Memory", "tactic": "Credential Access", "desc": "Dumping credentials/hashes from lsass.exe memory (Mimikatz, comsvcs.dll, procdump).", "mitigation": "Enable Credential Guard, RunAsPPL (LSA Protection), disable WDigest.", "detection": "Sysmon Event ID 10 (ProcessAccess) targeting lsass.exe with PROCESS_VM_READ."},
    {"id": "T1110", "name": "Brute Force / Password Spraying", "tactic": "Credential Access", "desc": "Guessing passwords across many accounts (spraying) or against a single account.", "mitigation": "Smart lockout, MFA, ban common passwords, rate-limit authentication endpoints.", "detection": "Alert on spikes in Event ID 4625 or cloud IdP failed logins across distinct usernames from one IP."},
    {"id": "T1562.001", "name": "Impair Defenses: Disable or Modify Tools", "tactic": "Defense Evasion", "desc": "Disabling EDR/AV, Defender exclusions, Sysmon, or firewall rules (BYOVD / PowerShell).", "mitigation": "Enable Tamper Protection, protect EDR agents, alert on driver loads.", "detection": "Monitor Windows Defender Event IDs 5001/5007, sc stop/delete of security services."},
    {"id": "T1055", "name": "Process Injection", "tactic": "Defense Evasion / Privilege Escalation", "desc": "Injecting shellcode or DLLs into legitimate processes (svchost, explorer) to evade detection.", "mitigation": "EDR behavioral monitoring, Exploit Guard / ACG.", "detection": "Sysmon Event ID 8 (CreateRemoteThread) and memory scans for unbacked executable regions."},
    {"id": "T1021.001", "name": "Remote Services: Remote Desktop Protocol", "tactic": "Lateral Movement", "desc": "Moving laterally across internal hosts via RDP using harvested credentials.", "mitigation": "Network segmentation, disable RDP where unused, require NLA & jump hosts.", "detection": "Correlate Event ID 4624 Type 10 / 4778 across workstations and servers."},
    {"id": "T1021.002", "name": "Remote Services: SMB/Windows Admin Shares", "tactic": "Lateral Movement", "desc": "Using ADMIN$/C$/IPC$ shares (PsExec, Impacket, WMI) to deploy payloads laterally.", "mitigation": "Restrict local admin reuse (LAPS), segment workstations from servers.", "detection": "Monitor Event ID 5145 and service creation (Event ID 7045) over SMB."},
    {"id": "T1105", "name": "Ingress Tool Transfer", "tactic": "Command and Control", "desc": "Downloading secondary tools (Cobalt Strike, RMM tools, Mimikatz, Chisel) from external servers.", "mitigation": "Egress proxy filtering, block uncategorized/newly registered domains.", "detection": "Monitor curl/certutil/bitsadmin/PowerShell outbound transfers and RMM binary drops."},
    {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols", "tactic": "Command and Control", "desc": "Beaconing to C2 infrastructure over HTTP/HTTPS (often mimicking normal web traffic).", "mitigation": "TLS inspection where appropriate, DNS/proxy threat feeds, egress filtering.", "detection": "Hunt for periodic beaconing jitter, unusual JA3/JA4 fingerprints, rare user agents."},
    {"id": "T1567.002", "name": "Exfiltration Over Web Service: Cloud Storage", "tactic": "Exfiltration", "desc": "Staging and exfiltrating stolen data via rclone, Mega, S3, or cloud file sharing prior to extortion.", "mitigation": "DLP policies, block unauthorized cloud storage & rclone binaries via proxy/EDR.", "detection": "Monitor sudden outbound upload spikes to Mega/S3/Dropbox and rclone process executions."},
    {"id": "T1486", "name": "Data Encrypted for Impact (Ransomware)", "tactic": "Impact", "desc": "Encrypting files across endpoints, file shares, and ESXi hypervisors to demand ransom.", "mitigation": "Immutable offline backups, network segmentation, rapid EDR containment.", "detection": "Alert on rapid file rename/encryption entropy spikes and ransom note drops."},
    {"id": "T1490", "name": "Inhibit System Recovery", "tactic": "Impact", "desc": "Deleting Volume Shadow Copies (vssadmin, wmic, wbadmin) and disabling recovery before encryption.", "mitigation": "Immutable backups, alert immediately on shadow copy deletion commands.", "detection": "High-fidelity alert on `vssadmin delete shadows`, `bcdedit /set recoveryenabled no`, `wbadmin delete`."},
    {"id": "T1611", "name": "Escape to Host (Container Escape)", "tactic": "Privilege Escalation", "desc": "Breaking out of a privileged Docker/Kubernetes container onto the underlying host OS.", "mitigation": "Avoid `--privileged` containers, enforce seccomp/AppArmor, drop Linux capabilities.", "detection": "Monitor container namespace escapes, hostPath mounts to `/`, and cgroup release_agent writes."},
]

THREAT_ACTORS: List[Dict[str, Any]] = [
    {"name": "APT28 (Fancy Bear)", "origin": "Russia (GRU)", "motivation": "Espionage", "targets": "Government, Defense, Energy, Media", "techniques": ["T1190", "T1566.002", "T1078", "T1059.001", "T1003.001"], "notes": "Frequently exploits edge/mail servers, credential harvesting, and custom loaders."},
    {"name": "APT29 (Cozy Bear / Midnight Blizzard)", "origin": "Russia (SVR)", "motivation": "Espionage", "targets": "Diplomatic, Government, Tech, Cloud/SaaS", "techniques": ["T1110", "T1078", "T1566.001", "T1071.001", "T1055"], "notes": "Heavy focus on cloud identity abuse, password spraying, OAuth app abuse, and stealthy C2."},
    {"name": "Lazarus Group", "origin": "North Korea (RGB)", "motivation": "Financial / Espionage", "targets": "Crypto, FinTech, Defense, Developers", "techniques": ["T1566.001", "T1059.001", "T1218", "T1105", "T1071.001"], "notes": "Targets developers via fake job interviews, malicious npm/PyPI packages, and custom cross-platform implants."},
    {"name": "Volt Typhoon", "origin": "China", "motivation": "Pre-positioning / Espionage", "targets": "Critical Infrastructure, Telecom, Utilities", "techniques": ["T1190", "T1133", "T1078", "T1059.003", "T1003.001"], "notes": "Relies heavily on edge appliance CVEs, SOHO router botnets (KV-botnet), and Living-off-the-Land binaries."},
    {"name": "Salt Typhoon", "origin": "China", "motivation": "Espionage", "targets": "Telecommunications, ISPs, Government", "techniques": ["T1190", "T1133", "T1078", "T1071.001"], "notes": "Deep persistence inside network/edge appliances and telecom routing infrastructure."},
    {"name": "Scattered Spider (UNC3944)", "origin": "Financially Motivated (English-speaking)", "motivation": "Extortion / Ransomware", "targets": "Hospitality, Retail, Telecom, Financial", "techniques": ["T1566.002", "T1078", "T1105", "T1567.002", "T1486"], "notes": "Helpdesk social engineering, SIM swapping, MFA fatigue, RMM tool abuse, and VMware ESXi ransomware."},
    {"name": "LockBit", "origin": "RaaS (Cybercrime)", "motivation": "Financial / Extortion", "targets": "Cross-sector global", "techniques": ["T1190", "T1133", "T1562.001", "T1021.001", "T1567.002", "T1486", "T1490"], "notes": "Prolific Ransomware-as-a-Service leveraging exposed edge CVEs (Citrix, Fortinet, ScreenConnect) and double extortion."},
    {"name": "Akira", "origin": "RaaS (Cybercrime)", "motivation": "Financial / Extortion", "targets": "SMB, Manufacturing, Education, Healthcare", "techniques": ["T1133", "T1190", "T1021.001", "T1567.002", "T1486", "T1490"], "notes": "Frequently gains initial access via unpatched/single-factor Cisco/SonicWall/Fortinet VPNs and targets ESXi."},
    {"name": "Cl0p (TA505)", "origin": "Cybercrime", "motivation": "Mass Extortion", "targets": "Enterprise MFT / File Transfer Users", "techniques": ["T1190", "T1059.001", "T1567.002"], "notes": "Specializes in zero-day mass exploitation of managed file transfer platforms (MOVEit, GoAnywhere, Cleo)."},
    {"name": "Sandworm (APT44)", "origin": "Russia (GRU)", "motivation": "Disruption / Espionage", "targets": "Energy, Government, Telecom, Ukraine/NATO", "techniques": ["T1190", "T1059.001", "T1021.002", "T1486", "T1490"], "notes": "Known for destructive wipers disguised as ransomware and OT/ICS attacks."},
]


def search_mitre(q: str = "", tactic: str = "") -> Dict[str, Any]:
    ql = q.strip().lower()
    tl = tactic.strip().lower()
    techs = []
    for t in MITRE_TECHNIQUES:
        if tl and tl not in t["tactic"].lower():
            continue
        if ql:
            blob = f"{t['id']} {t['name']} {t['tactic']} {t['desc']} {t['mitigation']} {t['detection']}".lower()
            if ql not in blob:
                continue
        techs.append(t)

    actors = []
    for a in THREAT_ACTORS:
        if ql:
            blob = f"{a['name']} {a['origin']} {a['targets']} {a['notes']} {' '.join(a['techniques'])}".lower()
            if ql not in blob:
                continue
        actors.append(a)
    tactics = sorted({part.strip() for t in MITRE_TECHNIQUES for part in t["tactic"].split("/")})
    return {"techniques": techs, "actors": actors, "tactics": tactics}


# ============================================================
# 2. USERNAME OSINT CHECKER
# ============================================================

USERNAME_PLATFORMS = [
    ("GitHub", "https://github.com/{u}", "https://api.github.com/users/{u}"),
    ("GitLab", "https://gitlab.com/{u}", "https://gitlab.com/api/v4/users?username={u}"),
    ("Reddit", "https://www.reddit.com/user/{u}", "https://www.reddit.com/user/{u}/about.json"),
    ("HackerNews", "https://news.ycombinator.com/user?id={u}", "https://hacker-news.firebaseio.com/v0/user/{u}.json"),
    ("Keybase", "https://keybase.io/{u}", "https://keybase.io/_/api/1.0/user/lookup.json?usernames={u}"),
    ("Dev.to", "https://dev.to/{u}", "https://dev.to/api/users/by_username?url={u}"),
    ("PyPI", "https://pypi.org/user/{u}/", "https://pypi.org/user/{u}/"),
    ("npm", "https://www.npmjs.com/~{u}", "https://www.npmjs.com/~{u}"),
    ("Docker Hub", "https://hub.docker.com/u/{u}", "https://hub.docker.com/v2/users/{u}/"),
    ("Medium", "https://medium.com/@{u}", "https://medium.com/@{u}"),
    ("Mastodon.social", "https://mastodon.social/@{u}", "https://mastodon.social/api/v1/accounts/lookup?acct={u}"),
    ("Gravatar", "https://gravatar.com/{u}", "https://gravatar.com/{u}.json"),
]


def check_username_osint(username: str) -> Dict[str, Any]:
    clean = re.sub(r"[^a-zA-Z0-9._\-]", "", username.strip())
    if not clean or len(clean) > 48:
        return {"error": "Invalid username"}

    ctx = ssl.create_default_context()

    def probe(plat: Tuple[str, str, str]) -> Dict[str, Any]:
        name, profile_tpl, check_tpl = plat
        profile_url = profile_tpl.format(u=urllib.parse.quote(clean))
        check_url = check_tpl.format(u=urllib.parse.quote(clean))
        req = urllib.request.Request(check_url, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=7, context=ctx) as resp:
                raw = resp.read(8192).decode("utf-8", errors="replace")
                status = "found"
                if name == "GitLab":
                    arr = json.loads(raw)
                    status = "found" if isinstance(arr, list) and len(arr) > 0 else "not_found"
                elif name == "HackerNews":
                    status = "found" if raw.strip() not in ("null", "") else "not_found"
                elif name == "Keybase":
                    obj = json.loads(raw)
                    them = obj.get("them") or []
                    status = "found" if (them and them[0] is not None) else "not_found"
                elif name == "Reddit":
                    obj = json.loads(raw)
                    status = "found" if obj.get("data", {}).get("name") else "not_found"
                return {"platform": name, "status": status, "url": profile_url, "http": resp.status}
        except urllib.error.HTTPError as e:
            if e.code in (404, 410):
                return {"platform": name, "status": "not_found", "url": profile_url, "http": e.code}
            return {"platform": name, "status": "unknown", "url": profile_url, "http": e.code, "note": str(e.reason)}
        except Exception as e:
            return {"platform": name, "status": "unknown", "url": profile_url, "note": str(e)[:80]}

    results = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(probe, p) for p in USERNAME_PLATFORMS]
        for fut in as_completed(futs):
            results.append(fut.result())
    results.sort(key=lambda r: (0 if r["status"] == "found" else 1 if r["status"] == "not_found" else 2, r["platform"]))
    found_count = sum(1 for r in results if r["status"] == "found")
    return {"username": clean, "found_count": found_count, "total_checked": len(results), "results": results}


# ============================================================
# 3. TYPOSQUATTING / LOOKALIKE DOMAIN SCANNER
# ============================================================

HOMOGLYPHS = {"a": "4", "e": "3", "i": "1", "l": "1", "o": "0", "s": "5", "m": "rn", "w": "vv"}
ALT_TLDS = ["com", "net", "org", "co", "io", "app", "xyz", "info", "online", "support"]


def scan_typosquats(domain: str, max_checks: int = 32) -> Dict[str, Any]:
    clean = osint_engine.refang(domain.strip().lower())
    clean = re.sub(r"^https?://", "", clean).split("/")[0].lstrip("www.")
    if "." not in clean:
        return {"error": "Enter a valid domain (e.g. example.com)"}
    parts = clean.split(".")
    sld = parts[0]
    tld = ".".join(parts[1:])

    candidates: List[Tuple[str, str]] = []
    seen = {clean}

    def add(cand: str, kind: str) -> None:
        if cand not in seen and len(cand) <= 63 and ".." not in cand:
            seen.add(cand)
            candidates.append((cand, kind))

    # 1. TLD swaps
    for alt in ALT_TLDS:
        if alt != tld:
            add(f"{sld}.{alt}", "tld-swap")
    # 2. Phishing prefixes / suffixes
    for kw in ("login", "secure", "auth", "support", "portal", "mail", "account"):
        add(f"{kw}-{sld}.{tld}", "prefix-phish")
        add(f"{sld}-{kw}.{tld}", "suffix-phish")
    # 3. Omission
    for i in range(len(sld)):
        if len(sld) > 3:
            add(f"{sld[:i]}{sld[i+1:]}.{tld}", "omission")
    # 4. Transposition
    for i in range(len(sld) - 1):
        if sld[i] != sld[i + 1]:
            swapped = sld[:i] + sld[i + 1] + sld[i] + sld[i + 2:]
            add(f"{swapped}.{tld}", "transposition")
    # 5. Homoglyphs / visual lookalikes
    for i, ch in enumerate(sld):
        if ch in HOMOGLYPHS:
            add(f"{sld[:i]}{HOMOGLYPHS[ch]}{sld[i+1:]}.{tld}", "homoglyph")
    # 6. Character duplication
    for i in range(min(len(sld), 5)):
        add(f"{sld[:i]}{sld[i]}{sld[i:]}.{tld}", "repetition")

    selected = candidates[:max_checks]

    def resolve(item: Tuple[str, str]) -> Dict[str, Any]:
        dom, kind = item
        try:
            infos = socket.getaddrinfo(dom, None, proto=socket.IPPROTO_TCP)
            ips = sorted({i[4][0] for i in infos})[:4]
            return {"domain": dom, "defanged": osint_engine.defang(dom), "kind": kind, "active": True, "ips": ips}
        except Exception:
            return {"domain": dom, "defanged": osint_engine.defang(dom), "kind": kind, "active": False, "ips": []}

    results = []
    with ThreadPoolExecutor(max_workers=12) as ex:
        for fut in as_completed([ex.submit(resolve, c) for c in selected]):
            results.append(fut.result())

    results.sort(key=lambda r: (0 if r["active"] else 1, r["kind"], r["domain"]))
    active_count = sum(1 for r in results if r["active"])
    return {
        "target": clean,
        "checked": len(results),
        "active_count": active_count,
        "results": results,
    }


# ============================================================
# 4. TLS CERTIFICATE, HTTP HEADERS & FAVICON MURMURHASH3
# ============================================================

def murmurhash3_32_signed(data: bytes, seed: int = 0) -> int:
    """Pure Python MurmurHash3 32-bit signed (matches Shodan http.favicon.hash)."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded_end = length & 0xFFFFFFFC

    for i in range(0, rounded_end, 4):
        k1 = struct.unpack_from("<I", data, i)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail = data[rounded_end:]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= (h1 >> 16)
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= (h1 >> 13)
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= (h1 >> 16)
    return h1 - 0x100000000 if h1 >= 0x80000000 else h1


def shodan_favicon_hash(raw_icon_bytes: bytes) -> int:
    b64 = base64.encodebytes(raw_icon_bytes)
    return murmurhash3_32_signed(b64)


def inspect_web_surface(target: str) -> Dict[str, Any]:
    raw_t = osint_engine.refang(target.strip())
    if not raw_t:
        return {"error": "Enter a domain or URL"}
    if not raw_t.startswith(("http://", "https://")):
        url = f"https://{raw_t}"
    else:
        url = raw_t
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not host:
        return {"error": "Invalid hostname"}

    out: Dict[str, Any] = {"target": url, "hostname": host, "port": port}
    ctx = ssl.create_default_context()

    # 1. TLS certificate inspection
    try:
        with socket.create_connection((host, port if parsed.scheme == "https" else 443), timeout=7) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                tls_ver = ssock.version()
                subject = {k: v for tup in cert.get("subject", ()) for k, v in tup}
                issuer = {k: v for tup in cert.get("issuer", ()) for k, v in tup}
                sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
                not_after = cert.get("notAfter", "")
                days_left = None
                if not_after:
                    try:
                        exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        days_left = (exp_dt - datetime.now(timezone.utc)).days
                    except Exception:
                        pass
                out["tls"] = {
                    "version": tls_ver,
                    "cipher": cipher[0] if cipher else "",
                    "subject_cn": subject.get("commonName", ""),
                    "issuer_org": issuer.get("organizationName", "") or issuer.get("commonName", ""),
                    "not_before": cert.get("notBefore", ""),
                    "not_after": not_after,
                    "days_remaining": days_left,
                    "san_count": len(sans),
                    "sans": sans[:25],
                }
    except Exception as e:
        out["tls"] = {"error": str(e)}

    # 2. HTTP Security Headers + Grading
    sec_headers_list = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
    ]
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            present = {h: hdrs.get(h) for h in sec_headers_list}
            score = sum(1 for v in present.values() if v)
            grade = "A" if score >= 5 else "B" if score == 4 else "C" if score == 3 else "D" if score == 2 else "F"
            out["http"] = {
                "status": resp.status,
                "final_url": resp.geturl(),
                "server": hdrs.get("server", ""),
                "powered_by": hdrs.get("x-powered-by", ""),
                "security_grade": f"{grade} ({score}/{len(sec_headers_list)})",
                "security_headers": present,
            }
    except Exception as e:
        out["http"] = {"error": str(e)}

    # 3. Favicon MurmurHash3 + robots.txt + security.txt
    base = f"{parsed.scheme}://{host}"
    try:
        req = urllib.request.Request(f"{base}/favicon.ico", headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=6, context=ctx) as resp:
            raw_ico = resp.read(256 * 1024)
            if raw_ico:
                fhash = shodan_favicon_hash(raw_ico)
                out["favicon"] = {
                    "size_bytes": len(raw_ico),
                    "mmh3_hash": fhash,
                    "shodan_query": f"http.favicon.hash:{fhash}",
                    "shodan_url": f"https://www.shodan.io/search?query=http.favicon.hash%3A{fhash}",
                }
    except Exception as e:
        out["favicon"] = {"note": f"Not found ({e})"}

    well_known = {}
    for label, path in (("robots_txt", "/robots.txt"), ("security_txt", "/.well-known/security.txt")):
        try:
            req = urllib.request.Request(f"{base}{path}", headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
                txt = resp.read(4096).decode("utf-8", errors="replace").strip()
                well_known[label] = txt[:800]
        except Exception:
            well_known[label] = None
    out["well_known"] = well_known
    return out


# ============================================================
# 5. LOCAL STATIC FILE / ARTIFACT TRIAGE (ZERO UPLOAD)
# ============================================================

MAGIC_SIGNATURES = [
    (b"MZ", "Windows PE Executable (EXE/DLL)"),
    (b"\x7fELF", "Linux ELF Binary"),
    (b"%PDF-", "PDF Document"),
    (b"PK\x03\x04", "ZIP Archive / Office OOXML (DOCX/XLSX/JAR/APK)"),
    (b"\xd0\xcf\x11\xe0", "Legacy Microsoft Office (OLE2 DOC/XLS/MSI)"),
    (b"\xcf\xfa\xed\xfe", "macOS Mach-O 64-bit Binary"),
    (b"\xca\xfe\xba\xbe", "Mach-O Universal / Java Class"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"Rar!\x1a\x07", "RAR Archive"),
    (b"\x1f\x8b\x08", "GZIP Archive"),
    (b"#!", "Unix Script (Shebang)"),
]

SUSPICIOUS_PATTERNS = [
    ("PowerShell Encoded/Hidden", re.compile(rb"(?i)powershell.*(-enc|-encodedcommand|-w\s+hidden|-nop|downloadstring|iex)")),
    ("Shadow Copy Deletion", re.compile(rb"(?i)(vssadmin\s+delete\s+shadows|wbadmin\s+delete|bcdedit.*recoveryenabled)")),
    ("Suspicious Win32 API (Injection)", re.compile(rb"(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection)")),
    ("PDF JavaScript / Auto-Action", re.compile(rb"(/JavaScript|/JS\b|/OpenAction|/AA\b|/Launch|/EmbeddedFile)")),
    ("Office Macro / AutoOpen", re.compile(rb"(?i)(AutoOpen|Document_Open|Workbook_Open|WScript\.Shell|CreateObject)")),
    ("Credential Dumping Reference", re.compile(rb"(?i)(lsass\.exe|sekurlsa|mimikatz|comsvcs\.dll)")),
]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    ent = 0.0
    n = len(data)
    for c in freq:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return round(ent, 4)


def triage_file_bytes(filename: str, data: bytes, db_path: Optional[str] = None) -> Dict[str, Any]:
    md5 = hashlib.md5(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    ent = shannon_entropy(data)

    file_type = "Unknown / Plaintext"
    for sig, label in MAGIC_SIGNATURES:
        if data.startswith(sig):
            file_type = label
            break
    else:
        # Check if mostly ASCII text
        sample = data[:2048]
        if sample and all((32 <= b <= 126 or b in (9, 10, 13)) for b in sample):
            file_type = "Plaintext / Script / Config"

    # Printable ASCII strings (length >= 6)
    strings_raw = re.findall(rb"[ -~]{6,180}", data[:2 * 1024 * 1024])
    decoded_strings = [s.decode("ascii", errors="ignore") for s in strings_raw]
    strings_blob = "\n".join(decoded_strings[:3000])
    embedded_iocs = osint_engine.extract_iocs(strings_blob)

    findings = []
    if ent >= 7.2 and len(data) > 1024:
        findings.append(f"High entropy ({ent} bits/byte) — may be packed, compressed, or encrypted.")
    for label, pat in SUSPICIOUS_PATTERNS:
        if pat.search(data[:2 * 1024 * 1024]):
            findings.append(f"Detected suspicious indicator: {label}")

    # PDF metadata extraction if PDF
    pdf_meta = {}
    if data.startswith(b"%PDF-"):
        for key in (b"Author", b"Creator", b"Producer", b"Title", b"CreationDate", b"ModDate"):
            m = re.search(rb"/" + key + rb"\s*\(([^)]{1,120})\)", data[:512 * 1024])
            if m:
                pdf_meta[key.decode()] = m.group(1).decode("latin-1", errors="ignore")

    local_hits = db.find_local_iocs(sha256, db_path=db_path) + db.find_local_iocs(md5, db_path=db_path)

    return {
        "filename": filename,
        "size_bytes": len(data),
        "file_type": file_type,
        "entropy": ent,
        "hashes": {"md5": md5, "sha1": sha1, "sha256": sha256},
        "suspicious_findings": findings,
        "pdf_metadata": pdf_meta,
        "embedded_iocs": embedded_iocs,
        "sample_strings": decoded_strings[:40],
        "local_ioc_hits": local_hits,
        "pivot_links": osint_engine.build_pivot_links(sha256, "sha256"),
    }


# ============================================================
# 6. DETECTION RULE GENERATOR (SIGMA, YARA, SPL, KQL, SURICATA)
# ============================================================

def generate_detection_rules(
    indicators: List[str], rule_name: str = "SentinelOSINT_Threat_Hunt"
) -> Dict[str, str]:
    clean_name = re.sub(r"[^a-zA-Z0-9_]", "_", rule_name.strip()) or "SentinelOSINT_Threat_Hunt"
    ips, domains, urls, sha256s, md5s, sha1s = [], [], [], [], [], []
    for raw in indicators:
        val, itype = osint_engine.classify_indicator(raw)
        if not val:
            continue
        if itype == "ip" and val not in ips:
            ips.append(val)
        elif itype == "domain" and val not in domains:
            domains.append(val)
        elif itype == "url" and val not in urls:
            urls.append(val)
            host = urllib.parse.urlparse(val).hostname
            if host and host not in domains and not osint_engine.RE_IPV4.fullmatch(host):
                domains.append(host)
        elif itype == "sha256" and val not in sha256s:
            sha256s.append(val)
        elif itype == "md5" and val not in md5s:
            md5s.append(val)
        elif itype == "sha1" and val not in sha1s:
            sha1s.append(val)

    today = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    all_hashes = sha256s + md5s + sha1s

    # 1. Sigma YAML
    sigma_lines = [
        f"title: {rule_name}",
        f"id: {uuid.uuid4()}",
        "status: experimental",
        "description: Auto-generated threat hunting rule from SentinelOSINT indicators",
        "author: SentinelOSINT",
        f"date: {today}",
        "logsource:",
        "    category: firewall" if ips else ("    category: dns" if domains else "    category: process_creation"),
        "detection:",
    ]
    conds = []
    if ips:
        sigma_lines.append("    selection_ip:")
        sigma_lines.append("        DestinationIp:")
        for x in ips[:50]:
            sigma_lines.append(f"            - '{x}'")
        conds.append("selection_ip")
    if domains:
        sigma_lines.append("    selection_domain:")
        sigma_lines.append("        QueryName|endswith:")
        for x in domains[:50]:
            sigma_lines.append(f"            - '{x}'")
        conds.append("selection_domain")
    if all_hashes:
        sigma_lines.append("    selection_hash:")
        sigma_lines.append("        Hashes|contains:")
        for x in all_hashes[:50]:
            sigma_lines.append(f"            - '{x}'")
        conds.append("selection_hash")
    sigma_lines.append(f"    condition: {' or '.join(conds) if conds else 'selection'}")
    sigma_lines.append("level: high")

    # 2. YARA rule
    yara_strings = []
    idx = 1
    for v in (domains + ips + urls)[:40]:
        esc_v = v.replace("\\", "\\\\").replace('"', '\\"')
        yara_strings.append(f'        $s{idx} = "{esc_v}" ascii wide nocase')
        idx += 1
    yara_hash_conds = []
    for h in sha256s[:15]:
        yara_hash_conds.append(f'hash.sha256(0, filesize) == "{h}"')
    for h in md5s[:15]:
        yara_hash_conds.append(f'hash.md5(0, filesize) == "{h}"')

    yara_lines = []
    if yara_hash_conds:
        yara_lines.append('import "hash"\n')
    yara_lines.extend([
        f"rule {clean_name} {{",
        "    meta:",
        f'        author = "SentinelOSINT"',
        f'        date = "{today}"',
        f'        description = "Generated from {len(indicators)} indicators"',
    ])
    if yara_strings:
        yara_lines.append("    strings:")
        yara_lines.extend(yara_strings)
    yara_lines.append("    condition:")
    cond_parts = []
    if yara_strings:
        cond_parts.append("any of ($s*)")
    if yara_hash_conds:
        cond_parts.append("(" + " or ".join(yara_hash_conds) + ")")
    yara_lines.append(f"        {' or '.join(cond_parts) if cond_parts else 'false'}")
    yara_lines.append("}")

    # 3. Splunk SPL
    spl_parts = []
    if ips:
        spl_parts.append("dest_ip IN (" + ", ".join(f'"{x}"' for x in ips[:50]) + ")")
    if domains:
        spl_parts.append("query IN (" + ", ".join(f'"*{x}"' for x in domains[:50]) + ")")
    if all_hashes:
        spl_parts.append("file_hash IN (" + ", ".join(f'"{x}"' for x in all_hashes[:50]) + ")")
    spl = (
        f"index=* ({' OR '.join(spl_parts) if spl_parts else 'false'})\n"
        "| stats count min(_time) as first_seen max(_time) as last_seen by host, src_ip, dest_ip, query, file_hash\n"
        "| sort -count"
    )

    # 4. Microsoft Sentinel / Defender KQL
    kql_blocks = []
    if ips:
        kql_blocks.append(
            "let ioc_ips = dynamic([" + ", ".join(f'"{x}"' for x in ips[:50]) + "]);\n"
            "DeviceNetworkEvents | where RemoteIP in (ioc_ips) | project Timestamp, DeviceName, InitiatingProcessFileName, RemoteIP, RemoteUrl"
        )
    if domains:
        kql_blocks.append(
            "let ioc_domains = dynamic([" + ", ".join(f'"{x}"' for x in domains[:50]) + "]);\n"
            "DnsEvents | where Name has_any (ioc_domains) | project TimeGenerated, Computer, Name, IPAddresses"
        )
    if all_hashes:
        kql_blocks.append(
            "let ioc_hashes = dynamic([" + ", ".join(f'"{x}"' for x in all_hashes[:50]) + "]);\n"
            "DeviceFileEvents | where SHA256 in (ioc_hashes) or MD5 in (ioc_hashes) | project Timestamp, DeviceName, FileName, SHA256, MD5"
        )
    kql = "\n\n// ---\n\n".join(kql_blocks) if kql_blocks else "// Provide IPs, domains, or hashes to generate KQL."

    # 5. Elastic KQL / Lucene
    el_parts = []
    if ips:
        el_parts.append("destination.ip: (" + " OR ".join(ips[:40]) + ")")
    if domains:
        el_parts.append("dns.question.name: (" + " OR ".join(f'"{d}"' for d in domains[:40]) + ")")
    if sha256s:
        el_parts.append("file.hash.sha256: (" + " OR ".join(sha256s[:40]) + ")")
    if md5s:
        el_parts.append("file.hash.md5: (" + " OR ".join(md5s[:40]) + ")")
    elastic = " OR ".join(el_parts) if el_parts else "// No supported indicators"

    # 6. Suricata IDS rules
    suri = []
    sid = 9100001
    for ip in ips[:30]:
        suri.append(
            f'alert ip any any -> {ip} any (msg:"SentinelOSINT {clean_name} IP {ip}"; classtype:trojan-activity; sid:{sid}; rev:1;)'
        )
        sid += 1
    for dom in domains[:30]:
        suri.append(
            f'alert dns any any -> any any (msg:"SentinelOSINT {clean_name} DNS {dom}"; dns.query; content:"{dom}"; nocase; endswith; classtype:trojan-activity; sid:{sid}; rev:1;)'
        )
        sid += 1

    return {
        "summary": f"IPs: {len(ips)}, Domains: {len(domains)}, URLs: {len(urls)}, Hashes: {len(all_hashes)}",
        "sigma": "\n".join(sigma_lines),
        "yara": "\n".join(yara_lines),
        "splunk": spl,
        "kql": kql,
        "elastic": elastic,
        "suricata": "\n".join(suri) if suri else "# Add IPs or domains to generate Suricata IDS rules",
    }


# ============================================================
# 7. BULK IOC TRIAGE
# ============================================================

def bulk_triage(raw_text: str, db_path: Optional[str] = None, max_items: int = 40) -> List[Dict[str, Any]]:
    lines = [ln.strip() for ln in re.split(r"[\r\n,;]+", raw_text) if ln.strip()]
    unique = []
    seen = set()
    for ln in lines:
        val, itype = osint_engine.classify_indicator(ln)
        if val and itype != "unknown" and val not in seen:
            seen.add(val)
            unique.append((val, itype))
        if len(unique) >= max_items:
            break

    def triage_one(pair: Tuple[str, str]) -> Dict[str, Any]:
        val, itype = pair
        local = db.find_local_iocs(val, db_path=db_path)
        row: Dict[str, Any] = {
            "indicator": val,
            "defanged": osint_engine.defang(val),
            "type": itype,
            "local_hits": len(local),
            "local_sources": sorted({h["source"] for h in local}),
            "flags": [],
            "ports": [],
            "org_or_dns": "",
            "country": "",
        }
        if itype == "ip":
            special = db.check_ip_special_lists(val, db_path=db_path)
            if special["tor_exit"]:
                row["flags"].append("TOR_EXIT")
            if special["spamhaus_drop"]:
                row["flags"].append(f"SPAMHAUS_DROP({special['spamhaus_drop']})")
            idb, err = osint_engine.http_get_json(f"https://internetdb.shodan.io/{val}", timeout=5)
            if not err and isinstance(idb, dict):
                row["ports"] = idb.get("ports") or []
                if idb.get("vulns"):
                    row["flags"].append(f"{len(idb['vulns'])} Shodan CVEs")
            geo, gerr = osint_engine.http_get_json(
                f"http://ip-api.com/json/{val}?fields=countryCode,org,as,proxy,hosting", timeout=5
            )
            if not gerr and isinstance(geo, dict):
                row["country"] = geo.get("countryCode", "")
                row["org_or_dns"] = geo.get("org") or geo.get("as") or ""
                if geo.get("proxy"):
                    row["flags"].append("PROXY/VPN")
        elif itype == "domain":
            a_recs = osint_engine.doh_query(val, "A")
            row["org_or_dns"] = ", ".join(a_recs[:3]) if a_recs else "No A record"
        elif itype == "cve":
            kev = db.query_kevs(q=val, limit=1, db_path=db_path)["items"]
            if kev and kev[0]["cve_id"].upper() == val.upper():
                row["flags"].append("CISA_KEV")
            exps = db.query_exploits(cve_id=val, limit=5, db_path=db_path)["items"]
            if exps:
                row["flags"].append(f"{len(exps)} PoC(s)")
        return row

    results = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        for fut in as_completed([ex.submit(triage_one, p) for p in unique]):
            try:
                results.append(fut.result())
            except Exception:
                pass
    results.sort(key=lambda r: (-r["local_hits"], -len(r["flags"]), r["indicator"]))
    return results


# ============================================================
# 8. RELATIONSHIP GRAPH BUILDER
# ============================================================

def build_relationship_graph(enrichment: Dict[str, Any]) -> Dict[str, Any]:
    """Build {nodes, edges} graph from an enrichment result for interactive SVG rendering."""
    nodes: List[Dict[str, str]] = []
    edges: List[Dict[str, str]] = []
    seen = set()

    def add_node(nid: str, label: str, kind: str) -> None:
        if nid not in seen:
            seen.add(nid)
            nodes.append({"id": nid, "label": label[:36], "kind": kind})

    def add_edge(src: str, dst: str, rel: str) -> None:
        edges.append({"source": src, "target": dst, "label": rel})

    root_val = enrichment.get("indicator", "")
    root_type = enrichment.get("type", "unknown")
    if not root_val:
        return {"nodes": [], "edges": []}

    root_id = f"root:{root_val}"
    add_node(root_id, enrichment.get("defanged") or root_val, root_type)

    # Local IOC hits & malware families
    for hit in (enrichment.get("local_ioc_matches") or [])[:6]:
        src_id = f"src:{hit['source']}"
        add_node(src_id, hit["source"], "source")
        add_edge(root_id, src_id, "listed_in")
        if hit.get("malware"):
            mal_id = f"mal:{hit['malware']}"
            add_node(mal_id, hit["malware"], "malware")
            add_edge(root_id, mal_id, "malware")

    # IP relationships
    geo = enrichment.get("geolocation")
    if isinstance(geo, dict) and not geo.get("error"):
        if geo.get("as"):
            as_id = f"asn:{geo['as'][:24]}"
            add_node(as_id, geo["as"][:28], "asn")
            add_edge(root_id, as_id, "belongs_to")
        if geo.get("country"):
            cc_id = f"geo:{geo['country']}"
            add_node(cc_id, geo["country"], "geo")
            add_edge(root_id, cc_id, "located_in")

    idb = enrichment.get("shodan_internetdb")
    if isinstance(idb, dict) and not idb.get("error"):
        for p in (idb.get("ports") or [])[:6]:
            pid = f"port:{p}"
            add_node(pid, f"TCP/{p}", "port")
            add_edge(root_id, pid, "open_port")
        for cve in (idb.get("vulns") or [])[:5]:
            cid = f"cve:{cve}"
            add_node(cid, cve, "cve")
            add_edge(root_id, cid, "vuln")
        for hn in (idb.get("hostnames") or [])[:4]:
            hid = f"host:{hn}"
            add_node(hid, hn, "domain")
            add_edge(root_id, hid, "hostname")

    if enrichment.get("special_lists"):
        sl = enrichment["special_lists"]
        if sl.get("tor_exit"):
            add_node("flag:tor", "Tor Exit Node", "malware")
            add_edge(root_id, "flag:tor", "flag")
        if sl.get("spamhaus_drop"):
            add_node("flag:drop", f"DROP {sl['spamhaus_drop']}", "malware")
            add_edge(root_id, "flag:drop", "cidr_match")

    # Domain relationships
    dns = enrichment.get("dns") or enrichment.get("domain_dns")
    if isinstance(dns, dict):
        for ip in (dns.get("A") or [])[:5]:
            iid = f"ip:{ip}"
            add_node(iid, ip, "ip")
            add_edge(root_id, iid, "resolves_to")
        for ns in (dns.get("NS") or [])[:3]:
            nid = f"ns:{ns}"
            add_node(nid, ns, "asn")
            add_edge(root_id, nid, "ns")
    crt = enrichment.get("crtsh")
    if isinstance(crt, dict) and crt.get("subdomains"):
        for sub in crt["subdomains"][:6]:
            if sub != root_val:
                sid = f"sub:{sub}"
                add_node(sid, sub, "domain")
                add_edge(root_id, sid, "subdomain")

    # CVE relationships
    if enrichment.get("cisa_kev"):
        kev = enrichment["cisa_kev"]
        vid = f"vendor:{kev.get('vendor', 'Vendor')}"
        add_node(vid, f"{kev.get('vendor', '')} {kev.get('product', '')}".strip(), "source")
        add_edge(root_id, vid, "affects")
        add_node("kev:cisa", "CISA KEV", "malware")
        add_edge(root_id, "kev:cisa", "actively_exploited")
    for exp in (enrichment.get("exploits") or [])[:4]:
        eid = f"exp:{exp['id']}"
        add_node(eid, f"PoC: {exp['source']}", "malware")
        add_edge(root_id, eid, "public_poc")

    return {"nodes": nodes, "edges": edges}


# ============================================================
# 9. KEYWORD ALERT ENGINE & WEBHOOK DISPATCHER
# ============================================================

def send_webhook(
    title: str, message: str, severity: str = "HIGH", db_path: Optional[str] = None
) -> Tuple[bool, str]:
    settings = db.get_settings(db_path=db_path)
    url = settings.get("webhook_url", "").strip()
    wtype = settings.get("webhook_type", "slack").lower()
    if not url:
        return False, "No webhook URL configured in Settings"
    if not url.startswith(("http://", "https://")):
        return False, "Invalid webhook URL"

    if wtype == "discord":
        color = 0xEF4444 if severity == "CRITICAL" else 0xF97316 if severity == "HIGH" else 0x38BDF8
        payload = {
            "username": "SentinelOSINT",
            "embeds": [{"title": f"[{severity}] {title}", "description": message[:1900], "color": color}],
        }
    elif wtype == "slack":
        payload = {"text": f"*[{severity}] {title}*\n{message[:2500]}"}
    else:
        payload = {
            "source": "SentinelOSINT",
            "severity": severity,
            "title": title,
            "message": message,
            "timestamp": db.utc_now_iso(),
        }

    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        method="POST",
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=8, context=ctx) as resp:
            return True, f"Delivered (HTTP {resp.status})"
    except Exception as e:
        return False, str(e)


def evaluate_all_alert_rules(db_path: Optional[str] = None, dispatch_webhooks: bool = True) -> Dict[str, Any]:
    rules = [r for r in db.list_alert_rules(db_path=db_path) if r["enabled"]]
    if not rules:
        return {"rules_checked": 0, "new_hits": 0}

    news = db.query_news(limit=120, db_path=db_path)["items"]
    kevs = db.query_kevs(limit=120, db_path=db_path)["items"]
    cves = db.query_cves(limit=120, db_path=db_path)["items"]
    ransom = db.query_ransomware(limit=120, db_path=db_path)["items"]
    iocs = db.query_iocs(limit=200, db_path=db_path)["items"]
    exploits = db.query_exploits(limit=100, db_path=db_path)["items"]

    new_hits: List[Dict[str, Any]] = []
    for rule in rules:
        kw = rule["keyword"].strip().lower()
        if not kw:
            continue
        scope = (rule.get("scope") or "all").lower()

        def check_and_record(itype: str, ref: str, title: str, blob: str) -> None:
            if kw in blob.lower():
                is_new = db.record_alert_hit(
                    rule["id"], rule["name"], rule["severity"], itype, ref, title, blob[:240], db_path=db_path
                )
                if is_new:
                    new_hits.append(
                        {"rule": rule["name"], "severity": rule["severity"], "type": itype, "ref": ref, "title": title, "notify": bool(rule["notify_webhook"])}
                    )

        if scope in ("all", "news"):
            for n in news:
                check_and_record("news", n["link"], n["title"], f"{n['title']} {n['summary']} {' '.join(n['cves'])}")
        if scope in ("all", "vulns"):
            for k in kevs:
                check_and_record("kev", k["cve_id"], f"KEV {k['cve_id']}: {k['vendor']} {k['product']}", f"{k['cve_id']} {k['vendor']} {k['product']} {k['vulnerability_name']} {k['short_description']}")
            for c in cves:
                check_and_record("cve", c["cve_id"], f"CVE {c['cve_id']} ({c['severity']})", f"{c['cve_id']} {c['description']}")
            for e in exploits:
                check_and_record("exploit", e["url"], f"Exploit: {e['title']}", f"{e['cve_id']} {e['title']} {e['description']}")
        if scope in ("all", "ransomware"):
            for r in ransom:
                check_and_record("ransomware", r["id"], f"Ransomware ({r['group_name']}): {r['victim_name']}", f"{r['victim_name']} {r['group_name']} {r['sector']} {r['country']} {r['website']} {r['description']}")
        if scope in ("all", "iocs"):
            for i in iocs:
                check_and_record("ioc", i["value"], f"IOC {i['ioc_type'].upper()}: {osint_engine.defang(i['value'])}", f"{i['value']} {i['malware']} {i['source']} {' '.join(i['tags'])}")

    webhook_sent = False
    if dispatch_webhooks and new_hits:
        to_notify = [h for h in new_hits if h["notify"]]
        if to_notify:
            lines = [f"- [{h['type'].upper()}] {h['title']} (Rule: {h['rule']})" for h in to_notify[:12]]
            ok, _ = send_webhook(
                f"{len(to_notify)} New SentinelOSINT Alert Match(es)",
                "\n".join(lines),
                severity=to_notify[0]["severity"],
                db_path=db_path,
            )
            webhook_sent = ok

    return {"rules_checked": len(rules), "new_hits": len(new_hits), "webhook_sent": webhook_sent}


# ============================================================
# 10. DAILY THREAT BRIEF GENERATOR (MARKDOWN & PRINTABLE HTML)
# ============================================================

def generate_daily_brief(fmt: str = "markdown", db_path: Optional[str] = None) -> str:
    stats = db.get_dashboard_stats(db_path=db_path)
    counts = stats["counts"]
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    top_cves = db.query_cves(limit=10, db_path=db_path)["items"]
    top_cves.sort(key=lambda c: (c.get("cvss_score") or 0, c.get("epss_score") or 0), reverse=True)
    kevs = stats["recent_kevs"]
    ransom = stats["recent_ransomware"]
    exploits = stats["recent_exploits"]
    news = stats["recent_news"]
    alerts = db.list_alert_hits(unacked_only=True, limit=10, db_path=db_path)

    if fmt == "html":
        def li(txt: str) -> str:
            return f"<li>{txt}</li>"

        body = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><title>SentinelOSINT Daily Threat Brief — {now_str}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; max-width: 920px; margin: 28px auto; padding: 0 20px; color: #111827; line-height: 1.55; }}
h1 {{ border-bottom: 2px solid #0ea5e9; padding-bottom: 8px; }}
h2 {{ color: #0f172a; margin-top: 24px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }}
.kpis {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin: 16px 0; }}
.kpi {{ border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }}
.kpi strong {{ display: block; font-size: 20px; }}
.badge {{ display: inline-block; padding: 1px 6px; border-radius: 4px; font-size: 11px; font-weight: 700; background: #fee2e2; color: #991b1b; }}
@media print {{ .no-print {{ display: none; }} }}
</style></head><body>
<div class="no-print" style="margin-bottom:14px"><button onclick="window.print()">Print / Save PDF</button></div>
<h1>SentinelOSINT Daily Threat Intelligence Brief</h1>
<p><strong>Generated:</strong> {now_str} · <strong>Active Feeds:</strong> {counts['feeds_ok']}/{counts['feeds_enabled']} healthy</p>
<div class="kpis">
  <div class="kpi"><strong>{counts['kevs']}</strong>CISA KEVs</div>
  <div class="kpi"><strong>{counts['cve_critical']}</strong>Critical CVEs</div>
  <div class="kpi"><strong>{counts['iocs']}</strong>Active IOCs</div>
  <div class="kpi"><strong>{counts['ransomware']}</strong>Ransomware Claims</div>
  <div class="kpi"><strong>{counts['exploits']}</strong>Public PoCs</div>
</div>
<h2>1. Priority CISA KEVs (Actively Exploited)</h2>
<ul>{''.join(li(f"<span class='badge'>{html.escape(k['cve_id'])}</span> <strong>{html.escape(k['vendor'])} {html.escape(k['product'])}</strong> — {html.escape(k['vulnerability_name'])} (Due: {html.escape(k['due_date'])})") for k in kevs)}</ul>
<h2>2. Highest-Risk Recent CVEs</h2>
<ul>{''.join(li(f"<strong>{html.escape(c['cve_id'])}</strong> (CVSS {c['cvss_score']}, {html.escape(c['severity'])}) — {html.escape(c['description'][:180])}") for c in top_cves[:6])}</ul>
<h2>3. Recent Ransomware Victim Claims</h2>
<ul>{''.join(li(f"<strong>[{html.escape(r['group_name'])}]</strong> {html.escape(r['victim_name'])} ({html.escape(r['sector'] or 'Unknown sector')} / {html.escape(r['country'] or 'N/A')})") for r in ransom)}</ul>
<h2>4. Public Exploits &amp; PoC Radar</h2>
<ul>{''.join(li(f"<strong>{html.escape(e['source'])}</strong> {html.escape(e['cve_id'])} — {html.escape(e['title'])}") for e in exploits)}</ul>
<h2>5. Top Security News</h2>
<ul>{''.join(li(f"<strong>{html.escape(n['source_name'])}</strong>: {html.escape(n['title'])}") for n in news[:8])}</ul>
{'<h2>6. Unacknowledged Keyword Alerts</h2><ul>' + ''.join(li(f"[{html.escape(a['severity'])}] {html.escape(a['rule_name'])}: {html.escape(a['title'])}") for a in alerts) + '</ul>' if alerts else ''}
</body></html>"""
        return body

    # Markdown brief
    lines = [
        "# SentinelOSINT Daily Threat Intelligence Brief",
        f"**Generated:** {now_str} | **Feeds Healthy:** {counts['feeds_ok']}/{counts['feeds_enabled']}",
        "",
        "## Executive Snapshot",
        f"- **CISA KEV Catalog:** {counts['kevs']} ({counts['kev_ransomware']} ransomware-linked)",
        f"- **Tracked Recent CVEs:** {counts['cves']} ({counts['cve_critical']} Critical)",
        f"- **Active IOCs:** {counts['iocs']} | **Ransomware Claims:** {counts['ransomware']} | **Public PoCs:** {counts['exploits']}",
        f"- **Unacknowledged Keyword Alerts:** {counts['alerts_unacked']}",
        "",
        "## 1. Recently Added CISA KEVs",
    ]
    for k in kevs:
        lines.append(f"- **{k['cve_id']}** ({k['vendor']} {k['product']}): {k['vulnerability_name']} — Due `{k['due_date']}`")
    lines.append("\n## 2. Highest-Severity Recent CVEs")
    for c in top_cves[:6]:
        epss = f", EPSS {c['epss_score']*100:.1f}%" if c.get("epss_score") is not None else ""
        lines.append(f"- **{c['cve_id']}** (`{c['severity']}` CVSS {c['cvss_score']}{epss}): {c['description'][:160]}...")
    lines.append("\n## 3. Recent Ransomware Victim Claims")
    for r in ransom:
        lines.append(f"- **[{r['group_name']}]** {r['victim_name']} — {r['sector'] or 'Unknown sector'} ({r['country'] or 'N/A'})")
    lines.append("\n## 4. Public Exploits & PoC Radar")
    for e in exploits:
        lines.append(f"- **{e['source']}** `{e['cve_id'] or 'N/A'}`: [{e['title']}]({e['url']})")
    lines.append("\n## 5. Breaking Security News")
    for n in news[:8]:
        lines.append(f"- **{n['source_name']}**: [{n['title']}]({n['link']})")
    if alerts:
        lines.append("\n## 6. Active Keyword Alerts")
        for a in alerts:
            lines.append(f"- **[{a['severity']}]** `{a['rule_name']}` ({a['item_type']}): {a['title']}")
    return "\n".join(lines) + "\n"
