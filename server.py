#!/usr/bin/env python3
"""
SentinelOSINT — Local Threat Intelligence & OSINT Workbench Server.
Zero-dependency Python 3 stdlib HTTP server serving REST APIs and static SPA UI.
"""

import argparse
import base64
import hashlib
import json
import mimetypes
import os
import re
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional

import collectors
import db
import osint_engine
import recon_tools

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")


class SentinelHandler(BaseHTTPRequestHandler):
    server_version = "SentinelOSINT/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        # Compact access log
        print(f"[{self.log_date_time_string()}] {self.address_string()} {format % args}")

    def _send_json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(
        self,
        content: str,
        content_type: str = "text/plain; charset=utf-8",
        filename: Optional[str] = None,
        status: int = 200,
    ) -> None:
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 15 * 1024 * 1024))
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _serve_static(self, req_path: str) -> None:
        rel = req_path.lstrip("/") or "index.html"
        safe_path = os.path.normpath(os.path.join(STATIC_DIR, rel))
        if not safe_path.startswith(STATIC_DIR) or not os.path.isfile(safe_path):
            # SPA fallback to index.html for unknown non-api routes
            if not req_path.startswith("/api/"):
                safe_path = os.path.join(STATIC_DIR, "index.html")
            else:
                self._send_json({"error": "Not found"}, 404)
                return
        ctype, _ = mimetypes.guess_type(safe_path)
        if not ctype:
            ctype = "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        with open(safe_path, "rb") as fh:
            data = fh.read()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        def param(key: str, default: str = "") -> str:
            vals = qs.get(key)
            return vals[0] if vals else default

        def int_param(key: str, default: int) -> int:
            try:
                return max(0, int(param(key, str(default))))
            except ValueError:
                return default

        if path == "/api/health":
            self._send_json({"status": "ok", "sync": collectors.get_sync_state(), "time": db.utc_now_iso()})
            return

        if path == "/api/dashboard":
            stats = db.get_dashboard_stats()
            stats["sync"] = collectors.get_sync_state()
            self._send_json(stats)
            return

        if path == "/api/news":
            res = db.query_news(
                q=param("q"),
                source=param("source"),
                tag=param("tag"),
                bookmarked_only=param("bookmarked") == "true",
                limit=min(int_param("limit", 80), 250),
                offset=int_param("offset", 0),
            )
            self._send_json(res)
            return

        if path == "/api/iocs":
            res = db.query_iocs(
                q=param("q"),
                ioc_type=param("type"),
                source=param("source"),
                malware=param("malware"),
                limit=min(int_param("limit", 120), 500),
                offset=int_param("offset", 0),
            )
            self._send_json(res)
            return

        if path == "/api/iocs/export":
            fmt = param("format", "csv").lower()
            defanged = param("defang", "false").lower() == "true"
            res = db.query_iocs(
                q=param("q"),
                ioc_type=param("type"),
                source=param("source"),
                malware=param("malware"),
                limit=1000,
            )
            items = res["items"]
            if fmt == "stix":
                bundle = osint_engine.export_iocs_stix21(items)
                self._send_text(
                    json.dumps(bundle, indent=2),
                    "application/json; charset=utf-8",
                    filename="sentinel-iocs-stix21.json",
                )
            elif fmt == "json":
                self._send_text(
                    json.dumps(items, indent=2),
                    "application/json; charset=utf-8",
                    filename="sentinel-iocs.json",
                )
            elif fmt == "txt":
                vals = [osint_engine.defang(it["value"]) if defanged else it["value"] for it in items]
                self._send_text(
                    "\n".join(vals) + "\n",
                    "text/plain; charset=utf-8",
                    filename="sentinel-iocs-blocklist.txt",
                )
            else:
                csv_text = osint_engine.export_iocs_csv(items, defanged=defanged)
                self._send_text(
                    csv_text,
                    "text/csv; charset=utf-8",
                    filename="sentinel-iocs.csv",
                )
            return

        if path == "/api/kevs":
            res = db.query_kevs(
                q=param("q"),
                ransomware_only=param("ransomware") == "true",
                limit=min(int_param("limit", 80), 300),
                offset=int_param("offset", 0),
            )
            self._send_json(res)
            return

        if path == "/api/cves":
            res = db.query_cves(
                q=param("q"),
                severity=param("severity"),
                limit=min(int_param("limit", 80), 300),
                offset=int_param("offset", 0),
            )
            self._send_json(res)
            return

        if path == "/api/ransomware":
            res = db.query_ransomware(
                q=param("q"),
                group=param("group"),
                country=param("country"),
                sector=param("sector"),
                limit=min(int_param("limit", 100), 300),
            )
            self._send_json(res)
            return

        if path == "/api/exploits":
            res = db.query_exploits(
                q=param("q"),
                source=param("source"),
                cve_id=param("cve"),
                limit=min(int_param("limit", 80), 200),
            )
            self._send_json(res)
            return

        if path == "/api/mitre":
            self._send_json(recon_tools.search_mitre(q=param("q"), tactic=param("tactic")))
            return

        if path == "/api/alerts/rules":
            self._send_json({"rules": db.list_alert_rules()})
            return

        if path == "/api/alerts/hits":
            self._send_json(
                {"hits": db.list_alert_hits(unacked_only=param("unacked") == "true", limit=150)}
            )
            return

        if path == "/api/brief":
            fmt = param("format", "md").lower()
            if fmt == "html":
                html_doc = recon_tools.generate_daily_brief(fmt="html")
                self._send_text(html_doc, "text/html; charset=utf-8")
            else:
                md_doc = recon_tools.generate_daily_brief(fmt="markdown")
                dl = param("download", "false") == "true"
                self._send_text(
                    md_doc,
                    "text/markdown; charset=utf-8",
                    filename="sentinel-daily-threat-brief.md" if dl else None,
                )
            return

        if path == "/api/search":
            q = param("q").strip()
            if not q:
                self._send_json({"news": [], "iocs": [], "kevs": [], "cves": [], "watchlist": []})
                return
            self._send_json(
                {
                    "query": q,
                    "indicator_guess": osint_engine.classify_indicator(q)[1],
                    "news": db.query_news(q=q, limit=12)["items"],
                    "iocs": db.query_iocs(q=q, limit=15)["items"],
                    "kevs": db.query_kevs(q=q, limit=10)["items"],
                    "cves": db.query_cves(q=q, limit=10)["items"],
                    "watchlist": db.list_watchlist(q=q)[:10],
                }
            )
            return

        if path == "/api/lookup/history":
            self._send_json({"items": db.get_lookup_history(limit=25)})
            return

        if path == "/api/watchlist":
            items = db.list_watchlist(q=param("q"), item_type=param("type"))
            self._send_json({"items": items})
            return

        if path == "/api/watchlist/export":
            fmt = param("format", "md").lower()
            items = db.list_watchlist()
            if fmt == "json":
                self._send_text(
                    json.dumps(items, indent=2),
                    "application/json; charset=utf-8",
                    filename="sentinel-watchlist.json",
                )
            else:
                md = osint_engine.export_watchlist_markdown(items)
                self._send_text(
                    md,
                    "text/markdown; charset=utf-8",
                    filename="sentinel-investigation-report.md",
                )
            return

        if path == "/api/feeds":
            self._send_json({"feeds": db.get_feeds(), "sync": collectors.get_sync_state()})
            return

        if path == "/api/settings":
            self._send_json({"settings": db.get_settings(mask_secrets=True)})
            return

        self._serve_static(path)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        if path == "/api/sync":
            kind = body.get("kind") or None
            async_mode = bool(body.get("async", True))
            if async_mode:
                threading.Thread(
                    target=collectors.sync_all_feeds, kwargs={"kind": kind}, daemon=True
                ).start()
                self._send_json({"status": "started", "sync": collectors.get_sync_state()})
            else:
                summary = collectors.sync_all_feeds(kind=kind)
                self._send_json(summary)
            return

        if path == "/api/lookup":
            indicator = str(body.get("indicator", "")).strip()
            if not indicator:
                self._send_json({"error": "Missing 'indicator'"}, 400)
                return
            res = osint_engine.enrich_indicator(indicator)
            self._send_json(res)
            return

        if path == "/api/lookup/bulk":
            raw_text = str(body.get("text", ""))
            if not raw_text.strip():
                self._send_json({"error": "Provide at least one indicator"}, 400)
                return
            rows = recon_tools.bulk_triage(raw_text)
            self._send_json({"count": len(rows), "items": rows})
            return

        if path == "/api/recon/username":
            username = str(body.get("username", "")).strip()
            self._send_json(recon_tools.check_username_osint(username))
            return

        if path == "/api/recon/typosquat":
            domain = str(body.get("domain", "")).strip()
            self._send_json(recon_tools.scan_typosquats(domain))
            return

        if path == "/api/recon/web-surface":
            target = str(body.get("target", "")).strip()
            self._send_json(recon_tools.inspect_web_surface(target))
            return

        if path == "/api/tools/file-triage":
            fname = str(body.get("filename", "sample.bin")).strip() or "sample.bin"
            b64 = str(body.get("content_b64", ""))
            if not b64:
                self._send_json({"error": "No file data provided"}, 400)
                return
            try:
                raw_bytes = base64.b64decode(b64)
            except Exception as e:
                self._send_json({"error": f"Invalid base64: {e}"}, 400)
                return
            self._send_json(recon_tools.triage_file_bytes(fname, raw_bytes))
            return

        if path == "/api/tools/detection-rules":
            indicators = body.get("indicators") or []
            if isinstance(indicators, str):
                indicators = [ln.strip() for ln in re.split(r"[\r\n,;]+", indicators) if ln.strip()]
            rule_name = str(body.get("rule_name", "SentinelOSINT_Hunt")).strip() or "SentinelOSINT_Hunt"
            self._send_json(recon_tools.generate_detection_rules(indicators, rule_name=rule_name))
            return

        if path == "/api/alerts/rules":
            if not str(body.get("keyword", "")).strip():
                self._send_json({"error": "Keyword is required"}, 400)
                return
            rid = db.add_alert_rule(body)
            eval_res = recon_tools.evaluate_all_alert_rules(dispatch_webhooks=False)
            self._send_json({"id": rid, "status": "created", "evaluation": eval_res}, 201)
            return

        if path == "/api/alerts/evaluate":
            res = recon_tools.evaluate_all_alert_rules(dispatch_webhooks=bool(body.get("notify", True)))
            self._send_json(res)
            return

        if path == "/api/alerts/ack":
            hit_id = body.get("id")
            db.ack_alert_hit(int(hit_id) if hit_id is not None else None)
            self._send_json({"ok": True})
            return

        if path == "/api/alerts/test-webhook":
            ok, msg = recon_tools.send_webhook(
                "SentinelOSINT Webhook Test",
                "Test alert delivered successfully from your local SentinelOSINT workbench.",
                severity="INFO",
            )
            self._send_json({"ok": ok, "message": msg}, 200 if ok else 400)
            return

        if path == "/api/tools/extract":
            text = str(body.get("text", ""))
            extracted = osint_engine.extract_iocs(text)
            self._send_json(extracted)
            return

        if path == "/api/tools/email-headers":
            raw = str(body.get("headers", ""))
            if not raw.strip():
                self._send_json({"error": "No headers provided"}, 400)
                return
            res = osint_engine.analyze_email_headers(raw)
            self._send_json(res)
            return

        if path == "/api/iocs/import":
            raw_text = str(body.get("text", ""))
            source = str(body.get("source", "Manual Import")).strip() or "Manual Import"
            malware = str(body.get("malware", "")).strip()
            tags = body.get("tags") or ["manual"]
            if isinstance(tags, str):
                tags = [t.strip() for t in tags.split(",") if t.strip()]
            extracted = osint_engine.extract_iocs(raw_text)
            now = db.utc_now_iso()
            to_insert = []
            mapping = [
                ("ips", "ip"),
                ("domains", "domain"),
                ("urls", "url"),
                ("sha256", "sha256"),
                ("sha1", "sha1"),
                ("md5", "md5"),
            ]
            for key, itype in mapping:
                for val in extracted.get(key, []):
                    iid = hashlib.sha256(f"{source}|{val}".encode("utf-8")).hexdigest()[:24]
                    to_insert.append(
                        {
                            "id": iid,
                            "value": val,
                            "ioc_type": itype,
                            "source": source,
                            "malware": malware,
                            "threat_type": "analyst_import",
                            "confidence": 85,
                            "tags": tags,
                            "reference": "",
                            "first_seen": now,
                        }
                    )
            count = db.upsert_iocs(to_insert)
            self._send_json({"imported": count, "extracted": extracted})
            return

        m_bm = re.fullmatch(r"/api/news/([a-fA-F0-9]+)/bookmark", path)
        if m_bm:
            state = db.toggle_news_bookmark(m_bm.group(1))
            self._send_json({"id": m_bm.group(1), "bookmarked": state})
            return

        if path == "/api/watchlist":
            if not str(body.get("indicator", "")).strip():
                self._send_json({"error": "Indicator is required"}, 400)
                return
            wid = db.add_watchlist_item(body)
            self._send_json({"id": wid, "status": "created"}, 201)
            return

        if path == "/api/feeds":
            name = str(body.get("name", "")).strip()
            url = str(body.get("url", "")).strip()
            kind = str(body.get("kind", "news")).strip()
            if not name or not url.startswith(("http://", "https://")):
                self._send_json({"error": "Valid feed name and http(s) URL required"}, 400)
                return
            fid = re.sub(r"[^a-z0-9_]+", "_", name.lower()).strip("_")[:32] or "custom_feed"
            db.upsert_feed(fid, name, kind, url, 1)
            self._send_json({"id": fid, "status": "created"}, 201)
            return

        if path == "/api/settings":
            db.update_settings(body)
            self._send_json({"settings": db.get_settings(mask_secrets=True)})
            return

        self._send_json({"error": "Not found"}, 404)

    def do_PATCH(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body = self._read_json_body()

        m_wl = re.fullmatch(r"/api/watchlist/(\d+)", path)
        if m_wl:
            ok = db.update_watchlist_item(int(m_wl.group(1)), body)
            self._send_json({"updated": ok}, 200 if ok else 404)
            return

        m_feed = re.fullmatch(r"/api/feeds/([a-zA-Z0-9_\-]+)", path)
        if m_feed:
            enabled = 1 if body.get("enabled", True) else 0
            db.toggle_feed(m_feed.group(1), enabled)
            self._send_json({"id": m_feed.group(1), "enabled": enabled})
            return

        m_rule = re.fullmatch(r"/api/alerts/rules/(\d+)", path)
        if m_rule:
            enabled = 1 if body.get("enabled", True) else 0
            ok = db.toggle_alert_rule(int(m_rule.group(1)), enabled)
            self._send_json({"updated": ok}, 200 if ok else 404)
            return

        self._send_json({"error": "Not found"}, 404)

    def do_DELETE(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        m_wl = re.fullmatch(r"/api/watchlist/(\d+)", path)
        if m_wl:
            ok = db.delete_watchlist_item(int(m_wl.group(1)))
            self._send_json({"deleted": ok}, 200 if ok else 404)
            return

        m_feed = re.fullmatch(r"/api/feeds/([a-zA-Z0-9_\-]+)", path)
        if m_feed:
            db.delete_feed(m_feed.group(1))
            self._send_json({"deleted": True})
            return

        m_rule = re.fullmatch(r"/api/alerts/rules/(\d+)", path)
        if m_rule:
            ok = db.delete_alert_rule(int(m_rule.group(1)))
            self._send_json({"deleted": ok}, 200 if ok else 404)
            return

        self._send_json({"error": "Not found"}, 404)


def _background_scheduler() -> None:
    """Periodically sync feeds based on configured auto_refresh_minutes."""
    # Initial startup sync shortly after server starts
    time.sleep(1.0)
    try:
        collectors.sync_all_feeds()
    except Exception as e:
        print(f"[scheduler] Initial sync error: {e}")

    while True:
        try:
            mins = int(db.get_settings().get("auto_refresh_minutes", "15") or "15")
            mins = max(5, min(mins, 240))
        except ValueError:
            mins = 15
        time.sleep(mins * 60)
        try:
            collectors.sync_all_feeds()
        except Exception as e:
            print(f"[scheduler] Periodic sync error: {e}")


def run_server(host: str = "127.0.0.1", port: int = 8443, no_auto_sync: bool = False) -> None:
    db.init_db()
    if not no_auto_sync:
        threading.Thread(target=_background_scheduler, daemon=True).start()
    httpd = ThreadingHTTPServer((host, port), SentinelHandler)
    print(f"SentinelOSINT running at http://{host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down SentinelOSINT...")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SentinelOSINT Threat Intelligence Workbench")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8443, help="Bind port (default: 8443)")
    parser.add_argument("--no-auto-sync", action="store_true", help="Disable automatic background feed sync")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port, no_auto_sync=args.no_auto_sync)
