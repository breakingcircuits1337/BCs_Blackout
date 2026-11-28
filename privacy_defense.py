"""Local, offline-first privacy defense analysis. No outbound network calls."""
import argparse
import collections
import datetime
import html
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
import broker_intelligence as bi
import exposure_discovery as discovery
import privacy_operations as operations
import cpems
import privacy_store as security
import regulatory_evidence as regulatory
import metadata_store as metadata
import blackout_brand as brand

ROOT = Path(__file__).resolve().parent
STATES = ("suspected", "confirmed", "removal_requested", "reported_removed",
          "verified_removed", "reappeared", "dismissed")
TRANSITIONS = {
    "unknown": {"suspected", "confirmed"},
    "suspected": {"confirmed", "dismissed"},
    "confirmed": {"removal_requested", "reported_removed", "verified_removed", "dismissed"},
    "removal_requested": {"reported_removed", "verified_removed", "dismissed"},
    "reported_removed": {"verified_removed", "reappeared"},
    "verified_removed": {"reappeared", "verified_removed"},
    "reappeared": {"confirmed", "removal_requested", "reported_removed", "verified_removed"},
    "dismissed": {"suspected", "confirmed"},
}
RULES = [
    ("people-search", "critical", r"\b(people search|people finder|background check|person lookup)\b"),
    ("location", "critical", r"\b(location|geolocation|geospatial)\b"),
    ("financial", "high", r"\b(credit|financial|finance)\b"),
    ("health", "high", r"\b(health|medical|pharma)\b"),
    ("advertising", "medium", r"\b(advertising|marketing|adtech)\b"),
    ("business contact", "medium", r"\b(business contact|lead generation)\b"),
]
RANK = {"critical": 0, "high": 1, "medium": 2, "unknown": 3}
EVIDENCE_TYPES = ("public_listing", "search_result", "broker_response",
                  "manual_recheck", "authorized_notification")

def data_home():
    return Path(os.environ.get("FDB_HOME") or Path.home() / ".fuck_data_brokers")

def read_json(path, default):
    if not path.exists():
        return default
    return json.loads(path.read_text(encoding="utf-8"))

def snapshot(home=None, bundled=None, allow_prompt=True):
    """Read legacy data without changing it; never return the identity profile."""
    home = Path(home) if home is not None else data_home()
    bundled = Path(bundled) if bundled is not None else ROOT / "brokers.json"
    local = security.read_state(home, allow_prompt=allow_prompt)
    registry = dict(read_json(bundled, {}).get("brokers", {}))
    registry.update(local.get("brokers", {}))
    return registry, local.get("requests", {}), set(local.get("skip", []))

def domain(value):
    """Exact host only: not an ownership claim or public-suffix approximation."""
    if not isinstance(value, str) or not value.strip():
        return ""
    try:
        value = value.strip()
        parsed = urlsplit(value if "://" in value else "https://" + value)
        host = (parsed.hostname or "").lower().rstrip(".")
        if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
            return ""
        if host.startswith("www."):
            host = host[4:]
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host):
            return ""
        return host
    except ValueError:
        return ""

def intelligence(registry, reviewed=None, curated=None):
    """Name heuristics are tentative; unknown is not equivalent to low risk."""
    reviewed = reviewed or {}
    curated = curated or {}
    result = []
    for key, broker in registry.items():
        name = str(broker.get("name", key))
        category, priority, confidence = "unclassified", "unknown", "unknown"
        basis = "No reviewed classification"
        if key.startswith("app-"):
            category, basis = "platform", "Bundled platform entry"
        else:
            for cat, risk, pattern in RULES:
                if re.search(pattern, name, re.I):
                    category, priority, confidence = cat, risk, "low"
                    basis = "Name-based heuristic; review required"
                    break
        item = curated.get(key, {})
        if item:
            category, priority, confidence = item["category"], item["priority"], "reviewed"
            basis = item["source_url"]
        local = reviewed.get(key, {})
        local_override = False
        if (isinstance(local, dict) and local.get("priority") in RANK
                and isinstance(local.get("category"), str) and local["category"].strip()
                and evidence_url(local.get("source_url", ""))):
            category, priority, confidence = local["category"], local["priority"], "reviewed"
            basis = local["source_url"]
            local_override = True
        metadata = local if local_override else item
        channel = item.get("channel", {})
        website_domains = bi.domains(broker.get("website", ""), domain)
        privacy_domains = bi.domains(broker.get("rights_url", ""), domain)
        result.append({"id": key, "name": name, "category": category,
                       "priority": priority, "confidence": confidence, "basis": basis,
                       "source": str(broker.get("source", "")),
                       "website_domain": website_domains[0] if website_domains else "",
                       "privacy_domain": privacy_domains[0] if privacy_domains else "",
                       "website_domains": website_domains,
                       "privacy_domains": privacy_domains,
                       "canonical_id": bi.canonical_id(registry, key),
                       "review_origin": "local" if local_override else ("bundled" if item else "none"),
                       "reviewed_on": metadata.get("reviewed_on", ""),
                       "freshness": bi.freshness(metadata.get("reviewed_on", "")),
                       "source_type": metadata.get("source_type", "local" if local_override else ""),
                       "review_note": metadata.get("note", ""),
                       "additional_sources": metadata.get("additional_sources", []),
                       "reviewed_channel": channel,
                       "channel_freshness": bi.freshness(channel.get("reviewed_on", "")),
                       "email_domain": domain(str(broker.get("email", "")).rsplit("@", 1)[-1])
                       if "@" in str(broker.get("email", "")) else "",
                       "channel": "email" if broker.get("email") else
                       ("form/page" if broker.get("rights_url") else "unknown")})
    return sorted(result, key=lambda row: (RANK[row["priority"]], row["name"].casefold(), row["id"]))

def evidence_url(value):
    """Validate syntax only; never visit the URL."""
    if not isinstance(value, str) or not value.startswith("https://") or len(value) > 2048:
        return False
    try:
        p = urlsplit(value)
        return bool(domain(value) and not p.username and not p.password and
                    not any(c.isspace() for c in value))
    except ValueError:
        return False

def relationship_graph(rows, reviewed=None):
    """Separate observed shared hosts from documented, reviewed relationships."""
    nodes = [{"id": "broker:" + row["id"], "label": row["name"], "kind": "broker"} for row in rows]
    edges, groups = [], collections.defaultdict(set)
    for row in rows:
        for field in ("website_domain", "privacy_domain", "email_domain"):
            hosts = row.get(field + "s", [row[field]])
            for host in hosts:
                if not host:
                    continue
                groups[host].add(row["id"])
                edges.append({"from": "broker:" + row["id"], "to": "domain:" + host,
                              "kind": field, "confidence": "observed",
                              "source": row["source"] or "local registry"})
    nodes.extend({"id": "domain:" + host, "label": host, "kind": "domain"} for host in sorted(groups))
    ids = {row["id"] for row in rows}
    for link in reviewed or []:
        if not isinstance(link, dict):
            continue
        left, right = link.get("from"), link.get("to")
        if (not isinstance(left, str) or not isinstance(right, str) or
                left not in ids or right not in ids or left == right or
                link.get("kind") not in ("parent_of", "affiliate_of", "data_provider_to") or
                link.get("confidence") not in ("high", "medium", "low") or
                not evidence_url(link.get("source_url", ""))):
            continue
        edges.append({"from": "broker:" + left, "to": "broker:" + right,
                      "kind": link["kind"], "confidence": link["confidence"],
                      "source": link["source_url"], "reviewed_on": link.get("reviewed_on", ""),
                      "freshness": bi.freshness(link.get("reviewed_on", "")),
                      "note": link.get("note", "")})
    clusters = [{"domain": host, "brokers": sorted(members)} for host, members in sorted(groups.items())
                if len(members) > 1]
    return {"nodes": nodes, "edges": edges, "shared_domains": clusters}

def record_exposure(home, registry, broker, status, evidence_type, evidence, confirmed=False):
    if broker not in registry:
        raise ValueError("Unknown broker ID")
    if status not in STATES or evidence_type not in EVIDENCE_TYPES:
        raise ValueError("Invalid status or evidence type")
    if not evidence_url(evidence):
        raise ValueError("Provide an HTTPS evidence URL; it will not be fetched or stored in full")
    if status != "suspected" and not confirmed:
        raise ValueError("Explicit personal review required (--confirm)")
    if status in ("verified_removed", "reappeared") and evidence_type != "manual_recheck":
        raise ValueError("Verified removal and reappearance require a manual recheck")
    if status == "reported_removed" and evidence_type != "broker_response":
        raise ValueError("Reported removal requires broker response evidence")
    with metadata.connect(home, metadata.EXPOSURE, write=True) as db:
        db.execute("BEGIN IMMEDIATE")
        previous = db.execute("SELECT status FROM events WHERE broker=? ORDER BY id DESC LIMIT 1",
                              (broker,)).fetchone()
        before = previous[0] if previous else "unknown"
        if status not in TRANSITIONS[before]:
            raise ValueError("Invalid transition: " + before + " -> " + status)
        db.execute("INSERT INTO events(broker,status,evidence_type,evidence_host,recorded_at) VALUES(?,?,?,?,?)",
                   (broker, status, evidence_type, domain(evidence),
                    datetime.datetime.now(datetime.timezone.utc).isoformat()))
        db.commit()

def exposures(home):
    with metadata.connect(home, metadata.EXPOSURE) as db:
        if db is None:
            return {}
        return {row[0]: {"status": row[1], "evidence_type": row[2],
                         "evidence_host": row[3], "recorded_at": row[4]}
                for row in db.execute("SELECT broker,status,evidence_type,evidence_host,recorded_at FROM events ORDER BY id")}

def model(home=None, bundled=None, review_file=None, allow_prompt=True):
    home = Path(home) if home is not None else data_home()
    registry, requests, skipped = snapshot(home, bundled, allow_prompt=allow_prompt)
    review = read_json(Path(review_file), {}) if review_file else {}
    catalog = bi.validate_catalog(read_json(ROOT / "broker_intelligence.json",
                                 {"schema_version": 1, "classifications": {}, "relationships": []}), evidence_url)
    curated, relationships = bi.matched_catalog(catalog, registry)
    rows = intelligence(registry, review.get("classifications"), curated)
    graph = relationship_graph(rows, relationships + (review.get("relationships") or []))
    observed = exposures(home)
    counts = collections.Counter(str(req.get("state", "unknown")) for req in requests.values())
    request_rows = []
    for ref, req in requests.items():
        request_rows.append({"ref": ref, "broker": req.get("broker", ""),
                             "status": req.get("state", "unknown"), "due_at": req.get("due_at", 0),
                             "sent_at": req.get("sent_at", 0)})
    for row in rows:
        row["exposure"] = observed.get(row["id"], {}).get("status", "unknown")
        row["skipped"] = row["id"] in skipped
    return {"brokers": rows, "graph": graph, "exposures": observed,
            "requests": request_rows, "request_counts": dict(counts),
            "discovery_plan": discovery.investigation_plan(rows, observed),
            "monitoring": cpems.status(home), "exposure_history": cpems.history(home, limit=50),
            "regulatory_queue": regulatory.queue(requests),
            "exposure_counts": dict(collections.Counter(row["exposure"] for row in rows)),
            "intelligence_counts": {"directory_entries": len(rows),
                                    "canonical_entries": len({row["canonical_id"] for row in rows}),
                                    "source_backed_entries": sum(row["review_origin"] == "bundled" for row in rows),
                                    "source_backed_entities": len({row["canonical_id"] for row in rows if row["review_origin"] == "bundled"}),
                                    "review_due_entries": sum(row["freshness"] == "review_due" for row in rows),
                                    "reviewed_channels": sum(bool(row["reviewed_channel"]) for row in rows)}}

def render(data, nonce=None):
    """Render escaped, read-only HTML with a nonce-protected local graph script."""
    nonce = nonce or secrets.token_urlsafe(24)
    mark = (ROOT / "blackout-mark.svg").read_text(encoding="utf-8")
    graph_ui = (ROOT / "privacy_graph.html").read_text(encoding="utf-8")
    graph_script = (ROOT / "privacy_graph.js").read_text(encoding="utf-8")
    graph_css = (ROOT / "privacy_graph.css").read_text(encoding="utf-8")
    ops_ui = (ROOT / "privacy_operations.html").read_text(encoding="utf-8")
    ops_css = (ROOT / "privacy_operations.css").read_text(encoding="utf-8")
    ops_script = (ROOT / "privacy_operations.js").read_text(encoding="utf-8")
    ops_payload = html.escape(json.dumps(operations.build(data), ensure_ascii=True), quote=True)
    graph_payload = html.escape(json.dumps(data["graph"], ensure_ascii=True), quote=True)
    esc = lambda x: html.escape(str(x), quote=True)
    rows = data["brokers"]
    names = {row["id"]: row["name"] for row in rows}
    def table(headers, values):
        return ("<div class='scroll'><table><thead><tr>" +
                "".join("<th>" + esc(h) + "</th>" for h in headers) +
                "</tr></thead><tbody>" + "".join("<tr>" + "".join("<td>" + esc(v) + "</td>" for v in row)
                + "</tr>" for row in values) + "</tbody></table></div>")
    def date(value):
        try:
            return datetime.datetime.fromtimestamp(value, datetime.timezone.utc).date().isoformat() if value else "-"
        except (ValueError, TypeError, OverflowError, OSError):
            return "-"
    graph = data["graph"]
    observed = data["exposure_counts"]
    monitoring = data.get("monitoring", {})
    alerts = monitoring.get("alerts", [])
    monitor_panel = ("<h2 id='monitoring'>CPEMS — Continuous Personal Exposure Monitoring</h2>" +
                     "<p>Local review alerts only; no automatic searches, notices or exposure changes. Last run: " +
                     esc(monitoring.get("last_run") or "Not initialized") + " · Pending alerts: " +
                     esc(monitoring.get("pending_count", 0)) + " · Public registry baseline: " +
                     esc(monitoring.get("registry_count", 0)) + " entries.</p>" +
                     table(("Alert ID", "Type", "Broker", "Severity", "Review task", "Due (UTC)"),
                           [(a["id"], a["kind"], names.get(a["broker"], a["broker"]), a["severity"], a["message"],
                             date(a["due_at"])) for a in alerts]) +
                     "<p>Showing " + esc(len(alerts)) + " pending alerts. Run <code>python privacy_defense.py monitor run</code> to update the queue; use <code>monitor status</code> and <code>monitor ack ALERT_ID</code> to review it. Refresh this page after a run.</p>" +
                     "<h3>Recent exposure history</h3><p>Manual evidence events, newest first (up to 50). Repeated verified rechecks reset the review clock.</p>" +
                     table(("Broker", "State", "Evidence type", "Evidence host", "Recorded"),
                           [(names.get(e["broker"], e["broker"]), e["status"], e["evidence_type"], e["evidence_host"], e["recorded_at"])
                            for e in data.get("exposure_history", [])]))
    escalation = data.get("regulatory_queue", [])
    regulatory_panel = ("<h2 id='regulatory'>Regulatory evidence and complaint review</h2>" +
                        "<p>" + esc(len(escalation)) + " tracker cases flagged for review. These are not findings of legal noncompliance. No complaints are filed automatically.</p>" +
                        table(("Reference", "Broker", "Tracker state", "Review reason", "Potential authority"),
                              [(v["ref"], names.get(v["broker"], v["broker"]), v["state"], v["reason"], v["authority"])
                               for v in escalation[:100]]) +
                        "<p>Showing up to 100 cases. Use <code>python privacy_defense.py complaint list</code> and <code>complaint preview REF</code> in a private terminal. Review evidence and official filing requirements before exporting.</p>")
    cards = [("Directory entries", len(rows)), ("Source-backed entities", data["intelligence_counts"]["source_backed_entities"]), ("Request records", len(data["requests"])),
             ("Confirmed exposure", observed.get("confirmed", 0)),
             ("Reported removed", observed.get("reported_removed", 0)),
             ("Verified listing removed", observed.get("verified_removed", 0)),
             ("Reappeared", observed.get("reappeared", 0))]
    return ("<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width'>"
            "<title>BC&#39;s Blackout | Personal Privacy Operations Center</title><style>"
            "*{box-sizing:border-box}body{margin:0;background:#0c111b;color:#e1e9ee;font:16px system-ui,sans-serif}"
            ".blackout-brand{display:flex;align-items:center;gap:18px;padding:20px 0 26px;border-bottom:1px solid #53627b;margin-bottom:24px}"
            ".blackout-brand svg{width:92px;height:92px;flex:none}.blackout-brand h1{color:#e6e5ee;letter-spacing:.08em}"
            ".blackout-brand small{color:#b9a4ff;letter-spacing:.18em;font-weight:700}.blackout-brand p{margin:6px 0 0}"
            "main{max-width:1280px;margin:auto;padding:32px}h1{font-size:2.4rem;margin:0}h2{margin-top:2rem}"
            "p{color:#b5c4cf}nav{display:flex;gap:16px;flex-wrap:wrap}a{color:#82e3cf}.cards{display:grid;"
            "grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:24px 0}"
            ".card{background:#1a2832;padding:18px;border:1px solid #334954;border-radius:10px}"
            ".card strong{display:block;font-size:2rem;color:#82e3cf}.scroll{overflow:auto;max-height:520px}"
            "table{border-collapse:collapse;width:100%;background:#18252e}th,td{text-align:left;padding:12px;"
            "border-bottom:1px solid #334954;overflow-wrap:anywhere}th{position:sticky;top:0;background:#253743}"
             + graph_css + ops_css + "</style><main><header class='blackout-brand'>" + mark +
             "<div><small>BREAKING CIRCUITS</small><h1>BC&#39;S BLACKOUT</h1><p>Discover. Defend. Reclaim. · v" + esc(brand.VERSION) +
             " · Local dashboard · read-only</p></div></header>"
            "<nav><a href='#operations'>Operations center</a><a href='#monitoring'>CPEMS</a><a href='#regulatory'>Regulatory review</a><a href='#directory'>Broker intelligence</a><a href='#exposure'>Exposure</a>"
            "<a href='#discovery'>Discovery</a><a href='#requests'>Requests</a><a href='#graph'>Relationships</a></nav>" +
            ops_ui + "<div id=\"ops-payload\" hidden>" + ops_payload + "</div>" + monitor_panel + regulatory_panel + "<h2>Original overview and reference tables</h2><div class='cards'>" +
            "".join("<div class='card'><strong>" + esc(v) + "</strong>" + esc(k) + "</div>" for k, v in cards) +
            "</div><h2 id='exposure'>Exposure records</h2><p>Manual evidence only. A missing listing is not proof of complete deletion.</p>" +
            table(("Broker", "State", "Evidence type", "Evidence host", "Recorded"),
                  [(names.get(k, k), v["status"], v["evidence_type"], v["evidence_host"], v["recorded_at"])
                   for k, v in data["exposures"].items()]) +
            "<h2 id='discovery'>Privacy-preserving discovery</h2><p>Local investigation leads only. No personal searches have been sent. These are people-search candidates without an existing exposure case (except dismissed candidates); review your own records manually. The CLI can analyze copied evidence offline.</p>" +
            table(("Broker ID", "Broker", "Priority", "Classification confidence", "Published website hosts"),
                  [(v["broker_id"], v["name"], v["priority"], v["classification_confidence"], ", ".join(v["website_hosts"]))
                   for v in data["discovery_plan"]]) +
            "<p>Run <code>python privacy_defense.py discover plan</code> or <code>python privacy_defense.py discover scan --help</code> in a private terminal.</p>" +
            "<h2 id='requests'>Request history</h2><p>Legacy request states are not independent verification.</p>" +
            table(("Reference", "Broker", "State", "Due (UTC)"),
                  [(v["ref"], names.get(v["broker"], v["broker"]), v["status"], date(v["due_at"])) for v in data["requests"]]) +
            "<h2 id='directory'>Broker intelligence</h2><p>Heuristic priorities are tentative. Unknown does not mean safe. Use browser Find to search.</p>" +
            table(("ID", "Broker", "Category", "Priority", "Confidence", "Basis", "Source", "Channel", "Exposure", "Skipped"),
                  [(v["id"], v["name"], v["category"], v["priority"], v["confidence"], v["basis"], v["source"],
                    v["channel"], v["exposure"], v["skipped"]) for v in rows]) +
            "<h3>Source-backed intelligence and published privacy channels</h3><p>Review dates refer to source review, not successful submission. Channels are informational only. Review due after 180 days; no automatic contact.</p>" +
            table(("Broker", "Canonical ID", "Category", "Source type", "Reviewed", "Freshness", "Evidence", "Notes", "Privacy channel", "Scope", "Channel notes", "Channel review"),
                  [(v["name"], v["canonical_id"], v["category"], v["source_type"], v["reviewed_on"], v["freshness"],
                    v["basis"], v["review_note"], v["reviewed_channel"].get("url", ""),
                    v["reviewed_channel"].get("scope", ""), v["reviewed_channel"].get("note", ""),
                    v["channel_freshness"]) for v in rows if v["review_origin"] != "none"]) +
            "<h2 id='graph'>Relationship graph</h2><p>Shared domains are observed associations, not ownership. Reviewed links require sources.</p>" +
            graph_ui + "<div id=\"graph-payload\" hidden>" + graph_payload + "</div>" +
            "<script nonce=\"" + esc(nonce) + "\">" + graph_script + "\n" + ops_script + "</script>" +
            table(("Shared domain", "Associated brokers"), [(c["domain"], ", ".join(names.get(k,k) for k in c["brokers"]))
                  for c in graph["shared_domains"]]) +
            table(("From", "Relationship", "To", "Confidence", "Source"),
                  [(names.get(e["from"][7:], e["from"]), e["kind"], names.get(e["to"][7:], e["to"]), e["confidence"], e["source"])
                   for e in graph["edges"] if e["kind"] in ("parent_of", "affiliate_of", "data_provider_to")]) +
            "</main></html>")

def create_dashboard_server(home, port=0, review_file=None):
    """Construct the same read-only loopback server for CLI and desktop."""
    if security.is_vault(home):
        security.read_state(home, allow_prompt=False)
    route = "/" + secrets.token_urlsafe(24)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass  # do not log the private route
        def do_GET(self):
            if (self.headers.get("Host") != "127.0.0.1:" + str(self.server.server_port)
                    or self.path != route or self.headers.get("Sec-Fetch-Site") == "cross-site"):
                self.send_error(404)
                return
            try:
                nonce = secrets.token_urlsafe(24)
                body = render(model(home, review_file=review_file, allow_prompt=False), nonce=nonce).encode("utf-8")
            except (OSError, ValueError, sqlite3.Error):
                self.send_error(500, "Local data could not be read")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; connect-src 'none'")
            self.end_headers()
            self.wfile.write(body)
    class LocalServer(HTTPServer):
        def get_request(self):
            connection, address = super().get_request()
            connection.settimeout(5)
            return connection, address
    server = LocalServer(("127.0.0.1", port), Handler)
    return server, "http://127.0.0.1:" + str(server.server_port) + route


def dashboard(home, port, review_file=None):
    """Unlock in the terminal before starting the read-only server."""
    if security.is_vault(home):
        security.read_state(home)
    server, url = create_dashboard_server(home, port, review_file)
    with server:
        print("Open " + url + " (Ctrl+C to stop)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass

def main(argv=None):
    try:
        return _main(argv)
    finally:
        security.clear()


def _main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-file", type=Path, help="Optional reviewed public broker metadata JSON")
    subs = parser.add_subparsers(dest="command", required=True)
    web = subs.add_parser("dashboard")
    web.add_argument("--port", type=int, default=0)
    directory = subs.add_parser("intelligence")
    directory.add_argument("--search", default="")
    directory.add_argument("--priority", choices=tuple(RANK))
    directory.add_argument("--reviewed-only", action="store_true")
    directory.add_argument("--canonical-only", action="store_true")
    directory.add_argument("--category")
    subs.add_parser("intelligence-status")
    subs.add_parser("graph")
    subs.add_parser("exposures")
    complaint = subs.add_parser("complaint", help="Local regulatory evidence and complaint preparation")
    complaint_actions = complaint.add_subparsers(dest="complaint_action", required=True)
    complaint_actions.add_parser("list", help="List tracker cases flagged for review")
    complaint_actions.add_parser("preview", help="Review one minimized case timeline").add_argument("ref")
    export = complaint_actions.add_parser("export", help="Prepare a local evidence ZIP; never file a complaint")
    export.add_argument("ref")
    export.add_argument("--attach", action="append", default=[], metavar="KIND=PATH")
    export.add_argument("--include-request-text", action="store_true", help="Include current tracker request text, not proof of sending")
    complaint_actions.add_parser("verify", help="Check a plaintext ZIP manifest without extracting").add_argument("file", type=Path)
    vault = subs.add_parser("vault", help="Optional encrypted identity and request state")
    vault_actions = vault.add_subparsers(dest="vault_action", required=True)
    vault_actions.add_parser("enable")
    vault_actions.add_parser("status")
    vault_actions.add_parser("backup").add_argument("name")
    vault_actions.add_parser("migrate-metadata")
    vault_actions.add_parser("full-backup").add_argument("name")
    restore = vault_actions.add_parser("restore")
    restore.add_argument("file", type=Path)
    restore.add_argument("destination", type=Path)
    vault_actions.add_parser("export").add_argument("name")
    monitor = subs.add_parser("monitor", help="CPEMS local monitoring and review alerts")
    monitor_actions = monitor.add_subparsers(dest="monitor_action", required=True)
    monitor_actions.add_parser("run", help="Refresh local review alerts and public registry baseline")
    monitor_status = monitor_actions.add_parser("status", help="Read pending alerts without updating state")
    monitor_status.add_argument("--all-active", action="store_true", help="Include acknowledged active alerts")
    monitor_status.add_argument("--limit", type=int, choices=range(1, 1001), metavar="1-1000", default=100)
    ack = monitor_actions.add_parser("ack", help="Acknowledge an active alert; does not change evidence")
    ack.add_argument("alert_id")
    hist = monitor_actions.add_parser("history", help="Read manual exposure history")
    hist.add_argument("--broker")
    hist.add_argument("--limit", type=int, choices=range(1, 1001), metavar="1-1000", default=100)
    discover = subs.add_parser("discover", help="Offline investigation plan and own-data evidence matching")
    actions = discover.add_subparsers(dest="discovery_action", required=True)
    plan = actions.add_parser("plan", help="Prioritized broker leads without personal identifiers")
    plan.add_argument("--limit", type=int, choices=range(1, 101), metavar="1-100", default=20)
    for action in ("scan", "review"):
        command = actions.add_parser(action, help="Analyze local evidence" if action == "scan" else "Review and optionally record one suspected exposure")
        command.add_argument("--file", type=Path, help="Private local JSON batch; omit for hidden single-line paste")
        command.add_argument("--own-data", action="store_true", required=True, help="Evidence concerns my own data; I am authorized to process it")
        if action == "review":
            command.add_argument("--item", type=int, required=True)
            command.add_argument("--broker", help="Required for a shared host")
    add = subs.add_parser("record")
    add.add_argument("broker")
    add.add_argument("status", choices=STATES)
    add.add_argument("--type", required=True, choices=EVIDENCE_TYPES)
    add.add_argument("--confirm", action="store_true", help="I reviewed evidence about my own data")
    args = parser.parse_args(argv)
    home = data_home()
    try:
        if args.command == "complaint":
            if args.complaint_action == "verify":
                if args.file.stat().st_size > regulatory.MAX_TOTAL + 65536:
                    raise ValueError("Package exceeds size limit")
                value = regulatory.verify(security.read_bytes(args.file))
            elif args.complaint_action == "list":
                value = regulatory.queue(security.read_state(home).get("requests", {}))
            else:
                state = security.read_state(home)
                summary = regulatory.case(state, args.ref)
                summary = regulatory.case(state, args.ref, cpems.history(home, summary["broker_id"], limit=1000))
                if args.complaint_action == "preview":
                    value = summary
                else:
                    import sys
                    if not sys.stdin.isatty():
                        raise ValueError("Complaint export requires a private interactive terminal")
                    print(json.dumps(summary, indent=2, ensure_ascii=True))
                    print("Selected attachments:", len(args.attach), "· Include tracker request text:", args.include_request_text)
                    print("Review originals and redact unnecessary identifiers. Do not include identity documents or credentials.")
                    print("This creates a sensitive local package; no complaint is filed or transmitted.")
                    if input("Type PACKAGE to approve local export: ") != "PACKAGE":
                        print("Nothing exported.")
                        return 0
                    with security.writer_lock(home):
                        # Refuse to export a stale case if the legacy tracker changed during review.
                        latest = security.read_state(home)
                        if latest.get("requests", {}).get(args.ref) != state["requests"][args.ref] or latest.get("brokers", {}).get(summary["broker_id"]) != state.get("brokers", {}).get(summary["broker_id"]):
                            raise ValueError("Request or broker changed; review again")
                        request_text = state["requests"][args.ref].get("body", "") if args.include_request_text else None
                        raw = regulatory.package(summary, args.attach, request_text)
                        value = regulatory.save_package(home, raw)
                        value["package_sha256"] = regulatory.sha(raw)
                        value["filed"] = False
            print(json.dumps(value, indent=2, ensure_ascii=True))
            return 0
        if args.command == "vault":
            print(json.dumps(security.vault_command(home, args), indent=2, ensure_ascii=True))
            return 0
        if args.command == "dashboard":
            dashboard(home, args.port, args.review_file)
            return 0
        if args.command == "record":
            registry, _, _ = snapshot(home)
            # Prompt instead of putting a potentially identifying URL in shell history.
            url = security.prompt("Evidence URL (only host retained): ")
            record_exposure(home, registry, args.broker, args.status, args.type, url, args.confirm)
            print("Local exposure event recorded.")
            return 0
        if args.command == "monitor":
            if security.is_vault(home):
                security.read_state(home)
            if args.monitor_action == "run":
                data = model(home, review_file=args.review_file)
                value = cpems.run(home, data, ROOT / "brokers.json")
            elif args.monitor_action == "status":
                value = cpems.status(home, args.all_active, args.limit)
            elif args.monitor_action == "history":
                value = cpems.history(home, args.broker, args.limit)
            else:
                cpems.acknowledge(home, args.alert_id)
                value = {"acknowledged": args.alert_id}
            print(json.dumps(value, indent=2, ensure_ascii=True))
            return 0
        data = model(home, review_file=args.review_file)
        if args.command == "discover":
            if args.discovery_action == "plan":
                value = discovery.investigation_plan(data["brokers"], data["exposures"], args.limit)
            else:
                profile = security.read_state(home).get("profile")
                discovery.validate_profile(profile)
                if args.file:
                    items = discovery.read_batch(args.file)
                else:
                    import getpass
                    import sys
                    if not sys.stdin.isatty():
                        raise ValueError("Use a private terminal or an explicit local evidence file")
                    items = discovery.evidence_batch(getpass.getpass("Paste one-line JSON evidence (hidden): "))
                value = discovery.analyze(items, profile, data["brokers"], evidence_url, domain)
                if args.discovery_action == "review":
                    import sys
                    broker, host, source = discovery.review_candidate(value, args.item, args.broker)
                    if not discovery.can_record(data["brokers"], data["exposures"], broker):
                        raise ValueError("Broker skipped or already has an exposure case; use the existing tracker")
                    if not sys.stdin.isatty():
                        raise ValueError("Recording requires an interactive terminal")
                    print(json.dumps(value[args.item - 1], indent=2, ensure_ascii=True))
                    print("Selected broker:", broker)
                    print("This is a possible match, not verified exposure. Review the original evidence privately.")
                    if input("Record this as suspected? Type RECORD to approve: ") != "RECORD":
                        print("Nothing recorded.")
                        return 0
                    registry, _, _ = snapshot(home)
                    # Recheck current skip/case state after approval; the state machine also
                    # rejects concurrent invalid transitions for the selected broker.
                    latest = model(home, review_file=args.review_file)
                    if not discovery.can_record(latest["brokers"], latest["exposures"], broker):
                        raise ValueError("Broker state changed; nothing recorded")
                    record_exposure(home, registry, broker, "suspected", source, "https://" + host)
                    print("Suspected exposure recorded locally; no messages sent.")
                    return 0
        elif args.command == "intelligence":
            value = [row for row in data["brokers"] if args.search.casefold() in " ".join(
                     [row["name"], row["id"]] + row["website_domains"] + row["privacy_domains"]).casefold()
                     and (not args.priority or args.priority == row["priority"])
                     and (not args.category or args.category.casefold() == row["category"].casefold())
                     and (not args.reviewed_only or row["review_origin"] != "none")
                     and (not args.canonical_only or row["canonical_id"] == row["id"])]
        elif args.command == "intelligence-status":
            value = data["intelligence_counts"]
        else:
            value = data["graph" if args.command == "graph" else "exposures"]
        print(json.dumps(value, indent=2, ensure_ascii=True))
        return 0
    except (OSError, ValueError, sqlite3.Error) as exc:
        print("Privacy defense operation failed: " + str(exc), file=__import__("sys").stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
