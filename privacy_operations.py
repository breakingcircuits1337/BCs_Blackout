"""Read-only analytics for the local Privacy Operations Center."""
import collections
import datetime
import math
import time

PRIORITIES = ("critical", "high", "medium", "unknown")
EXPOSURE_STATES = ("suspected", "confirmed", "removal_requested", "reported_removed",
                   "verified_removed", "reappeared", "dismissed")
WAITING = {"sent", "acknowledged", "answered"}
CLOSED = {"done", "no_record"}
BLOCKED = {"form", "id_wall", "refused", "bounced"}

def timestamp(value):
    if (isinstance(value, (int, float)) and not isinstance(value, bool)
            and math.isfinite(value) and 0 < value <= 253402300799):
        return value
    return 0

def deadline(request, now):
    """Legacy initial-response timer only; never infer a legal violation."""
    state = request.get("status")
    due, sent = timestamp(request.get("due_at")), timestamp(request.get("sent_at"))
    if state in CLOSED:
        return "closed"
    if state in BLOCKED:
        return "needs_review"
    if state == "draft":
        return "not_sent"
    if state not in WAITING:
        return "unknown"
    if not due or not sent or due < sent or sent > now:
        return "unknown"
    if due < now:
        return "overdue"
    if due <= now + 7 * 86400:
        return "due_soon"
    return "scheduled"

def build(data, now=None):
    """Minimized projection: no profile, request bodies, email addresses or raw evidence URLs."""
    now = time.time() if now is None else now
    rows = data["brokers"]
    group = collections.defaultdict(list)
    ids = {row["id"]: row for row in rows}
    for row in rows:
        group[row["canonical_id"]].append(row)
    for key in data["exposures"]:
        if key not in ids:
            group[key]  # retain cases whose directory entry disappeared
    for req in data["requests"]:
        key = req.get("broker", "")
        if key and key not in ids:
            group[key]
    cases = collections.defaultdict(list)
    for key, item in data["exposures"].items():
        canonical = ids.get(key, {}).get("canonical_id", key)
        cases[canonical].append({"broker_id": key, "status": item["status"],
                                 "evidence_type": item["evidence_type"],
                                 "evidence_host": item["evidence_host"],
                                 "recorded_at": item["recorded_at"]})
    requests = collections.defaultdict(list)
    for req in data["requests"]:
        key = req.get("broker", "")
        canonical = ids.get(key, {}).get("canonical_id", key)
        bucket = deadline(req, now)
        item = {"ref": req["ref"], "broker_id": key, "status": req["status"],
                "deadline": bucket, "due_at": timestamp(req.get("due_at")) if bucket in
                ("overdue", "due_soon", "scheduled") else 0}
        requests[canonical].append(item)
        if canonical not in group:
            group[canonical]  # include even a malformed/missing broker reference
    leads = {item["broker_id"] for item in data["discovery_plan"]}
    entities = []
    for canonical, members in group.items():
        row = next((r for r in members if r["id"] == canonical), members[0] if members else {})
        ec, rc = cases[canonical], requests[canonical]
        priority = row.get("priority", "unknown")
        if priority not in PRIORITIES:
            priority = "unknown"
        entities.append({
            "id": canonical, "name": row.get("name", canonical or "Unknown broker"),
            "aliases": [{"id": r["id"], "name": r["name"]} for r in members],
            "category": row.get("category", "unclassified"),
            "priority": priority, "confidence": row.get("confidence", "unknown"),
            "source": row.get("source", ""), "basis": row.get("basis", ""),
            "review_origin": row.get("review_origin", "none"),
            "freshness": row.get("freshness", "undated"),
            "website_hosts": sorted({host for r in members for host in r.get("website_domains", [])}),
            "channel": {k: row.get("reviewed_channel", {}).get(k, "") for k in ("url", "scope", "note")},
            "skipped": any(r.get("skipped") for r in members),
            "platform": canonical.startswith("app-"),
            "missing_registry": not members,
            "discovery_lead": canonical in leads,
            "exposures": ec, "requests": rc,
        })
    entities.sort(key=lambda r: (PRIORITIES.index(r["priority"]), r["name"].casefold(), r["id"]))
    exposure_counts = collections.Counter(c["status"] for e in entities for c in e["exposures"])
    request_counts = collections.Counter(c["status"] for e in entities for c in e["requests"])
    deadline_counts = collections.Counter(c["deadline"] for e in entities for c in e["requests"])
    risk_counts = collections.Counter(e["priority"] for e in entities if not e["platform"] and not e["missing_registry"])
    return {"entities": entities, "generated_at": datetime.datetime.fromtimestamp(now, datetime.timezone.utc).isoformat(),
            "exposure_counts": dict(exposure_counts), "request_counts": dict(request_counts),
            "deadline_counts": dict(deadline_counts), "risk_counts": dict(risk_counts)}
