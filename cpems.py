"""CPEMS: local scheduled review, registry diffs and persistent alert lifecycle.

No network access, personal searches, email, or automatic exposure transitions.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time

from privacy_operations import deadline

DAY = 86400
RECHECK_DAYS = {"critical": 30, "high": 60, "medium": 90, "unknown": 90}
DB_NAME = "privacy_monitor.sqlite3"
KINDS = ("recheck_due", "reappearance", "request_overdue", "request_due_soon",
         "request_needs_review", "intelligence_review_due", "channel_review_due",
         "registry_added", "registry_removed", "registry_changed")
SEVERITY = {"critical": 0, "high": 1, "medium": 2, "info": 3}

def utc(stamp):
    return datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).isoformat()

def parse_time(value):
    try:
        dt = datetime.datetime.fromisoformat(value)
        return dt.timestamp() if dt.tzinfo is not None else None
    except (ValueError, TypeError, OverflowError, OSError):
        return None

def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":")).encode("utf-8")).hexdigest()

def registry_snapshot(path):
    """Compare only public bundled registry records, never private local overrides."""
    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        raise ValueError("Public registry snapshot is unreadable; previous baseline retained") from None
    entries = raw.get("brokers") if isinstance(raw, dict) else None
    if not isinstance(entries, dict) or not entries:
        raise ValueError("Public registry snapshot is empty or malformed; previous baseline retained")
    result = {}
    for key, row in entries.items():
        if not isinstance(key, str) or not isinstance(row, dict) or not isinstance(row.get("name"), str):
            raise ValueError("Malformed public registry record; previous baseline retained")
        if key.startswith("app-"):
            continue
        # Store only public ID and fingerprint; not full contact strings.
        result[key] = digest({k: row.get(k, "") for k in
                             ("name", "website", "rights_url", "email", "source", "same_as")})
    if not result:
        raise ValueError("No broker records in public snapshot; previous baseline retained")
    return result

def diff_registry(before, after):
    return {"registry_added": sorted(after.keys() - before.keys()),
            "registry_removed": sorted(before.keys() - after.keys()),
            "registry_changed": sorted(k for k in before.keys() & after.keys()
                                       if before[k] != after[k])}

def condition(kind, target, broker, severity, message, due_at=None):
    return {"id": digest([kind, target])[:32], "kind": kind, "broker": broker,
            "target": target, "severity": severity, "message": message, "due_at": due_at}

def conditions(data, now):
    """Derive review tasks; an existing manual exposure record is the only reappearance source."""
    rows = {r["id"]: r for r in data["brokers"]}
    skipped = {r["canonical_id"] for r in rows.values() if r.get("skipped")}
    out = []
    for key, exposure in data["exposures"].items():
        row = rows.get(key, {})
        canonical = row.get("canonical_id", key)
        if canonical in skipped:
            continue
        state = exposure.get("status")
        recorded = parse_time(exposure.get("recorded_at"))
        if state == "reappeared":
            occurrence = key + ":" + str(exposure.get("recorded_at", ""))
            out.append(condition("reappearance", occurrence, key, "critical",
                                 "User-recorded reappearance; review the evidence and remediation options."))
        if state == "reported_removed":
            out.append(condition("recheck_due", key, key, "high",
                                 "Broker reported removal; manually verify the previously confirmed listing.", recorded))
        elif state == "verified_removed" and recorded is not None:
            interval = RECHECK_DAYS.get(row.get("priority"), RECHECK_DAYS["unknown"])
            due = recorded + interval * DAY
            if due <= now:
                out.append(condition("recheck_due", key, key, "high",
                                     "Scheduled manual recheck is due; absence is not proof of complete deletion.", due))
    for req in data["requests"]:
        broker = req.get("broker", "")
        if rows.get(broker, {}).get("canonical_id", broker) in skipped:
            continue
        bucket = deadline(req, now)
        kinds = {"overdue": ("request_overdue", "high"),
                 "due_soon": ("request_due_soon", "medium"),
                 "needs_review": ("request_needs_review", "medium")}
        if bucket in kinds:
            kind, severity = kinds[bucket]
            out.append(condition(kind, req["ref"], broker, severity,
                                 "Review existing request correspondence and tracker status; not a legal determination.",
                                 req.get("due_at") if bucket != "needs_review" else None))
    for key, row in rows.items():
        if row.get("canonical_id") != key or key in skipped or key.startswith("app-"):
            continue
        if row.get("freshness") == "review_due":
            out.append(condition("intelligence_review_due", key, key, "info",
                                 "Broker intelligence source review is due; verify public sources manually."))
        if row.get("channel_freshness") == "review_due":
            out.append(condition("channel_review_due", key, key, "info",
                                 "Privacy channel review is due; check the published channel before use."))
    return out

def connect(home, write=False):
    home = Path(home)
    path = home / DB_NAME
    if path.is_symlink():
        raise ValueError("Refusing symlinked monitoring database")
    if not write:
        if not path.exists():
            return None
        return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.close(fd)
    if os.name == "posix":
        os.chmod(path, 0o600)
    db = sqlite3.connect(str(path), timeout=30)
    db.executescript("""
        CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS registry (id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS alerts (
            id TEXT PRIMARY KEY, kind TEXT NOT NULL, broker TEXT NOT NULL, target TEXT NOT NULL,
            severity TEXT NOT NULL, message TEXT NOT NULL, due_at REAL,
            first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
            active INTEGER NOT NULL, acknowledged INTEGER NOT NULL, persistent INTEGER NOT NULL);
    """)
    return db

def run(home, data, public_registry, now=None):
    """Transactional, idempotent condition reconciliation and public registry baseline update."""
    now = time.time() if now is None else now
    stamped = utc(now)
    current = registry_snapshot(public_registry)
    db = connect(home, True)
    try:
        db.execute("BEGIN IMMEDIATE")
        meta = dict(db.execute("SELECT key,value FROM meta"))
        previous = dict(db.execute("SELECT id,fingerprint FROM registry"))
        initialized = meta.get("initialized") == "1"
        # A sharply reduced snapshot could be a failed registry refresh. Fail closed.
        if initialized and len(current) < len(previous) * 0.5:
            raise ValueError("Public registry shrank by more than half; baseline retained for manual review")
        serial = int(meta.get("run_count", "0")) + 1
        changes = diff_registry(previous, current) if initialized else {k: [] for k in
                  ("registry_added", "registry_removed", "registry_changed")}
        active = conditions(data, now)
        active_ids = {a["id"] for a in active}
        for (alert_id,) in db.execute("SELECT id FROM alerts WHERE active=1 AND persistent=0").fetchall():
            if alert_id not in active_ids:
                db.execute("UPDATE alerts SET active=0,last_seen=? WHERE id=?", (stamped, alert_id))
        def save_alert(a, persistent=0):
            db.execute("""INSERT INTO alerts(id,kind,broker,target,severity,message,due_at,first_seen,last_seen,
                        active,acknowledged,persistent) VALUES(?,?,?,?,?,?,?,?,?,1,0,?)
                        ON CONFLICT(id) DO UPDATE SET
                        severity=excluded.severity,message=excluded.message,due_at=excluded.due_at,
                        last_seen=excluded.last_seen,
                        acknowledged=CASE WHEN alerts.active=0 OR alerts.due_at IS NOT excluded.due_at
                                      THEN 0 ELSE alerts.acknowledged END, active=1""",
                       (a["id"], a["kind"], a["broker"], a["target"], a["severity"], a["message"],
                        a["due_at"], stamped, stamped, persistent))
        for alert in active:
            save_alert(alert)
        for kind, keys in changes.items():
            for key in keys:
                a = condition(kind, key, key, "info",
                              "Public bundled registry entry " + kind.split("_")[1] +
                              "; not evidence of personal exposure.")
                a["id"] = digest([kind, key, serial])[:32]
                save_alert(a, 1)
        db.execute("DELETE FROM registry")
        db.executemany("INSERT INTO registry VALUES(?,?)", sorted(current.items()))
        for key, value in (("initialized", "1"), ("last_run", stamped), ("run_count", str(serial)),
                           ("registry_count", str(len(current)))):
            db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))
        db.commit()
        return {"baseline_created": not initialized, "registry_count": len(current),
                "registry_changes": {k: len(v) for k, v in changes.items()},
                "active_conditions": len(active), "last_run": stamped}
    finally:
        db.close()

def status(home, include_acknowledged=False, limit=100):
    db = connect(home)
    if db is None:
        return {"initialized": False, "last_run": "", "registry_count": 0,
                "pending_count": 0, "counts": {}, "alerts": [], "shown": 0}
    db.row_factory = sqlite3.Row
    try:
        meta = dict(db.execute("SELECT key,value FROM meta"))
        where = "active=1" if include_acknowledged else "active=1 AND acknowledged=0"
        counts = dict(db.execute("SELECT kind,COUNT(*) FROM alerts WHERE active=1 AND acknowledged=0 GROUP BY kind"))
        alerts = [dict(row) for row in db.execute("""SELECT id,kind,broker,target,severity,message,due_at,
                    first_seen,last_seen,acknowledged FROM alerts WHERE """ + where +
                    """ ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                    WHEN 'medium' THEN 2 ELSE 3 END, first_seen DESC,id LIMIT ?""", (limit,))]
        return {"initialized": meta.get("initialized") == "1", "last_run": meta.get("last_run", ""),
                "registry_count": int(meta.get("registry_count", "0")), "pending_count": sum(counts.values()),
                "counts": counts, "alerts": alerts, "shown": len(alerts)}
    finally:
        db.close()

def acknowledge(home, alert_id):
    if not isinstance(alert_id, str) or len(alert_id) != 32:
        raise ValueError("Provide the alert ID from monitor status")
    if not (Path(home) / DB_NAME).exists():
        raise ValueError("Run monitoring first")
    db = connect(home, True)
    try:
        result = db.execute("UPDATE alerts SET acknowledged=1 WHERE id=? AND active=1", (alert_id,))
        db.commit()
        if not result.rowcount:
            raise ValueError("No active alert with that ID")
    finally:
        db.close()

def history(home, broker=None, limit=100):
    """Read original append-only exposure events; do not create a database."""
    path = Path(home) / "privacy_exposure.sqlite3"
    if path.is_symlink():
        raise ValueError("Refusing symlinked exposure database")
    if not path.exists():
        return []
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        query = "SELECT id,broker,status,evidence_type,evidence_host,recorded_at FROM events"
        args = []
        if broker is not None:
            query += " WHERE broker=?"
            args.append(broker)
        return [dict(row) for row in db.execute(query + " ORDER BY id DESC LIMIT ?", args + [limit])]
    finally:
        db.close()
