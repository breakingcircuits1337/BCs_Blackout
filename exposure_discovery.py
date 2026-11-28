"""Privacy-preserving, offline discovery of possible exposure of the user's own data."""
import json
import re
import unicodedata
from pathlib import Path

MAX_BYTES = 256 * 1024
MAX_RESULTS = 50
MAX_TEXT = 4000
SOURCES = ("search_result", "public_listing", "authorized_notification")
ACTIVE_STATES = {"suspected", "confirmed", "removal_requested", "reappeared"}
RANK = {"critical": 0, "high": 1, "medium": 2, "unknown": 3}

def tokens(value):
    value = unicodedata.normalize("NFKC", str(value)).casefold()
    return re.findall(r"[^\W_]+", value, flags=re.UNICODE)

def phrase_present(phrase, text):
    wanted = tokens(phrase)
    if not wanted:
        return False
    words = tokens(text)
    return any(words[i:i + len(wanted)] == wanted
               for i in range(len(words) - len(wanted) + 1))

def email_present(address, text):
    address = str(address or "").strip()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", address):
        return False
    # Require a complete address rather than a substring of a longer one.
    return bool(re.search(r"(?<![\w.@+%!-])" + re.escape(address) +
                          r"(?![\w@+%!-]|\.[\w])", text, re.IGNORECASE))

def validate_profile(profile):
    if not isinstance(profile, dict):
        raise ValueError("Set up your own local profile with the original CLI first")
    if len(tokens(profile.get("name") or "")) < 2 and not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+", str(profile.get("email") or "")):
        raise ValueError("A local name or email is needed for matching")

def match_signals(profile, text):
    """Return signal labels only; neither identity nor source text is returned."""
    validate_profile(profile)
    signals = []
    if any(email_present(profile.get(field), text) for field in ("email", "email2")):
        signals.append("exact_email")
    name = profile.get("name") or ""
    if len(tokens(name)) >= 2 and phrase_present(name, text):
        signals.append("full_name")
    if profile.get("city") and phrase_present(profile["city"], text):
        signals.append("city")
    if "exact_email" in signals:
        confidence = "strong_candidate"
    elif "full_name" in signals and "city" in signals:
        confidence = "possible_candidate"
    elif "full_name" in signals:
        confidence = "weak_candidate"
    else:
        confidence = "no_match"
    return signals, confidence

def host_index(rows):
    """Map only explicitly published website hosts to canonical broker IDs."""
    result = {}
    for row in rows:
        canonical = row["canonical_id"]
        if canonical.startswith("app-") or row["id"].startswith("app-"):
            continue
        for host in row.get("website_domains", []):
            result.setdefault(host, set()).add(canonical)
    return result

def evidence_batch(raw):
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_BYTES:
        raise ValueError("Evidence batch exceeds size limit")
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        raise ValueError("Evidence must be a valid JSON array") from None
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_RESULTS:
        raise ValueError("Provide 1 to 50 evidence items")
    for item in value:
        if (not isinstance(item, dict) or set(item) != {"url", "text", "source"}
                or not all(isinstance(item.get(k), str) for k in ("url", "text", "source"))
                or item["source"] not in SOURCES or not item["text"].strip()
                or len(item["text"]) > MAX_TEXT or len(item["url"]) > 2048):
            raise ValueError("Invalid evidence item; use url, text and source fields only")
    return value

def read_batch(path):
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("Evidence batch exceeds size limit")
        return evidence_batch(raw.decode("utf-8"))
    except (OSError, UnicodeError):
        raise ValueError("Could not read the evidence file as UTF-8") from None

def analyze(items, profile, rows, valid_url, domain):
    validate_profile(profile)
    hosts = host_index(rows)
    result = []
    for number, item in enumerate(items, 1):
        if not valid_url(item["url"]):
            result.append({"item": number, "status": "invalid_url", "broker_ids": [],
                           "host": "", "signals": [], "confidence": "no_match"})
            continue
        host = domain(item["url"])
        ids = sorted(hosts.get(host, ()))
        if not ids:
            # Unknown hosts may themselves contain personal identifiers.
            result.append({"item": number, "status": "unmapped_host", "broker_ids": [],
                           "host": "", "signals": [], "confidence": "no_match"})
            continue
        signals, confidence = match_signals(profile, item["text"])
        status = "no_match" if confidence == "no_match" else (
            "ambiguous_broker" if len(ids) > 1 else "candidate")
        result.append({"item": number, "status": status, "broker_ids": ids,
                       "host": host, "signals": signals, "confidence": confidence,
                       "source": item["source"]})
    return result

def investigation_plan(rows, exposures, limit=20):
    """No identity-bearing queries or network requests; one lead per canonical entry."""
    grouped = {}
    states = {}
    for row in rows:
        canonical = row["canonical_id"]
        status = exposures.get(row["id"], {}).get("status", "unknown")
        states.setdefault(canonical, set()).add(status)
        if row["id"] != canonical or canonical.startswith("app-") or row.get("skipped"):
            continue
        if row.get("website_domains"):
            grouped[canonical] = row
    # Honor a skipped alias as a conservative stop for the whole identity.
    skipped = {row["canonical_id"] for row in rows if row.get("skipped")}
    leads = []
    for canonical, row in grouped.items():
        known = states.get(canonical, set())
        if canonical in skipped or known - {"unknown", "dismissed"}:
            continue
        if row["category"] != "people-search":
            continue
        leads.append({"broker_id": canonical, "name": row["name"], "priority": row["priority"],
                      "classification_confidence": row["confidence"],
                      "website_hosts": row["website_domains"],
                      "action": "Review your own public listing manually; no search sent"})
    return sorted(leads, key=lambda row: (RANK.get(row["priority"], 3),
                   row["name"].casefold(), row["broker_id"]))[:limit]

def review_candidate(results, item_number, broker=None):
    if item_number < 1 or item_number > len(results):
        raise ValueError("Invalid evidence item number")
    candidate = results[item_number - 1]
    if candidate["status"] not in ("candidate", "ambiguous_broker"):
        raise ValueError("Only a matched candidate can be recorded")
    ids = candidate["broker_ids"]
    if len(ids) > 1 and not broker:
        raise ValueError("Shared host: specify the broker after checking the listing")
    broker = broker or ids[0]
    if broker not in ids:
        raise ValueError("Broker is not associated with this published host")
    return broker, candidate["host"], candidate["source"]

def can_record(rows, exposures, broker):
    """Avoid resetting existing cases or recording against excluded broker aliases."""
    aliases = [row for row in rows if row["canonical_id"] == broker]
    if not aliases or any(row.get("skipped") for row in aliases):
        return False
    return all(exposures.get(row["id"], {}).get("status", "unknown") in
               ("unknown", "dismissed") for row in aliases)
