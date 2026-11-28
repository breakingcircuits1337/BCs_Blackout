"""Offline validation and enrichment for public broker intelligence metadata."""
import datetime
import re

REVIEW_MAX_AGE = 180
PRIORITIES = ("critical", "high", "medium", "unknown")
RELATIONS = ("parent_of", "affiliate_of", "data_provider_to")
SCOPES = ("listing_suppression", "privacy_choices", "sale_opt_out", "deletion")
SOURCE_TYPES = ("company", "regulator", "registry")

def normalized(value):
    return re.sub(r"[^a-z0-9]", "", str(value).casefold())

def review_age(value, today=None):
    try:
        date = datetime.date.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    age = ((today or datetime.date.today()) - date).days
    return age if age >= 0 else None

def canonical_id(registry, key):
    """Follow explicit registry alias references only when normalized names agree."""
    seen = set()
    current = key
    while current in registry:
        if current in seen:
            return key
        seen.add(current)
        target = registry[current].get("same_as")
        if not target:
            return current
        if (not isinstance(target, str) or target not in registry or
                normalized(registry[current].get("name", "")) != normalized(registry[target].get("name", ""))):
            return key
        current = target
    return key

def validate_catalog(catalog, valid_url, today=None):
    """Reject malformed or future-dated bundled records; this is not source verification."""
    if not isinstance(catalog, dict) or catalog.get("schema_version") != 1:
        raise ValueError("Unsupported intelligence schema")
    records, links = catalog.get("classifications"), catalog.get("relationships")
    if not isinstance(records, dict) or not isinstance(links, list):
        raise ValueError("Invalid intelligence catalog")
    def require(ok, label):
        if not ok:
            raise ValueError("Invalid intelligence record: " + label)
    def nonempty(value):
        return isinstance(value, str) and bool(value.strip())
    for key, item in records.items():
        require(isinstance(item, dict), key)
        require(all(nonempty(item.get(k)) for k in ("expected_name", "category", "note")), key)
        require(item.get("priority") in PRIORITIES and item.get("source_type") in SOURCE_TYPES, key)
        require(valid_url(item.get("source_url", "")) and review_age(item.get("reviewed_on"), today) is not None, key)
        extra = item.get("additional_sources", [])
        require(isinstance(extra, list) and all(valid_url(u) for u in extra), key)
        if "channel" in item:
            c = item["channel"]
            require(isinstance(c, dict), key)
            require(c.get("scope") in SCOPES and valid_url(c.get("url", "")) and
                    nonempty(c.get("note")) and review_age(c.get("reviewed_on"), today) is not None, key)
    seen = set()
    for item in links:
        require(isinstance(item, dict), "relationship")
        left, right, kind = item.get("from"), item.get("to"), item.get("kind")
        require(isinstance(left, str) and isinstance(right, str) and left in records and right in records and left != right, "relationship endpoints")
        require(kind in RELATIONS and item.get("confidence") in ("low", "medium", "high"), "relationship type")
        require(valid_url(item.get("source_url", "")) and nonempty(item.get("note")) and
                review_age(item.get("reviewed_on"), today) is not None, "relationship evidence")
        pair = tuple(sorted((left, right))) if kind == "affiliate_of" else (left, right)
        key = (pair, kind)
        require(key not in seen, "duplicate relationship")
        seen.add(key)
    return catalog

def matched_catalog(catalog, registry):
    """Do not attach metadata to a reused registry ID or a mismatched identity."""
    records = catalog["classifications"]
    matched = {}
    for key, broker in registry.items():
        canonical = canonical_id(registry, key)
        item = records.get(canonical)
        if item and normalized(registry[canonical].get("name", "")) == normalized(item["expected_name"]):
            matched[key] = item
    links = [link for link in catalog["relationships"]
             if link["from"] in matched and link["to"] in matched
             and canonical_id(registry, link["from"]) == link["from"]
             and canonical_id(registry, link["to"]) == link["to"]]
    return matched, links

def domains(value, domain):
    """Registry fields may contain comma/semicolon separated published domains."""
    if not isinstance(value, str):
        return []
    return sorted({host for part in re.split(r"[;,]", value) if (host := domain(part))})

def freshness(date):
    age = review_age(date)
    return "undated" if age is None else ("review_due" if age > REVIEW_MAX_AGE else "reviewed")
