"""Local complaint preparation and evidence packaging; never files or sends a complaint."""
import datetime
import hashlib
import io
import json
import re
import secrets
import time
import zipfile
from pathlib import Path

import privacy_store as security
from privacy_operations import deadline, timestamp

ROUTES = {
    "ccpa": ("California Privacy Protection Agency", "https://www.cppa.ca.gov/webapplications/complaint",
             "Check whether the issue is within the agency's consumer privacy jurisdiction."),
    "us_other": ("State or territory attorney general / relevant privacy regulator",
                 "https://www.naag.org/our-work/center-for-consumer-protection/consumer-file-a-complaint/",
                 "This directory is a starting point; identify the applicable state law and responsible agency."),
    "pipeda": ("Office of the Privacy Commissioner of Canada", "https://www.priv.gc.ca/en/report-a-concern/",
               "Check federal versus provincial jurisdiction and document your attempt to resolve the issue."),
    "quebec": ("Commission d'accès à l'information du Québec", "https://plainte.cai.gouv.qc.ca/",
               "Check whether a complaint or another recourse is appropriate for your issue."),
    "gdpr": ("Relevant national data protection authority", "https://www.edpb.europa.eu/about-edpb/our-members_en",
             "Use the authority directory to identify the competent national authority, not the EDPB itself."),
    "uk_gdpr": ("Information Commission (ICO)", "https://ico.org.uk/make-a-complaint/",
                "Review the current complaint instructions and your correspondence with the organisation."),
    "lgpd": ("Autoridade Nacional de Proteção de Dados", "https://www.gov.br/anpd/pt-br/canais_atendimento/cidadao-titular-de-dados/denuncia-peticao-de-titular-referente-lgpd",
             "Check the data-subject petition route and evidence of the prior request; submissions may be shared with the controller."),
}
ROUTE_REVIEWED = "2026-11-28"
MAX_ATTACHMENT = 4 * 1024 * 1024
MAX_TOTAL = 20 * 1024 * 1024
MAX_ATTACHMENTS = 8
ATTACHMENT_KINDS = {"sent_request", "broker_reply", "followup_sent", "listing", "form", "other"}
EXTENSIONS = {".pdf", ".png", ".jpg", ".jpeg", ".txt", ".eml"}
REF = re.compile(r"req-[0-9a-f]{8}")
# Only recognized legacy event descriptions are included; never export arbitrary log text.
LOG_EVENT = re.compile(r"(?:Letter written\.|Form sheet written\.|(?:Sent|Form submitted)\. They have until \d{4}-\d{2}-\d{2}\.|Reply: [a-z_]+\.|Answer written \([a-z_]+\)\.|Final notice written\. They have \d+ days\.|Reminder written\.|Their form demands an identity document\.|(?:Answer [a-z -]+|Reminder|Final notice) sent\.)", re.I)
EXPOSURE_STATES = {"suspected","confirmed","removal_requested","reported_removed","verified_removed","reappeared","dismissed"}
EVIDENCE_TYPES = {"public_listing","search_result","broker_response","manual_recheck","authorized_notification"}

def route(law):
    value = ROUTES.get(law)
    if not value:
        return {"authority": "Not determined", "url": "", "note": "No mapped route; identify the applicable jurisdiction independently.", "reviewed_on": ""}
    return {"authority": value[0], "url": value[1], "note": value[2], "reviewed_on": ROUTE_REVIEWED}

def utc(value):
    stamp = timestamp(value)
    return datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).isoformat() if stamp else ""

def assessment(request, now):
    state = request.get("state", "unknown")
    bucket = deadline({"status": state, "sent_at": request.get("sent_at"), "due_at": request.get("due_at")}, now)
    if state in ("done", "no_record"):
        return "closed_tracker"
    if state == "id_wall":
        return "identity_verification_review"
    if state == "refused":
        return "refusal_review"
    if bucket == "overdue":
        return "overdue_tracker_review"
    if state in ("bounced", "form"):
        return "channel_review"
    return "not_flagged"

def queue(requests, now=None):
    now = time.time() if now is None else now
    output = []
    for ref, req in requests.items():
        if not isinstance(ref, str) or not REF.fullmatch(ref):
            continue
        kind = assessment(req, now)
        if kind in ("not_flagged", "closed_tracker"):
            continue
        law = req.get("law", "")
        output.append({"ref": ref, "broker": req.get("broker", ""), "state": req.get("state", "unknown"),
                       "reason": kind, "law": law, "authority": route(law)["authority"]})
    return sorted(output, key=lambda x: (x["reason"], x["ref"]))

def timeline(request, events):
    entries = []
    for field, label in (("sent_at", "Initial submission recorded by tracker; verify original receipt"),
                         ("due_at", "Initial response tracker deadline; not a legal finding")):
        date = utc(request.get(field))
        if date:
            entries.append({"date": date, "source": "request_tracker", "event": label})
    for entry in request.get("log", []):
        if not isinstance(entry, str):
            continue
        date, sep, event = entry.partition("  ")
        try:
            datetime.date.fromisoformat(date)
        except ValueError:
            continue
        if sep and LOG_EVENT.fullmatch(event):
            entries.append({"date": date, "source": "legacy_log_day_precision",
                            "event": event + " [tracker record, not independent evidence]"})
    # Only the selected broker's exposure history is supplied by the caller. It may
    # include other request cycles, so keep it explicitly broker-level.
    for event in events:
        state, kind = event.get("status"), event.get("evidence_type")
        date = event.get("recorded_at")
        if state not in EXPOSURE_STATES or kind not in EVIDENCE_TYPES or not isinstance(date, str):
            continue
        try:
            parsed = datetime.datetime.fromisoformat(date)
            if parsed.tzinfo is None:
                continue
            date = parsed.astimezone(datetime.timezone.utc).isoformat()
        except (ValueError, OverflowError):
            continue
        entries.append({"date": date, "source": "broker_level_manual_exposure",
                        "event": state + " / " + kind})
    return sorted(entries, key=lambda e: (e["date"], e["source"]))

def case(state, ref, events=(), now=None):
    if not isinstance(ref, str) or not REF.fullmatch(ref) or ref not in state.get("requests", {}):
        raise ValueError("Choose a valid request reference from the local tracker")
    request = state["requests"][ref]
    broker_id = request.get("broker", "")
    broker = state.get("brokers", {}).get(broker_id, {})
    law = request.get("law", "")
    now = time.time() if now is None else now
    related = [e for e in events if e.get("broker") == broker_id]
    return {"ref": ref, "broker_id": broker_id, "broker_name": broker.get("name", broker_id),
            "law": law, "request_state": request.get("state", "unknown"),
            "review_reason": assessment(request, now), "routing": route(law),
            "generated_at": utc(now), "timeline": timeline(request, related),
            "history_scope": "Selected request log plus up to 1,000 broker-level manual exposure events; not a complete mailbox history.",
            "history_may_be_truncated": len(related) >= 1000}

def json_bytes(value):
    return (json.dumps(value, indent=2, ensure_ascii=True, sort_keys=True) + "\n").encode("utf-8")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def read_attachment(spec):
    kind, sep, name = spec.partition("=")
    if not sep or kind not in ATTACHMENT_KINDS or not name:
        raise ValueError("Attachment must be KIND=PATH with a supported evidence kind")
    path = Path(name)
    extension = path.suffix.lower()
    if extension not in EXTENSIONS:
        raise ValueError("Unsupported attachment type; use PDF, PNG, JPEG, TXT or EML")
    # read_bytes rejects symlinks/nonregular files and bounds input; use a smaller cap here.
    try:
        security.checked_file(path)
        if path.stat().st_size > MAX_ATTACHMENT:
            raise ValueError("Attachment exceeds 4 MiB")
        raw = security.read_bytes(path)
    except OSError:
        raise ValueError("Could not read selected attachment") from None
    if not raw or len(raw) > MAX_ATTACHMENT:
        raise ValueError("Attachment is empty or exceeds 4 MiB")
    return kind, extension, raw

def draft(summary):
    routing = summary["routing"]
    return "\n".join([
        "DRAFT FOR PERSONAL REVIEW — NOT FILED", "",
        "To: " + routing["authority"], "Potential route: " + (routing["url"] or "[identify authority]"),
        "Request reference: " + summary["ref"], "Organisation: " + summary["broker_name"],
        "Privacy framework selected in tracker: " + (summary["law"] or "unknown"),
        "Tracker status: " + summary["request_state"],
        "Review reason: " + summary["review_reason"], "",
        "I am seeking assistance regarding a privacy request concerning my own personal information.",
        "[Add your contact details only as required by the regulator.]",
        "[Describe the request, dates, actual replies, and outstanding issue in your own words.]",
        "[Explain the outcome you seek and how you tried to resolve the matter.]",
        "[Check each claim against original evidence and remove unnecessary personal or third-party information.]",
        "", routing["note"],
        "Tracker records and classifications are not proof of a violation, receipt, or delivery.",
        "Review the current official procedure, jurisdiction, time limits and required evidence before filing.",
        "This draft is not legal advice, a signed statement, or a submitted complaint.", ""
    ])

def package(summary, specs=(), request_text=None):
    """ZIP_STORED package; never includes the full state or profile automatically."""
    if len(specs) > MAX_ATTACHMENTS:
        raise ValueError("At most eight attachments per package")
    files = {"case.json": json_bytes(summary), "complaint-draft.txt": draft(summary).encode("utf-8"),
             "evidence-notes.txt": (
                 "Review all contents before sharing. Attach original submission/receipt and actual broker replies where available.\n"
                 "Legacy logs and exposure entries are local tracker records, not independent authentication.\n"
                 "Drafted follow-ups do not prove sending; no reply is not established by a tracker status.\n"
                 "User-selected attachments are unverified copies; redact unnecessary personal/third-party data before packaging.\n"
                 "SHA-256 detects changes relative to the manifest, not authenticity or independent chain of custody.\n"
                 "The manifest is unsigned; an attacker can replace it and the contents together.\n"
                 "Do not attach identity documents or credentials. A regulator may have a different required format.\n").encode("utf-8")}
    items = []
    if request_text is not None:
        files["tracker-request-text.txt"] = ("CURRENT TRACKER COPY — NOT PROOF OF WHAT WAS SENT\n\n" + request_text).encode("utf-8")
    for index, spec in enumerate(specs, 1):
        kind, ext, raw = read_attachment(spec)
        name = "evidence-" + str(index).zfill(2) + "-" + kind + ext
        files[name] = raw
        items.append({"name": name, "kind": kind, "provenance": "user_selected_unverified_copy"})
        if sum(len(v) for v in files.values()) > MAX_TOTAL:
            raise ValueError("Evidence package exceeds 20 MiB")
    if sum(len(v) for v in files.values()) > MAX_TOTAL:
        raise ValueError("Evidence package exceeds 20 MiB")
    manifest = {"schema_version": 1, "algorithm": "SHA-256",
                "attachments": items, "files": [{"name": name, "bytes": len(raw), "sha256": sha(raw)}
                                              for name, raw in sorted(files.items())]}
    files["manifest.json"] = json_bytes(manifest)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_STORED) as archive:
        for name, raw in sorted(files.items()):
            archive.writestr(name, raw)
    return output.getvalue()

MEMBER = re.compile(r"(?:case\.json|complaint-draft\.txt|evidence-notes\.txt|tracker-request-text\.txt|manifest\.json|evidence-\d{2}-(?:sent_request|broker_reply|followup_sent|listing|form|other)\.(?:pdf|png|jpg|jpeg|txt|eml))")

def verify(raw):
    """Verify exact member set and digests without extracting or opening attachments."""
    if len(raw) > MAX_TOTAL + 65536:
        raise ValueError("Package exceeds size limit")
    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as archive:
            info = archive.infolist()
            names = [item.filename for item in info]
            if (len(info) > MAX_ATTACHMENTS + 5 or len(names) != len(set(names))
                    or not all(MEMBER.fullmatch(name) for name in names)
                    or any(item.compress_type != zipfile.ZIP_STORED or item.flag_bits & 1 for item in info)
                    or sum(item.file_size for item in info) > MAX_TOTAL + 16384
                    or not {"manifest.json","case.json","complaint-draft.txt","evidence-notes.txt"} <= set(names)):
                raise ValueError("Unexpected package structure")
            manifest = json.loads(archive.read("manifest.json").decode("utf-8"))
            if not isinstance(manifest, dict) or manifest.get("schema_version") != 1 or manifest.get("algorithm") != "SHA-256":
                raise ValueError("Unsupported manifest")
            records = manifest.get("files")
            if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
                raise ValueError("Invalid manifest")
            expected = [item.get("name") for item in records]
            if (not all(isinstance(n,str) for n in expected) or len(expected) != len(set(expected))
                    or set(expected) != set(names) - {"manifest.json"}):
                raise ValueError("Manifest member mismatch")
            attachments = manifest.get("attachments")
            if not isinstance(attachments, list) or not all(isinstance(item, dict) for item in attachments):
                raise ValueError("Invalid attachment provenance")
            declared = [item.get("name") for item in attachments]
            actual = {name for name in names if name.startswith("evidence-") and name != "evidence-notes.txt"}
            if (not all(isinstance(name, str) for name in declared) or len(declared) != len(set(declared))
                    or set(declared) != actual or len(declared) > MAX_ATTACHMENTS
                    or any(item.get("kind") not in ATTACHMENT_KINDS or
                           item.get("provenance") != "user_selected_unverified_copy" or
                           not item["name"].startswith("evidence-" + str(index).zfill(2) + "-" + item["kind"] + ".")
                           for index, item in enumerate(attachments, 1))
                    or any(item.file_size > MAX_ATTACHMENT for item in info if item.filename in actual)):
                raise ValueError("Attachment manifest mismatch")
            for item in records:
                content = archive.read(item["name"])
                if item.get("bytes") != len(content) or item.get("sha256") != sha(content):
                    raise ValueError("Package integrity check failed")
            return {"integrity_ok": True, "files_checked": len(records),
                    "package_sha256": sha(raw), "authenticity_verified": False}
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, UnicodeError, KeyError, TypeError, RecursionError, OSError):
        raise ValueError("Invalid or unreadable evidence package") from None

def save_package(home, raw):
    name = "complaint-" + secrets.token_hex(12) + ".zip"
    if security.is_vault(home):
        return {"path": security.write_outbox(home, name, raw), "encrypted": True, "export_name": name}
    folder = security.private_dir(Path(home) / "complaint-exports")
    return {"path": security.exclusive_write(folder / name, raw), "encrypted": False}
