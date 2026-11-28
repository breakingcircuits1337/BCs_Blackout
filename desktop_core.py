"""Desktop orchestration without UI dependencies. All actions are local."""
import json
import os
from pathlib import Path
import threading

import cpems
import exposure_discovery as discovery
import fuck_data_brokers as legacy
import privacy_defense as defense
import privacy_store as security
import regulatory_evidence as regulatory
import metadata_store as metadata
import vault_recovery

ASSETS = ("brokers.json", "more_brokers.json", "platforms.json", "learned.json",
          "broker_intelligence.json", "privacy_graph.html", "privacy_graph.js",
          "privacy_graph.css", "privacy_operations.html", "privacy_operations.js",
          "privacy_operations.css", "blackout-mark.svg", "blackout-mark.png")

class DesktopSession:
    def __init__(self, home):
        self.home = Path(home)
        self.unlocked = False
        self.server = None
        self.thread = None
        self.scan_profile = None

    def vaulted(self):
        return security.is_vault(self.home)

    def unlock(self, phrase=None):
        if self.vaulted() and not phrase:
            raise security.SecurityError("Enter your vault passphrase")
        security.read_state(self.home, passphrase=phrase, allow_prompt=False)
        self.unlocked = True

    def require(self):
        if not self.unlocked:
            raise security.SecurityError("Unlock the desktop session first")

    def state(self):
        self.require()
        return security.read_state(self.home, allow_prompt=False)

    def lock(self):
        self.stop_dashboard()
        self.unlocked = False
        self.scan_profile = None
        security.clear()

    def setup(self, name, email, city, region, country, place, email2=""):
        self.require()
        with security.writer_lock(self.home):
            state = self.state()
            legacy.set_profile(state, name, email, city, region, country, place, email2)
            # Existing local contacts and request references are never overwritten.
            bundled = json.loads((defense.ROOT / "brokers.json").read_text(encoding="utf-8"))["brokers"]
            for key, broker in legacy.usable(bundled).items():
                state["brokers"].setdefault(key, broker)
            security.write_state(self.home, state)
        self.scan_profile = None
        return len(state["brokers"])

    def enable_vault(self, phrase):
        self.require()
        self.stop_dashboard()
        with security.writer_lock(self.home):
            security.enable(self.home, phrase)
        self.lock()

    def migration_needed(self):
        return self.vaulted() and 'legacy' in metadata.status(self.home).values()

    def migrate_metadata(self):
        self.require()
        self.stop_dashboard()
        with security.writer_lock(self.home):
            return metadata.migrate(self.home)

    def full_backup(self, name):
        self.require()
        with security.writer_lock(self.home):
            return vault_recovery.backup(self.home, name)

    def backup(self, name):
        self.require()
        with security.writer_lock(self.home):
            return security.backup(self.home, name)

    def start_dashboard(self):
        self.require()
        if self.server is None:
            self.server, url = defense.create_dashboard_server(self.home, 0)
            self.url = url
            self.thread = threading.Thread(target=self.server.serve_forever,
                                           kwargs={"poll_interval": 0.2}, daemon=True)
            self.thread.start()
        return self.url

    def stop_dashboard(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=5)
            self.server = self.thread = None

    def monitor(self):
        self.require()
        return cpems.run(self.home, defense.model(self.home, allow_prompt=False),
                         defense.ROOT / "brokers.json")

    def alerts(self):
        self.require()
        return cpems.status(self.home)

    def summary(self):
        state = self.state()
        alerts = cpems.status(self.home)
        return {"profile_ready": bool(state.get("profile")), "brokers": len(state["brokers"]),
                "requests": len(state["requests"]), "alerts": alerts["pending_count"],
                "last_run": alerts["last_run"], "vaulted": self.vaulted()}

    def brokers(self, query):
        state = self.state()
        q = query.strip().casefold()
        if not q:
            return []
        return [{"id": key, "name": row["name"], "has_email": bool(row.get("email")),
                 "skipped": key in state.get("skip", [])}
                for key, row in sorted(state["brokers"].items(), key=lambda pair: pair[1]["name"].casefold())
                if not key.startswith("app-") and q in (key + " " + row["name"]).casefold()][:100]

    def prepare_one(self, key):
        """Reuse the legacy drafting path, limited to one explicitly selected broker."""
        self.require()
        if legacy.home().resolve() != self.home.resolve():
            raise security.SecurityError("Desktop and legacy data directories differ")
        with security.writer_lock(self.home):
            state = self.state()
            row = state["brokers"].get(key)
            if not row or key.startswith("app-") or key in state.get("skip", []):
                raise ValueError("Choose a non-skipped broker, not a platform")
            scoped = dict(state, brokers={key: row})
            made = legacy.prepare(scoped, limit=1, forms=not bool(row.get("email")))
            if not made:
                raise ValueError("No new draft is eligible for this broker; review existing requests")
            security.write_state(self.home, state)
            return made[0]["ref"]

    def requests(self):
        state = self.state()
        return [{"ref": ref, "broker": state["brokers"].get(req["broker"], {}).get("name", req["broker"]),
                 "state": req["state"]}
                for ref, req in sorted(state["requests"].items())]

    def request(self, ref):
        state = self.state()
        req = state["requests"].get(ref)
        if not req:
            raise ValueError("Unknown request reference")
        broker = state["brokers"].get(req["broker"], {})
        return {"ref": ref, "state": req["state"], "subject": req.get("subject", ""),
                "body": req.get("body", ""), "recipient": broker.get("email", ""),
                "form": legacy.form_url(broker) if req.get("via") == "form" else ""}

    def mark_sent(self, ref):
        self.require()
        with security.writer_lock(self.home):
            state = self.state()
            req = state["requests"].get(ref)
            if not req or req["state"] not in ("draft", "form"):
                raise ValueError("Only a draft or form can be marked submitted here")
            # Do not silently discard queued replies or follow-ups.
            if any(item["ref"] == ref for item in state.get("mail", [])):
                raise ValueError("This reference has queued follow-ups; review them in the CLI")
            done = legacy.mark_sent(state, [ref])
            security.write_state(self.home, state)
            return done

    def scan(self, path):
        state = self.state()
        data = defense.model(self.home, allow_prompt=False)
        results = discovery.analyze(discovery.read_batch(path), state.get("profile"), data["brokers"],
                                    defense.evidence_url, defense.domain)
        self.scan_profile = state.get("profile")
        return results

    def record_candidate(self, results, item, broker=None):
        self.require()
        selected, host, source = discovery.review_candidate(results, item, broker)
        with security.writer_lock(self.home):
            if self.scan_profile is None or self.scan_profile != self.state().get("profile"):
                raise ValueError("Identity changed or scan is no longer active; scan again")
            data = defense.model(self.home, allow_prompt=False)
            if selected not in discovery.host_index(data["brokers"]).get(host, set()):
                raise ValueError("Registry association changed; scan again")
            if not discovery.can_record(data["brokers"], data["exposures"], selected):
                raise ValueError("Broker is skipped or has an existing exposure case")
            registry, _, _ = defense.snapshot(self.home, allow_prompt=False)
            defense.record_exposure(self.home, registry, selected, "suspected", source, "https://" + host)

    def record_manual(self, broker, status, evidence_type, url):
        self.require()
        with security.writer_lock(self.home):
            registry, _, _ = defense.snapshot(self.home, allow_prompt=False)
            defense.record_exposure(self.home, registry, broker, status, evidence_type, url, confirmed=True)

    def complaint(self, ref):
        state = self.state()
        initial = regulatory.case(state, ref)
        return regulatory.case(state, ref, cpems.history(self.home, initial["broker_id"], limit=1000))

    def complaint_package(self, preview, attachments=()):
        self.require()
        with security.writer_lock(self.home):
            current = self.complaint(preview["ref"])
            # Generated timestamp is not a change in underlying evidence.
            if {k:v for k,v in current.items() if k != "generated_at"} != {
                    k:v for k,v in preview.items() if k != "generated_at"}:
                raise ValueError("Case changed; preview again")
            raw = regulatory.package(current, attachments)
            result = regulatory.save_package(self.home, raw)
            result["package_sha256"] = regulatory.sha(raw)
            return result

    def export(self, name):
        self.require()
        with security.writer_lock(self.home):
            return security.export_outbox(self.home, name)

def self_test():
    """Packaged resource and crypto smoke test without touching the user's home."""
    import tempfile
    for name in ASSETS:
        if not (defense.ROOT / name).is_file():
            raise RuntimeError("Missing packaged resource: " + name)
    with tempfile.TemporaryDirectory() as folder:
        session = DesktopSession(folder)
        session.unlock()
        try:
            session.enable_vault("fixture " + "passphrase only")
            session.unlock("fixture " + "passphrase only")
            session.monitor()
            if metadata.storage(folder, metadata.MONITOR) != "encrypted":
                raise RuntimeError("Packaged encrypted monitoring smoke test failed")
            data = defense.model(folder, allow_prompt=False)
            page = defense.render(data)
            if not data["brokers"] or "Personal Privacy Operations Center" not in page or "BLACKOUT" not in page:
                raise RuntimeError("Packaged Blackout branding or dashboard smoke test failed")
            if not (defense.ROOT / "blackout-mark.png").read_bytes().startswith(b"\x89PNG\r\n\x1a\n"):
                raise RuntimeError("Packaged icon is invalid")
        finally:
            session.lock()
    return True
