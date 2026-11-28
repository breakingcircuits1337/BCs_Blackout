import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import privacy_defense as p

class PrivacyDefenseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.registry = {
            "a": {"name": "People Search <script>", "website": "https://example.org",
                  "email": "privacy@example.org", "source": "fixture"},
            "b": {"name": "Unclassified", "rights_url": "https://example.org/privacy",
                  "source": "fixture"},
            "app-c": {"name": "Example platform", "website": "https://example.net"},
        }
        self.bundled = self.home / "fixture.json"
        self.bundled.write_text(json.dumps({"brokers": self.registry}), encoding="utf-8")

    def test_intelligence_is_tentative(self):
        rows = {r["id"]: r for r in p.intelligence(self.registry)}
        self.assertEqual(rows["a"]["priority"], "critical")
        self.assertEqual(rows["a"]["confidence"], "low")
        self.assertEqual(rows["b"]["priority"], "unknown")
        self.assertEqual(rows["app-c"]["category"], "platform")

    def test_graph_does_not_invent_ownership(self):
        rows = p.intelligence(self.registry)
        graph = p.relationship_graph(rows)
        self.assertEqual(graph["shared_domains"], [{"domain": "example.org", "brokers": ["a", "b"]}])
        self.assertFalse(any(e["kind"] == "parent_of" for e in graph["edges"]))
        link = {"from": "a", "to": "b", "kind": "parent_of", "confidence": "high",
                "source_url": "https://example.org/disclosure"}
        graph = p.relationship_graph(rows, [link, dict(link, to="missing"), dict(link, source_url="")])
        self.assertEqual(sum(e["kind"] == "parent_of" for e in graph["edges"]), 1)

    def test_evidence_validation(self):
        for bad in ("file:///tmp/file", "http://example.org", "https://name@example.org", "https://example.org/a b"):
            self.assertFalse(p.evidence_url(bad))

    def test_exposure_transitions_and_minimization(self):
        url = "https://example.org/listing?private=unique-marker"
        p.record_exposure(self.home, self.registry, "a", "suspected", "search_result", url)
        with self.assertRaises(ValueError):
            p.record_exposure(self.home, self.registry, "a", "confirmed", "public_listing", url)
        with self.assertRaises(ValueError):
            p.record_exposure(self.home, self.registry, "a", "verified_removed", "manual_recheck", url, True)
        p.record_exposure(self.home, self.registry, "a", "confirmed", "public_listing", url, True)
        p.record_exposure(self.home, self.registry, "a", "removal_requested", "public_listing", url, True)
        p.record_exposure(self.home, self.registry, "a", "reported_removed", "broker_response", url, True)
        with self.assertRaises(ValueError):
            p.record_exposure(self.home, self.registry, "a", "verified_removed", "broker_response", url, True)
        p.record_exposure(self.home, self.registry, "a", "verified_removed", "manual_recheck", url, True)
        self.assertEqual(p.exposures(self.home)["a"]["status"], "verified_removed")
        p.record_exposure(self.home, self.registry, "a", "reappeared", "manual_recheck", url, True)
        self.assertEqual(p.exposures(self.home)["a"]["status"], "reappeared")
        self.assertNotIn(b"unique-marker", (self.home / "privacy_exposure.sqlite3").read_bytes())

    def test_dashboard_escapes_and_redacts_legacy_profile(self):
        legacy = {"profile": {"name": "private-marker"},
                  "requests": {"req-test": {"broker": "a", "state": "sent", "body": "private-marker"}},
                  "brokers": {}}
        path = self.home / "state.json"
        path.write_text(json.dumps(legacy), encoding="utf-8")
        before = path.read_bytes()
        data = p.model(self.home, self.bundled)
        page = p.render(data)
        self.assertNotIn("private-marker", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)
        self.assertEqual(path.read_bytes(), before)
        self.assertFalse((self.home / "privacy_exposure.sqlite3").exists())

    def test_interactive_graph_payload_is_escaped_and_nonce_bound(self):
        from html.parser import HTMLParser
        class Parser(HTMLParser):
            def __init__(self):
                super().__init__()
                self.scripts = []
            def handle_starttag(self, tag, attrs):
                if tag == "script":
                    self.scripts.append(dict(attrs))
        registry = dict(self.registry)
        registry["a"] = dict(registry["a"], name="</div><script>bad</script>")
        self.bundled.write_text(json.dumps({"brokers": registry}), encoding="utf-8")
        page = p.render(p.model(self.home, self.bundled), nonce="fixture-nonce")
        parser = Parser()
        parser.feed(page)
        self.assertEqual(parser.scripts, [{"nonce": "fixture-nonce"}])
        self.assertIn("&lt;/div&gt;&lt;script&gt;bad", page)
        self.assertIn('id="graph-svg"', page)
        self.assertIn('id="graph-payload"', page)
        self.assertIn('id="ops-payload"', page)
        self.assertIn("id='regulatory'", page)
        self.assertIn("BC&#39;S BLACKOUT", page)
        self.assertIn("BREAKING CIRCUITS", page)
        self.assertIn("mechanical griffin shield", page)
        self.assertIn('id="ops-results"', page)
        self.assertNotIn("</div><script>bad</script>", page)

    def test_no_network_needed(self):
        with patch("socket.create_connection", side_effect=AssertionError("network forbidden")):
            p.render(p.model(self.home, self.bundled))

if __name__ == "__main__":
    unittest.main()
