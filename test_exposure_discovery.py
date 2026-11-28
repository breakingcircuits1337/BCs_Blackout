import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import exposure_discovery as d
import privacy_defense as p

class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.profile = {"name": "Example Person", "email": "person@example.org",
                        "email2": "other@example.net", "city": "Sample City"}
        self.rows = [
            {"id": "a", "canonical_id": "a", "name": "Alpha", "category": "people-search",
             "priority": "critical", "confidence": "reviewed", "website_domains": ["example.org"]},
            {"id": "alias", "canonical_id": "a", "name": "Alpha", "category": "people-search",
             "priority": "critical", "confidence": "reviewed", "website_domains": ["example.net"]},
            {"id": "b", "canonical_id": "b", "name": "Beta", "category": "people-search",
             "priority": "unknown", "confidence": "low", "website_domains": ["example.org"]},
            {"id": "app-c", "canonical_id": "app-c", "name": "Platform", "category": "platform",
             "priority": "unknown", "confidence": "unknown", "website_domains": ["example.com"]},
        ]

    def scan(self, text, url="https://example.org/listing?private=unique-marker"):
        return d.analyze([{"url": url, "text": text, "source": "public_listing"}],
                         self.profile, self.rows, p.evidence_url, p.domain)

    def test_exact_email_and_boundaries(self):
        self.assertEqual(d.match_signals(self.profile, "Contact other@example.net.")[1],
                         "strong_candidate")
        for text in ("notperson@example.org", "person@example.org" + ".invalid", "person@example.org" + "x"):
            self.assertEqual(d.match_signals(self.profile, text)[1], "no_match")

    def test_name_is_not_verified(self):
        self.assertEqual(d.match_signals(self.profile, "Example Person, Sample City")[1],
                         "possible_candidate")
        self.assertEqual(d.match_signals(self.profile, "Example Person")[1], "weak_candidate")
        self.assertEqual(d.match_signals(self.profile, "Example Persons, Sample City")[1],
                         "no_match")
        self.assertEqual(d.match_signals(self.profile, "Sample City")[1], "no_match")

    def test_shared_domain_requires_selection(self):
        result = self.scan("Example Person")
        self.assertEqual(result[0]["status"], "ambiguous_broker")
        self.assertEqual(result[0]["broker_ids"], ["a", "b"])
        with self.assertRaises(ValueError):
            d.review_candidate(result, 1)
        with self.assertRaises(ValueError):
            d.review_candidate(result, 1, "alias")
        self.assertEqual(d.review_candidate(result, 1, "a"), ("a", "example.org", "public_listing"))

    def test_unknown_host_and_platform_not_exposed(self):
        for url in ("https://private-marker.example.org/listing", "https://example.com/"):
            result = self.scan("Example Person", url)
            self.assertEqual(result[0]["status"], "unmapped_host")
            self.assertEqual(result[0]["host"], "")
        self.assertEqual(self.scan("Example Person", "https://example.org.invalid/")[0]["status"],
                         "unmapped_host")
        self.assertEqual(self.scan("Example Person", "https://name@example.org")[0]["status"],
                         "invalid_url")

    def test_redacted_output_and_no_network(self):
        with patch("socket.create_connection", side_effect=AssertionError("network forbidden")):
            result = self.scan("Example Person, person@example.org, private-marker")
        output = json.dumps(result)
        for secret in ("Example Person", "person@example.org", "private-marker", "unique-marker"):
            self.assertNotIn(secret, output)
        self.assertIn("exact_email", output)

    def test_file_limits_and_strict_schema(self):
        item = {"url": "https://example.org/", "text": "Example Person", "source": "search_result"}
        self.assertEqual(d.evidence_batch(json.dumps([item])), [item])
        for raw in ("not json", "[]", json.dumps([item] * 51),
                    json.dumps([dict(item, extra="secret")]), json.dumps([dict(item, text="x" * 4001)]),
                    json.dumps([dict(item, source="unknown")])):
            with self.assertRaises(ValueError):
                d.evidence_batch(raw)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.json"
            path.write_bytes(b"x" * (d.MAX_BYTES + 1))
            with self.assertRaises(ValueError):
                d.read_batch(path)

    def test_plan_dedup_skip_and_prior_states(self):
        plan = d.investigation_plan(self.rows, {})
        self.assertEqual([x["broker_id"] for x in plan], ["a", "b"])
        self.assertEqual([x["broker_id"] for x in d.investigation_plan(
            self.rows, {"alias": {"status": "confirmed"}})], ["b"])
        self.rows[1]["skipped"] = True
        self.assertEqual([x["broker_id"] for x in d.investigation_plan(self.rows, {})], ["b"])
        self.assertFalse(d.can_record(self.rows, {}, "a"))
        self.assertFalse(d.can_record(self.rows, {"b": {"status": "reported_removed"}}, "b"))

    def test_review_records_only_suspected_with_minimized_evidence(self):
        result = self.scan("Example Person", "https://example.net/listing?private=unique-marker")
        self.assertEqual(result[0]["broker_ids"], ["a"])
        broker, host, source = d.review_candidate(result, 1)
        with tempfile.TemporaryDirectory() as folder:
            registry = {"a": {"name": "Alpha"}}
            p.record_exposure(folder, registry, broker, "suspected", source, "https://" + host)
            self.assertEqual(p.exposures(folder)["a"]["status"], "suspected")
            self.assertNotIn(b"unique-marker", (Path(folder) / "privacy_exposure.sqlite3").read_bytes())

if __name__ == "__main__":
    unittest.main()
