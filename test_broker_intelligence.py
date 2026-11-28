import datetime
import json
import unittest
from pathlib import Path
import broker_intelligence as bi
import privacy_defense as p

ROOT = Path(__file__).resolve().parent

class BrokerIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads((ROOT / "broker_intelligence.json").read_text(encoding="utf-8"))
        self.registry = json.loads((ROOT / "brokers.json").read_text(encoding="utf-8"))["brokers"]

    def test_catalog_matches_registry(self):
        bi.validate_catalog(self.catalog, p.evidence_url)
        matched, links = bi.matched_catalog(self.catalog, self.registry)
        self.assertTrue(set(self.catalog["classifications"]).issubset(matched))
        self.assertEqual(len(links), len(self.catalog["relationships"]))

    def test_alias_and_identity_guard(self):
        matched, _ = bi.matched_catalog(self.catalog, self.registry)
        self.assertIn("or-data-00069", matched)
        self.assertEqual(bi.canonical_id(self.registry, "or-data-00069"), "ca-1241")
        registry = dict(self.registry)
        registry["ca-1241"] = dict(registry["ca-1241"], name="Different Company")
        matched, links = bi.matched_catalog(self.catalog, registry)
        self.assertNotIn("ca-1241", matched)
        self.assertNotIn("or-data-00069", matched)
        self.assertFalse(any("ca-1241" in (x["from"], x["to"]) for x in links))

    def test_bad_catalog_and_future_date(self):
        self.catalog["classifications"]["ca-1241"]["reviewed_on"] = "2999-01-01"
        with self.assertRaises(ValueError):
            bi.validate_catalog(self.catalog, p.evidence_url)

    def test_freshness_boundary(self):
        self.assertEqual(bi.review_age("2026-01-01", datetime.date(2026, 1, 2)), 1)
        self.assertIsNone(bi.review_age("2026-01-03", datetime.date(2026, 1, 2)))

    def test_multi_domain_graph(self):
        registry = {"x": {"name": "Example", "website": "https://example.org; www.example.net, example.com"}}
        rows = p.intelligence(registry)
        self.assertEqual(rows[0]["website_domains"], ["example.com", "example.net", "example.org"])
        self.assertEqual(len(p.relationship_graph(rows)["edges"]), 3)

    def test_local_override_does_not_relabel_origin(self):
        curated, _ = bi.matched_catalog(self.catalog, self.registry)
        local = {"ca-1241": {"category": "other", "priority": "unknown", "source_url": "https://example.org"}}
        rows = {r["id"]: r for r in p.intelligence(self.registry, local, curated)}
        self.assertEqual(rows["ca-1241"]["review_origin"], "local")
        self.assertEqual(rows["ca-1241"]["category"], "other")
        self.assertEqual(rows["ca-1242"]["review_origin"], "bundled")
        self.assertEqual(rows["ca-1242"]["reviewed_channel"]["scope"], "listing_suppression")

    def test_no_inferred_data_transfers(self):
        curated, links = bi.matched_catalog(self.catalog, self.registry)
        graph = p.relationship_graph(p.intelligence(self.registry, curated=curated), links)
        self.assertFalse(any(x["kind"] == "data_provider_to" for x in graph["edges"]))
        self.assertTrue(any(x["kind"] == "affiliate_of" and x["reviewed_on"] for x in graph["edges"]))

if __name__ == "__main__":
    unittest.main()
