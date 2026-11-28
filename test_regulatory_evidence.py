import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import regulatory_evidence as e
import privacy_store as store

try:
    import cryptography
except ImportError:
    cryptography = None

class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.ref = "req-abcdef12"
        self.request = {"broker":"a","law":"ccpa","state":"sent","sent_at":10,"due_at":20,
                        "body":"private-marker","log":["2026-01-01  Letter written.",
                        "2026-01-02  Reminder written.","2026-01-03  private-marker"]}
        self.state = {"profile":{"name":"private-marker"},"requests":{self.ref:self.request},
                      "brokers":{"a":{"name":"Alpha"},"b":{"name":"Other"}}}

    def summary(self):
        return e.case(self.state,self.ref,now=30)

    def test_queue_not_legal_conclusion(self):
        self.assertEqual(e.queue(self.state["requests"],30)[0]["reason"],"overdue_tracker_review")
        for status in ("draft","done","no_record"):
            self.request["state"]=status
            self.assertEqual(e.queue(self.state["requests"],30),[])
        self.request["state"]="id_wall"
        self.assertEqual(e.queue(self.state["requests"],30)[0]["reason"],"identity_verification_review")

    def test_routes_and_unknown(self):
        self.assertEqual(len(e.ROUTES),7)
        self.assertTrue(e.route("gdpr")["url"].startswith("https://"))
        self.assertEqual(e.route("policy")["url"],"")

    def test_timeline_minimizes_and_separates_scope(self):
        events=[{"broker":"a","status":"confirmed","evidence_type":"public_listing","recorded_at":"2026-01-01T00:00:00+00:00"},
                {"broker":"b","status":"reappeared","evidence_type":"manual_recheck","recorded_at":"2026-01-01T00:00:00+00:00"}]
        summary=e.case(self.state,self.ref,events,now=30)
        self.assertNotIn("private-marker",str(summary))
        self.assertNotIn("reappeared",str(summary))
        self.assertIn("broker_level_manual_exposure",str(summary))
        self.assertIn("Reminder written.",str(summary))
        self.assertNotIn("Reminder sent.",str(summary))

    def test_package_and_explicit_tracker_text(self):
        raw=e.package(self.summary())
        self.assertTrue(e.verify(raw)["integrity_ok"])
        self.assertFalse(e.verify(raw)["authenticity_verified"])
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertNotIn("tracker-request-text.txt",z.namelist())
            self.assertNotIn(b"private-marker",z.read("case.json"))
        raw=e.package(self.summary(),request_text=self.request["body"])
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            self.assertIn(b"NOT PROOF",z.read("tracker-request-text.txt"))

    def test_selected_attachment_and_no_original_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"private-marker.txt"
            path.write_bytes(b"evidence")
            raw=e.package(self.summary(),["broker_reply="+str(path)])
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                self.assertEqual(z.read("evidence-01-broker_reply.txt"),b"evidence")
                self.assertNotIn(b"private-marker",z.read("manifest.json"))
            self.assertTrue(e.verify(raw)["integrity_ok"])

    def test_tamper_and_extra_member_rejected(self):
        raw=e.package(self.summary())
        with zipfile.ZipFile(io.BytesIO(raw)) as original:
            files={n:original.read(n) for n in original.namelist()}
        for extra in (False,True):
            output=io.BytesIO()
            with zipfile.ZipFile(output,"w") as z:
                for name,value in files.items():
                    z.writestr(name,b"altered" if not extra and name=="case.json" else value)
                if extra:
                    z.writestr("../unsafe",b"x")
            with self.assertRaises(ValueError):
                e.verify(output.getvalue())

    def test_duplicate_archive_names_rejected(self):
        import warnings
        original=e.package(self.summary())
        output=io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(original)) as source, zipfile.ZipFile(output,"w") as z:
            for name in source.namelist():
                z.writestr(name,source.read(name))
            with warnings.catch_warnings():
                warnings.simplefilter("ignore",UserWarning)
                z.writestr("case.json",b"duplicate")
        with self.assertRaises(ValueError):
            e.verify(output.getvalue())

    def test_limits_and_invalid_kind(self):
        with self.assertRaises(ValueError):
            e.package(self.summary(),["other=unused.txt"]*9)
        with self.assertRaises(ValueError):
            e.read_attachment("unknown=unused.txt")
        with self.assertRaises(ValueError):
            e.read_attachment("other=unused.exe")

    @unittest.skipIf(cryptography is None, "optional vault dependency missing")
    def test_vault_package_encrypted_until_explicit_export(self):
        with tempfile.TemporaryDirectory() as directory:
            self.addCleanup(store.clear)
            store.enable(directory, "fixture " + "passphrase only")
            raw = e.package(self.summary())
            result = e.save_package(directory, raw)
            self.assertTrue(result["encrypted"])
            encrypted = Path(result["path"])
            self.assertNotIn(b"complaint-draft.txt", encrypted.read_bytes())
            self.assertFalse((Path(directory) / "complaint-exports").exists())
            exported = Path(store.export_outbox(directory, result["export_name"]))
            self.assertEqual(exported.read_bytes(), raw)
            self.assertTrue(e.verify(exported.read_bytes())["integrity_ok"])

    def test_local_save_and_no_network(self):
        with tempfile.TemporaryDirectory() as directory, patch("socket.create_connection",side_effect=AssertionError("network forbidden")):
            result=e.save_package(directory,e.package(self.summary()))
            self.assertFalse(result["encrypted"])
            self.assertTrue(e.verify(Path(result["path"]).read_bytes())["integrity_ok"])

if __name__ == "__main__":
    unittest.main()
