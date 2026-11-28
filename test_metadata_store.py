import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cpems
import metadata_store as m
import privacy_defense as p
import privacy_store as s
import vault_recovery as recovery
import release_integrity

try:
    import cryptography
except ImportError:
    cryptography = None

@unittest.skipIf(cryptography is None, "optional crypto missing")
class MetadataTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(s.clear)
        self.home = Path(self.temp.name)
        self.phrase = "fixture " + "passphrase only"
        self.registry = {"private-broker-marker": {"name": "Example"}}
        self.key = next(iter(self.registry))
        self.url = "https://example.org/listing"
        self.public = self.home / "public.json"
        self.public.write_text(json.dumps({"brokers": self.registry}), encoding="utf-8")
        self.data = {"brokers": [{"id": self.key, "canonical_id": self.key}], "requests": [], "exposures": {}}

    def exposure(self):
        p.record_exposure(self.home, self.registry, self.key, "confirmed", "public_listing", self.url, True)

    def monitor(self):
        self.data["exposures"] = p.exposures(self.home)
        return cpems.run(self.home, self.data, self.public)

    def test_new_vault_stores_and_locked_reads(self):
        s.enable(self.home, self.phrase)
        self.exposure()
        self.monitor()
        for name in m.NAMES:
            self.assertEqual(m.storage(self.home, name), "encrypted")
            self.assertNotIn(self.key.encode(), (self.home / name).read_bytes())
        s.clear()
        with self.assertRaises(s.SecurityError):
            p.exposures(self.home)
        with self.assertRaises(s.SecurityError):
            cpems.status(self.home)
        s.read_state(self.home, self.phrase)
        self.assertEqual(p.exposures(self.home)[self.key]["status"], "confirmed")
        self.assertTrue(cpems.status(self.home)["initialized"])

    def test_migration_preserves_rows_and_retry(self):
        self.exposure()
        self.monitor()
        before = cpems.history(self.home)
        alerts = cpems.status(self.home)
        s.enable(self.home, self.phrase)
        with self.assertRaises(s.SecurityError):
            p.exposures(self.home)
        with s.writer_lock(self.home):
            self.assertEqual(m.migrate(self.home)[m.EXPOSURE], "encrypted")
            self.assertEqual(m.migrate(self.home)[m.EXPOSURE], "already encrypted")
        self.assertEqual(cpems.history(self.home), before)
        self.assertEqual(cpems.status(self.home), alerts)

    def test_migration_refuses_sidecar_and_retains_original(self):
        self.exposure()
        original = (self.home / m.EXPOSURE).read_bytes()
        (self.home / (m.EXPOSURE + "-wal")).write_bytes(b"fixture")
        s.enable(self.home, self.phrase)
        with s.writer_lock(self.home):
            with self.assertRaises(s.SecurityError):
                m.migrate(self.home)
        self.assertEqual((self.home / m.EXPOSURE).read_bytes(), original)

    def test_tamper_and_failed_write_leave_original(self):
        s.enable(self.home, self.phrase)
        self.exposure()
        path = self.home / m.EXPOSURE
        before = path.read_bytes()
        with patch.object(s, "atomic_write", side_effect=OSError("fixture")):
            with self.assertRaises(OSError):
                p.record_exposure(self.home, self.registry, self.key, "verified_removed", "manual_recheck", self.url, True)
        self.assertEqual(path.read_bytes(), before)
        value = json.loads(before)
        raw = bytearray(s.unb64(value["ciphertext"]))
        raw[0] ^= 1
        value["ciphertext"] = s.b64(bytes(raw))
        path.write_text(json.dumps(value), encoding="utf-8")
        corrupted = path.read_bytes()
        with self.assertRaises(s.SecurityError):
            p.exposures(self.home)
        self.assertEqual(path.read_bytes(), corrupted)

    def test_cross_store_substitution_fails(self):
        s.enable(self.home, self.phrase)
        self.exposure()
        self.monitor()
        (self.home / m.MONITOR).write_bytes((self.home / m.EXPOSURE).read_bytes())
        with self.assertRaises(s.SecurityError):
            cpems.status(self.home)

    def test_recovery_roundtrip_and_no_overwrite(self):
        s.enable(self.home, self.phrase)
        self.exposure()
        self.monitor()
        s.write_outbox(self.home, "fixture.txt", b"private draft marker")
        with s.writer_lock(self.home):
            path = Path(recovery.backup(self.home, "test"))
        raw = path.read_bytes()
        self.assertNotIn(b"private draft marker", raw)
        dest = self.home / "restored"
        with self.assertRaises(s.SecurityError):
            recovery.restore(raw, dest, "wrong")
        self.assertFalse(dest.exists())
        recovery.restore(raw, dest, self.phrase)
        s.read_state(dest, self.phrase)
        self.assertEqual(cpems.history(dest), cpems.history(self.home))
        self.assertEqual(cpems.status(dest), cpems.status(self.home))
        self.assertEqual(Path(s.export_outbox(dest, "fixture.txt")).read_bytes(), b"private draft marker")
        with self.assertRaises(FileExistsError):
            recovery.restore(raw, dest, self.phrase)

    def test_encrypted_alert_ack_and_reopen(self):
        s.enable(self.home, self.phrase)
        self.exposure()
        p.record_exposure(self.home, self.registry, self.key, "reported_removed", "broker_response", self.url, True)
        self.monitor()
        alert = cpems.status(self.home)["alerts"][0]
        cpems.acknowledge(self.home, alert["id"])
        self.assertEqual(cpems.status(self.home)["pending_count"], 0)
        s.clear()
        s.read_state(self.home, self.phrase)
        self.assertEqual(cpems.status(self.home, True)["alerts"][0]["acknowledged"], 1)

    def test_writer_contention_and_read_only(self):
        s.enable(self.home, self.phrase)
        self.exposure()
        before = (self.home / m.EXPOSURE).read_bytes()
        with s.writer_lock(self.home, m.EXPOSURE + ".lock"):
            with self.assertRaises(s.SecurityError):
                p.record_exposure(self.home, self.registry, self.key, "verified_removed", "manual_recheck", self.url, True)
        p.exposures(self.home)
        self.assertEqual((self.home / m.EXPOSURE).read_bytes(), before)

class IntegrityTests(unittest.TestCase):
    def test_unsafe_portable_names(self):
        for name in ("CON", "NUL.txt", "COM1.vault", "LPT9.zip", "name.", "../escape"):
            with self.assertRaises(s.SecurityError):
                s.safe_name(name)

    def test_checksum_output(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "fixture.zip"
            path.write_bytes(b"abc")
            result = release_integrity.checksums(folder)
            self.assertEqual(len(result), 1)
            self.assertTrue(result[0].endswith("  fixture.zip"))
            self.assertEqual(release_integrity.checksums(folder), result)

if __name__ == "__main__":
    unittest.main()
