import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import privacy_store as store
import privacy_defense as p
import fuck_data_brokers as fdb

try:
    import cryptography
except ImportError:
    cryptography = None

class FileSecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.addCleanup(store.clear)

    def test_atomic_private_plaintext(self):
        store.write_state(self.home, {"profile": None, "brokers": {}, "requests": {}})
        self.assertEqual(store.read_state(self.home)["profile"], None)
        if os.name == "posix":
            self.assertEqual((self.home / "state.json").stat().st_mode & 0o777, 0o600)

    def test_writer_lock_contention(self):
        with store.writer_lock(self.home):
            with self.assertRaises(store.SecurityError):
                with store.writer_lock(self.home):
                    pass

    @unittest.skipUnless(os.name == "posix", "symlink permission differs on Windows")
    def test_symlink_refused(self):
        other = self.home / "other"
        other.write_text("untouched", encoding="utf-8")
        (self.home / "state.json").symlink_to(other)
        with self.assertRaises(store.SecurityError):
            store.write_state(self.home, {})
        self.assertEqual(other.read_text(encoding="utf-8"), "untouched")

    def test_send_batch_limits_and_rejects_invalid_recipients(self):
        fixture = {"ref": "req-test", "label": "answer", "to": "privacy@example.org"}
        with patch.object(fdb, "unsent", return_value=[dict(fixture) for _ in range(5)]):
            self.assertEqual(len(fdb.send_batch({}, 2)), 2)
            with self.assertRaises(fdb.Oops):
                fdb.send_batch({}, 101)
        with patch.object(fdb, "unsent", return_value=[dict(fixture, to="one@example.org,two@example.org")]):
            with self.assertRaises(fdb.Oops):
                fdb.send_batch({}, 1)

    def test_default_mcp_denies_private_and_sending(self):
        with patch.dict(os.environ, {"FDB_HOME": str(self.home)}):
            with self.assertRaises(fdb.Oops):
                fdb.call_tool("fdb_setup", {"allow_private": True})
            with self.assertRaises(fdb.Oops):
                fdb.call_tool("fdb_send", {}, allow_private=True)
            self.assertEqual(fdb.call_tool("fdb_status", {})["mode"], "public_only")
        self.assertFalse((self.home / "state.json").exists())

@unittest.skipIf(cryptography is None, "optional cryptography not installed")
class VaultTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.addCleanup(store.clear)
        self.phrase = "fixture " + "passphrase only"
        self.state = {"profile": {"name": "Private Marker"}, "brokers": {}, "requests": {}}
        store.write_state(self.home, self.state)

    def test_authenticated_migration_and_backup(self):
        store.enable(self.home, self.phrase)
        path = self.home / "state.json"
        self.assertNotIn(b"Private Marker", path.read_bytes())
        store.clear()
        with self.assertRaises(store.SecurityError):
            store.read_state(self.home, "incorrect")
        self.assertEqual(store.read_state(self.home, self.phrase), self.state)
        first = path.read_bytes()
        store.write_state(self.home, self.state)
        self.assertNotEqual(first, path.read_bytes())
        backup = Path(store.backup(self.home, "test"))
        self.assertEqual(backup.read_bytes(), path.read_bytes())
        with self.assertRaises(FileExistsError):
            store.backup(self.home, "test")
        self.assertEqual(p.snapshot(self.home)[1], {})

    def test_locked_read_does_not_prompt(self):
        store.enable(self.home, self.phrase)
        store.clear()
        with patch.object(store, "prompt", side_effect=AssertionError("unexpected prompt")):
            with self.assertRaises(store.SecurityError):
                store.read_state(self.home, allow_prompt=False)

    def test_tamper_rejected_without_overwrite(self):
        store.enable(self.home, self.phrase)
        path = self.home / "state.json"
        value = json.loads(path.read_text(encoding="utf-8"))
        raw = bytearray(store.unb64(value["ciphertext"]))
        raw[0] ^= 1
        value["ciphertext"] = store.b64(bytes(raw))
        path.write_text(json.dumps(value), encoding="utf-8")
        before = path.read_bytes()
        with self.assertRaises(store.SecurityError):
            store.read_state(self.home)
        with self.assertRaises(store.SecurityError):
            store.write_state(self.home, self.state)
        self.assertEqual(path.read_bytes(), before)

    def test_encrypted_outbox_explicit_export(self):
        store.enable(self.home, self.phrase)
        encrypted = Path(store.write_outbox(self.home, "send.html", b"Private Marker"))
        self.assertTrue(encrypted.name.endswith(".vault"))
        self.assertNotIn(b"Private Marker", encrypted.read_bytes())
        self.assertFalse((self.home / "outbox" / "send.html").exists())
        exported = Path(store.export_outbox(self.home, "send.html"))
        self.assertEqual(exported.read_bytes(), b"Private Marker")
        with self.assertRaises(FileExistsError):
            store.export_outbox(self.home, "send.html")
        with self.assertRaises(store.SecurityError):
            store.export_outbox(self.home, "../send.html")

    def test_migration_refuses_old_outbox_and_mcp_cannot_unlock(self):
        store.write_outbox(self.home, "send.html", b"Private Marker")
        with self.assertRaises(store.SecurityError):
            store.enable(self.home, self.phrase)
        (self.home / "outbox" / "send.html").unlink()
        store.enable(self.home, self.phrase)
        store.clear()
        with patch.dict(os.environ, {"FDB_HOME": str(self.home)}), patch.object(store, "prompt", side_effect=AssertionError("unexpected unlock")):
            with self.assertRaises(fdb.Oops):
                fdb.call_tool("fdb_setup", {}, allow_private=True)
            self.assertEqual(fdb.call_tool("fdb_status", {}, allow_private=True)["mode"], "public_only")

if __name__ == "__main__":
    unittest.main()
