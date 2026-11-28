import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import urllib.request
import urllib.error

import desktop_core as core
import privacy_defense as defense
import privacy_store as security

try:
    import cryptography
except ImportError:
    cryptography = None

class DesktopCoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.env = patch.dict(os.environ, {"FDB_HOME": str(self.home)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.session = core.DesktopSession(self.home)
        self.addCleanup(self.session.lock)

    def setup_profile(self):
        self.session.unlock()
        self.session.setup("Example Person", "person@example.org", "Sample City", "", "", "other")

    def test_locked_actions_fail(self):
        with self.assertRaises(security.SecurityError):
            self.session.state()
        with self.assertRaises(security.SecurityError):
            self.session.start_dashboard()

    def test_offline_first_run_and_reopen(self):
        with patch("socket.create_connection", side_effect=AssertionError("network forbidden")):
            self.setup_profile()
            self.assertTrue(self.session.summary()["profile_ready"])
            self.assertGreater(self.session.summary()["brokers"], 100)
        self.session.lock()
        self.session.unlock()
        self.assertTrue(self.session.summary()["profile_ready"])

    def test_selected_draft_and_manual_submission(self):
        self.setup_profile()
        state = self.session.state()
        key = next(k for k,v in state["brokers"].items() if not k.startswith("app-") and v.get("email"))
        ref = self.session.prepare_one(key)
        self.assertEqual(len(self.session.requests()), 1)
        self.assertEqual(self.session.request(ref)["state"], "draft")
        self.assertEqual(self.session.mark_sent(ref), [ref])
        self.assertEqual(self.session.request(ref)["state"], "sent")
        with self.assertRaises(ValueError):
            self.session.prepare_one(key)

    def test_manual_exposure_recheck(self):
        self.setup_profile()
        key = next(k for k in self.session.state()["brokers"] if not k.startswith("app-"))
        url = "https://example.org/listing?private=fixture"
        self.session.record_manual(key, "confirmed", "public_listing", url)
        self.session.record_manual(key, "verified_removed", "manual_recheck", url)
        self.session.record_manual(key, "reappeared", "manual_recheck", url)
        self.assertEqual(defense.exposures(self.home)[key]["status"], "reappeared")

    def test_monitor_offline(self):
        self.setup_profile()
        with patch("socket.create_connection", side_effect=AssertionError("network forbidden")):
            result = self.session.monitor()
        self.assertTrue(result["baseline_created"])
        self.assertTrue(self.session.alerts()["initialized"])

    def test_dashboard_lifecycle_and_host_guard(self):
        self.session.unlock()
        url = self.session.start_dashboard()
        self.assertEqual(url, self.session.start_dashboard())
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url, timeout=10) as response:
            self.assertEqual(response.status, 200)
            self.assertIn("default-src 'none'", response.headers["Content-Security-Policy"])
        with self.assertRaises(urllib.error.HTTPError) as exc:
            opener.open(urllib.request.Request(url, headers={"Host":"invalid.example.org"}), timeout=10)
        self.assertEqual(exc.exception.code, 404)
        self.session.lock()
        self.assertIsNone(self.session.server)
        self.assertFalse(self.session.unlocked)

    @unittest.skipIf(cryptography is None, "optional vault dependency missing")
    def test_vault_session_lock(self):
        self.setup_profile()
        self.session.enable_vault("fixture " + "passphrase only")
        self.assertFalse(self.session.unlocked)
        with self.assertRaises(security.SecurityError):
            self.session.unlock("incorrect")
        self.session.unlock("fixture " + "passphrase only")
        self.assertTrue(self.session.summary()["vaulted"])
        self.session.lock()
        with self.assertRaises(security.SecurityError):
            self.session.state()

    def test_complaint_package_without_network(self):
        self.setup_profile()
        state = self.session.state()
        key = next(k for k,v in state["brokers"].items() if not k.startswith("app-") and v.get("email"))
        ref = self.session.prepare_one(key)
        preview = self.session.complaint(ref)
        with patch("socket.create_connection", side_effect=AssertionError("network forbidden")):
            result = self.session.complaint_package(preview)
        self.assertTrue(Path(result["path"]).is_file())
        self.assertFalse(result["encrypted"])

if __name__ == "__main__":
    unittest.main()
