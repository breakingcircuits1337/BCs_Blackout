import datetime
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import cpems
import privacy_defense as p

class MonitoringTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.public = self.home / "public.json"
        self.registry = {"a": {"name":"Alpha","website":"https://example.org"},
                         "b": {"name":"Beta"}, "app-c":{"name":"Platform"}}
        self.write_registry()
        self.now = 1800000000
        self.data = {"brokers":[{"id":"a","canonical_id":"a","priority":"critical"}],
                     "exposures":{}, "requests":[]}

    def write_registry(self):
        self.public.write_text(json.dumps({"brokers":self.registry}), encoding="utf-8")

    def run_monitor(self, offset=0):
        return cpems.run(self.home, self.data, self.public, self.now+offset)

    def test_first_run_baseline_and_read_only_status(self):
        self.assertFalse(cpems.status(self.home)["initialized"])
        self.assertFalse((self.home / cpems.DB_NAME).exists())
        self.assertTrue(self.run_monitor()["baseline_created"])
        self.assertEqual(cpems.status(self.home)["registry_count"],2)
        self.assertEqual(cpems.status(self.home)["pending_count"],0)

    def test_registry_diff_and_no_repeat(self):
        self.run_monitor()
        self.registry["a"]["website"]="https://example.net"
        del self.registry["b"]
        self.registry["d"]={"name":"Delta"}
        self.write_registry()
        self.assertEqual(self.run_monitor(1)["registry_changes"],
                         {"registry_added":1,"registry_removed":1,"registry_changed":1})
        self.assertEqual(cpems.status(self.home)["pending_count"],3)
        self.run_monitor(2)
        self.assertEqual(cpems.status(self.home)["pending_count"],3)

    def test_bad_registry_preserves_baseline(self):
        self.run_monitor()
        self.public.write_text("{}",encoding="utf-8")
        with self.assertRaises(ValueError):
            self.run_monitor(1)
        self.assertEqual(cpems.status(self.home)["registry_count"],2)

    def test_acknowledge_and_resolve_reopen(self):
        self.data["exposures"]["a"]={"status":"reported_removed","recorded_at":cpems.utc(self.now)}
        self.run_monitor()
        a=cpems.status(self.home)["alerts"][0]
        cpems.acknowledge(self.home,a["id"])
        self.run_monitor(1)
        self.assertEqual(cpems.status(self.home)["pending_count"],0)
        self.assertEqual(cpems.status(self.home,True)["alerts"][0]["acknowledged"],1)
        self.data["exposures"]["a"]["status"]="confirmed"
        self.run_monitor(2)
        self.assertEqual(cpems.status(self.home,True)["alerts"],[])
        self.data["exposures"]["a"]["status"]="reported_removed"
        self.run_monitor(3)
        self.assertEqual(cpems.status(self.home)["pending_count"],1)

    def test_recheck_and_reappearance_only_from_recorded_state(self):
        self.data["exposures"]["a"]={"status":"verified_removed","recorded_at":cpems.utc(self.now)}
        self.run_monitor()
        self.assertEqual(cpems.status(self.home)["pending_count"],0)
        self.run_monitor(30*cpems.DAY)
        self.assertEqual(cpems.status(self.home)["alerts"][0]["kind"],"recheck_due")
        self.data["exposures"]["a"]["status"]="reappeared"
        self.run_monitor(30*cpems.DAY+1)
        self.assertEqual(cpems.status(self.home)["alerts"][0]["kind"],"reappearance")

    def test_reappearance_new_event_reopens_even_between_runs(self):
        self.data["exposures"]["a"]={"status":"reappeared","recorded_at":cpems.utc(self.now)}
        self.run_monitor()
        first=cpems.status(self.home)["alerts"][0]["id"]
        cpems.acknowledge(self.home,first)
        self.data["exposures"]["a"]["recorded_at"]=cpems.utc(self.now+1)
        self.run_monitor(2)
        second=cpems.status(self.home)["alerts"][0]["id"]
        self.assertNotEqual(first,second)

    def test_deadlines_and_review_freshness(self):
        self.data["requests"]=[{"ref":"req-a","broker":"a","status":"sent","sent_at":self.now-100,"due_at":self.now-1},
                               {"ref":"req-b","broker":"a","status":"draft","sent_at":0,"due_at":self.now-1}]
        self.data["brokers"][0].update(freshness="review_due",channel_freshness="review_due")
        self.run_monitor()
        self.assertEqual(set(cpems.status(self.home)["counts"]),
                         {"request_overdue","intelligence_review_due","channel_review_due"})

    def test_skip_alias_and_no_network(self):
        self.data["brokers"].append({"id":"alias","canonical_id":"a","skipped":True})
        self.data["exposures"]["a"]={"status":"reappeared"}
        with patch("socket.create_connection",side_effect=AssertionError("network forbidden")):
            self.run_monitor()
        self.assertEqual(cpems.status(self.home)["pending_count"],0)

    def test_history_and_repeat_manual_recheck(self):
        self.assertEqual(cpems.history(self.home),[])
        url="https://example.org/listing?private=unique-marker"
        p.record_exposure(self.home,self.registry,"a","confirmed","public_listing",url,True)
        p.record_exposure(self.home,self.registry,"a","verified_removed","manual_recheck",url,True)
        p.record_exposure(self.home,self.registry,"a","verified_removed","manual_recheck",url,True)
        with self.assertRaises(ValueError):
            p.record_exposure(self.home,self.registry,"a","reappeared","broker_response",url,True)
        p.record_exposure(self.home,self.registry,"a","reappeared","manual_recheck",url,True)
        h=cpems.history(self.home,"a")
        self.assertEqual([row["status"] for row in h],
                         ["reappeared","verified_removed","verified_removed","confirmed"])
        self.assertNotIn("unique-marker",str(h))
        self.assertEqual(len(cpems.history(self.home,"a",2)),2)

if __name__ == "__main__":
    unittest.main()
