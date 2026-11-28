import unittest
import privacy_operations as ops

class OperationsTests(unittest.TestCase):
    def test_deadlines_only_for_sent_waiting_requests(self):
        now = 1000000
        base = {"status": "sent", "sent_at": 10, "due_at": now-1}
        self.assertEqual(ops.deadline(base, now), "overdue")
        self.assertEqual(ops.deadline(dict(base, due_at=now+7*86400), now), "due_soon")
        self.assertEqual(ops.deadline(dict(base, due_at=now+7*86400+1), now), "scheduled")
        self.assertEqual(ops.deadline(dict(base, status="draft"), now), "not_sent")
        self.assertEqual(ops.deadline(dict(base, status="done"), now), "closed")
        self.assertEqual(ops.deadline(dict(base, status="form"), now), "needs_review")
        self.assertEqual(ops.deadline(dict(base, sent_at=0), now), "unknown")
        self.assertEqual(ops.deadline(dict(base, due_at=2), now), "unknown")
        self.assertEqual(ops.deadline(dict(base, due_at=float("nan")), now), "unknown")

    def test_alias_groups_preserve_individual_cases_and_request_states(self):
        row = {"id":"a","canonical_id":"a","name":"Alpha","priority":"critical","website_domains":["example.org"]}
        alias = dict(row,id="alias",website_domains=["example.net"])
        platform = dict(row,id="app-x",canonical_id="app-x",name="Platform")
        case = {"status":"reported_removed","evidence_type":"broker_response","evidence_host":"example.org","recorded_at":"fixture"}
        data = {"brokers":[row,alias,platform],"exposures":{"a":case,"alias":dict(case,status="verified_removed")},
                "requests":[{"ref":"req-test","broker":"alias","status":"done","sent_at":10,"due_at":20,"body":"private-marker"}],
                "discovery_plan":[{"broker_id":"a"}], "profile":{"name":"private-marker"}}
        result=ops.build(data,now=100)
        self.assertEqual(len(result["entities"]),2)
        entity=next(e for e in result["entities"] if e["id"]=="a")
        self.assertEqual(len(entity["aliases"]),2)
        self.assertEqual(len(entity["exposures"]),2)
        self.assertEqual(entity["requests"][0]["deadline"],"closed")
        self.assertEqual(entity["website_hosts"],["example.net","example.org"])
        self.assertEqual(result["risk_counts"],{"critical":1})
        self.assertEqual(result["exposure_counts"],{"reported_removed":1,"verified_removed":1})
        self.assertNotIn("private-marker",str(result))

    def test_missing_registry_cases_remain_visible(self):
        data={"brokers":[],"exposures":{},"requests":[{"ref":"req-test","broker":"missing","status":"sent","sent_at":10,"due_at":20}],"discovery_plan":[]}
        result=ops.build(data,now=30)
        self.assertTrue(result["entities"][0]["missing_registry"])
        self.assertEqual(result["deadline_counts"],{"overdue":1})
        self.assertEqual(result["risk_counts"],{})

    def test_empty_snapshot(self):
        result=ops.build({"brokers":[],"exposures":{},"requests":[],"discovery_plan":[]},now=100)
        self.assertEqual(result["entities"],[])
        self.assertEqual(result["exposure_counts"],{})

if __name__ == "__main__":
    unittest.main()
