import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

from agentic_soc.agent.evidence import capture_tool_result
from agentic_soc.agent.wvsc import AnalystAttestation, verify_verdict
from agentic_soc.models import RiskLevel, Verdict

NOW = datetime(2026, 11, 2, 17, 44, tzinfo=timezone.utc)
ALERT = SimpleNamespace(
    id="audit-dispatch-test", agent=SimpleNamespace(id="006"), occurred_at=NOW
)


def verdict(risk=RiskLevel.FALSE_POSITIVE):
    return Verdict(
        risk_level=risk, confidence=0.95, summary="LLM proposed FP",
        root_cause="Unverified inference", recommended_actions=["No analyst action required"],
    )


def evidence(*, partial=False, results=True):
    event = {
        "agent_id": "006", "audit_event_id": "4100", "source_index": "wazuh-alerts-4.x-2026.11.02",
        "document_id": "doc123", "timestamp": "2026-11-02T17:43:14.477+0000",
        "exe": "/usr/bin/id", "success": "yes", "euid": "33",
    }
    return [{
        "tool": "query_audit_events", "status": "partial" if partial else ("found" if results else "empty"),
        "query": {"agent_id": "006", "time_from": "2026-11-02T17:42:00+00:00", "time_to": "2026-11-02T17:44:00+00:00"},
        "events": [event] if results else [],
    }]


class WVSCTests(unittest.TestCase):
    def test_missing_evidence_blocks_fp(self):
        self.assertEqual(verify_verdict(ALERT, verdict(), []).risk_level, RiskLevel.MEDIUM)

    def test_empty_evidence_blocks_fp(self):
        self.assertEqual(verify_verdict(ALERT, verdict(), evidence(results=False)).risk_level, RiskLevel.MEDIUM)

    def test_partial_evidence_blocks_fp(self):
        self.assertEqual(verify_verdict(ALERT, verdict(), evidence(partial=True)).risk_level, RiskLevel.MEDIUM)

    def test_execution_without_provenance_blocks_fp(self):
        out = verify_verdict(ALERT, verdict(), evidence())
        self.assertEqual(out.risk_level, RiskLevel.MEDIUM)
        self.assertTrue(any(x.startswith("wvsc_fp_guard:") for x in out.applied_policies))

    def test_valid_analyst_attestation_allows_fp(self):
        approval = AnalystAttestation(
            alert_id=ALERT.id, agent_id="006", approved_event_ids=frozenset({"4100"}),
            approved_by="lab_analyst", reason="Manually correlated with docker exec and not HTTP",
        )
        self.assertEqual(verify_verdict(ALERT, verdict(), evidence(), analyst_attestation=approval).risk_level, RiskLevel.FALSE_POSITIVE)

    def test_other_risk_levels_unchanged(self):
        self.assertEqual(verify_verdict(ALERT, verdict(RiskLevel.HIGH), []).risk_level, RiskLevel.HIGH)

    def test_collector_detects_tool_error(self):
        store = []
        capture_tool_result("query_audit_events", '{"tool_error": "timeout"}', store)
        self.assertEqual(store[0]["status"], "error")

    def test_collector_handles_valid_payload(self):
        store = []
        import json
        payload = {
            "source": "wazuh_indexer",
            "query": evidence()[0]["query"], "events": evidence()[0]["events"],
            "returned_count": 1, "partial_results_possible": False, "total_index_hits": 1,
        }
        capture_tool_result("query_audit_events", json.dumps(payload), store)
        self.assertEqual(store[0]["status"], "found")
        self.assertEqual(store[0]["events"][0]["audit_event_id"], "4100")


if __name__ == "__main__":
    unittest.main()
