import copy
import unittest
from datetime import datetime, timezone

import yaml

from agentic_soc.agent.exfil_verifier import verify_exfil


POLICY_PATH = "config/exfil/exfil_policy.yaml"
GUID = "{5658504c-2e30-6af0-fa00-000000001a00}"
HASH = "f" * 64
TIME = "2026-11-08T12:30:00+00:00"


def sample(port):
    alert = {
        "id": f"test-{port}",
        "rule_id": "100201",
        "agent_id": "003",
        "process_guid": GUID,
        "destination_ip": "192.168.11.100",
        "destination_port": port,
        "timestamp": TIME,
    }

    evidence = {
        "sysmon": {
            "status": "ok",
            "truncated": False,
            "process_guid": GUID,
            "events": [{
                "event_id": 3,
                "process_guid": GUID,
                "timestamp_utc": TIME,
                "fields": {
                    "DestinationIp": "192.168.11.100",
                    "DestinationPort": str(port),
                },
            }],
        }
    }

    return alert, evidence


class TestExfilVerifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(POLICY_PATH, encoding="utf-8") as f:
            cls.policy = yaml.safe_load(f)

    def verify(self, alert, evidence, trusted=True):
        return verify_exfil(
            self.policy,
            alert,
            evidence,
            trusted_evidence=trusted,
        )

    def test_exfil_01_approved(self):
        alert, evidence = sample(18081)
        evidence["approval"] = {
            "alert_id": alert["id"],
            "agent_id": "003",
            "process_guid": GUID,
            "destination": "192.168.11.100:18081",
            "approved_by": "lab-analyst",
            "approval_reference": "LAB-APPROVAL-001",
            "authorized": True,
        }

        result = self.verify(alert, evidence)
        self.assertEqual(result["decision"], "VERIFIED_FP")
        self.assertFalse(result["suppress_alert"])

    def test_exfil_02_prohibited(self):
        alert, evidence = sample(18082)
        evidence["receiver_receipt"] = {
            "alert_id": alert["id"],
            "destination": "192.168.11.100:18082",
            "sha256": HASH,
            "upload_confirmed": True,
            "receipt_reference": "LAB-RECEIPT-002",
        }
        evidence["source_manifest"] = {
            "agent_id": "003",
            "process_guid": GUID,
            "sha256": HASH,
            "file_reference": "LAB-FILE-002",
        }
        evidence["violation_attestation"] = {
            "alert_id": alert["id"],
            "classification": "CONFIDENTIAL",
            "authorized": False,
            "reviewed_by": "lab-analyst",
            "policy_reference": "LAB-DENY-002",
        }

        result = self.verify(alert, evidence)
        self.assertEqual(result["decision"], "VERIFIED_TP")
        self.assertFalse(result["suppress_alert"])

    def test_exfil_03_unknown(self):
        alert, evidence = sample(18083)
        result = self.verify(alert, evidence)
        self.assertEqual(result["decision"], "UNKNOWN")

    def test_no_trusted_source(self):
        alert, evidence = sample(18081)
        result = self.verify(alert, evidence, trusted=False)
        self.assertEqual(result["decision"], "UNKNOWN")

    def test_missing_sysmon(self):
        alert, evidence = sample(18082)
        evidence.pop("sysmon")
        result = self.verify(alert, evidence)
        self.assertEqual(result["decision"], "UNKNOWN")

    def test_mismatched_process_guid(self):
        alert, evidence = sample(18081)
        evidence["sysmon"]["process_guid"] = "{wrong-guid}"
        result = self.verify(alert, evidence)
        self.assertEqual(result["decision"], "UNKNOWN")

    def test_no_approval(self):
        alert, evidence = sample(18081)
        result = self.verify(alert, evidence)
        self.assertEqual(result["decision"], "UNKNOWN")

    def test_alert_outside_scope(self):
        alert, evidence = sample(18082)
        alert["agent_id"] = "999"
        result = self.verify(alert, evidence)
        self.assertEqual(result["decision"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
