import json
from datetime import datetime
from pathlib import Path

import yaml

from agentic_soc.agent.exfil_verifier import verify_exfil

base = Path("tests/exfil/evidence")


def load_json(name):
    return json.loads(
        (base / name).read_text(encoding="utf-8")
    )


def parse_time(value):
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )


policy = yaml.safe_load(
    Path("config/exfil/exfil_policy.yaml").read_text(encoding="utf-8")
)

sysmon = load_json("exfil02_sysmon.json")
receiver = load_json("exfil02_receiver_evidence.json")
review = load_json("exfil02_policy_review.json")

# Historical source-file SHA256 independently checked on Windows.
source_hash = (
    "feeba31b01a8479b609f1fda23eaa6ac12784ce5d96c5fb56b3cb16f140adfa5"
)

guid = "{5658504c-2e30-6af0-fa00-000000001a00}"
destination = "192.168.11.100:18082"

assert sysmon["status"] == "ok"
assert sysmon["truncated"] is False
assert sysmon["process_guid"].lower() == guid.lower()

event3 = [
    e for e in sysmon["events"]
    if str(e.get("event_id")) == "3"
    and str(e.get("record_id")) == "40797"
    and e.get("process_guid", "").lower() == guid.lower()
    and e.get("fields", {}).get("DestinationIp") == "192.168.11.100"
    and str(e.get("fields", {}).get("DestinationPort")) == "18082"
]

event11 = [
    e for e in sysmon["events"]
    if str(e.get("event_id")) == "11"
    and str(e.get("record_id")) == "40781"
    and e.get("process_guid", "").lower() == guid.lower()
]

assert len(event3) == 1, "Sysmon network event mismatch"
assert len(event11) == 1, "Sysmon file event mismatch"

assert parse_time(event11[0]["timestamp_utc"]) <= parse_time(
    event3[0]["timestamp_utc"]
)

receipt = receiver["receipt"]

assert receiver["status"] == "corroborated"
assert receipt["source_ip"] == "192.168.11.200"
assert receipt["destination_port"] == 18082
assert receipt["bytes"] == 360
assert receiver["computed_size"] == 360
assert receipt["sha256"].lower() == source_hash
assert receiver["computed_sha256"].lower() == source_hash

delta = abs((
    parse_time(event3[0]["timestamp_utc"])
    - parse_time(receipt["timestamp"])
).total_seconds())

assert delta <= 5, "Receiver timestamp mismatch"

assert review["scenario"] == "EXFIL-02"
assert review["policy_reference"] == policy["policy_id"]
assert review["review_status"] == "LAB_CONFIRMED"
assert review["authorized"] is False
assert review["classification"] == "CONFIDENTIAL"
assert review["reviewed_by"]

# Offline case identifier, not an original Wazuh alert ID.
case_id = "offline-exfil02-sysmon-40797"

alert = {
    "id": case_id,
    "rule_id": "100201",
    "agent_id": "003",
    "process_guid": guid,
    "destination_ip": "192.168.11.100",
    "destination_port": 18082,
    "timestamp": event3[0]["timestamp_utc"],
}

evidence = {
    "sysmon": sysmon,
    "receiver_receipt": {
        "alert_id": case_id,
        "destination": destination,
        "sha256": receipt["sha256"],
        "upload_confirmed": True,
        "receipt_reference": (
            f"{receipt['filename']}@{receipt['timestamp']}"
        ),
    },
    "source_manifest": {
        "agent_id": "003",
        "process_guid": guid,
        "sha256": source_hash,
        "file_reference": (
            r"C:\SOC-Lab\Data\finance_export.zip"
        ),
    },
    "violation_attestation": {
        "alert_id": case_id,
        "classification": review["classification"],
        "authorized": review["authorized"],
        "reviewed_by": review["reviewed_by"],
        "policy_reference": review["policy_reference"],
    },
}

# Offline lab assumption: files were manually checked.
# Do NOT reuse this trust flag in the live Agent.
result = verify_exfil(
    policy,
    alert,
    evidence,
    trusted_evidence=True,
)

report = {
    "case_id": case_id,
    "evaluation_mode": "OFFLINE_LAB",
    "technical_evidence": "CORROBORATED",
    "receiver_sysmon_delta_seconds": delta,
    "policy_review_status": review["review_status"],
    "wvsc_result": result,
    "warning": "Offline result; evidence-source authentication is not implemented for live operation.",
}

out = base / "exfil02_v1_result.json"
out.write_text(json.dumps(report, indent=2), encoding="utf-8")

print("SYSMON: PASS")
print("RECEIVER: PASS")
print("SOURCE HASH: PASS")
print("POLICY: PASS")
print("WVSC V1 DECISION:", result["decision"])
print("REASON:", result["reason"])
print("SAVED:", out)

assert result["decision"] == "VERIFIED_TP"
