"""Conservative, offline EXFIL evidence verifier.

Important:
- The caller must supply evidence from independently trusted sources.
- Wazuh alert fields and LLM output are NOT trusted authorizations.
- This module does not retrieve evidence or suppress alerts.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any


VERIFIED_FP = "VERIFIED_FP"
VERIFIED_TP = "VERIFIED_TP"
UNKNOWN = "UNKNOWN"

SHA256_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")


def _unknown(reason: str) -> dict[str, Any]:
    return {
        "decision": UNKNOWN,
        "reason": reason,
        "suppress_alert": False,
    }


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else None
    except ValueError:
        return None


def verify_exfil(
    policy: dict,
    alert: dict,
    evidence: dict,
    *,
    trusted_evidence: bool = False,
) -> dict[str, Any]:
    """Verify EXFIL based on a policy and independently collected evidence.

    trusted_evidence=False is the fail-closed default.
    True means the CALLER has already authenticated the evidence source.
    It must never be set based on LLM or alert content alone.
    """
    if not trusted_evidence:
        return _unknown("Evidence source has not been authenticated")

    if not isinstance(alert, dict) or not isinstance(evidence, dict):
        return _unknown("Invalid input")

    if policy.get("version") != 1:
        return _unknown("Unsupported policy version")

    scope = policy.get("scope", {})
    if (
        str(alert.get("rule_id")) != str(scope.get("wazuh_rule_id"))
        or str(alert.get("agent_id")) != str(scope.get("wazuh_agent_id"))
    ):
        return _unknown("Alert outside configured policy scope")

    alert_id = str(alert.get("id", ""))
    guid = str(alert.get("process_guid", "")).lower()
    ip = str(alert.get("destination_ip", ""))
    try:
        port = int(alert.get("destination_port"))
    except (ValueError, TypeError):
        return _unknown("Missing or invalid destination port")

    alert_time = _parse_time(alert.get("timestamp"))

    if not alert_id or not guid or alert_time is None:
        return _unknown("Missing alert identity, process GUID or timestamp")

    if ip != policy.get("destination", {}).get("receiver_ip"):
        return _unknown("Destination outside configured receiver scope")

    scenario = next(
        (
            (name, spec)
            for name, spec in policy.get("scenarios", {}).items()
            if spec.get("destination_port") == port
        ),
        None,
    )
    if scenario is None:
        return _unknown("Destination port is not covered by policy")

    scenario_name, spec = scenario

    # Check real Sysmon Event ID 3 evidence rather than trusting alert alone.
    sysmon = evidence.get("sysmon", {})
    if (
        not isinstance(sysmon, dict)
        or sysmon.get("status") != "ok"
        or sysmon.get("truncated", True) is not False
        or str(sysmon.get("process_guid", "")).lower() != guid
    ):
        return _unknown("Sysmon evidence missing, incomplete or mismatched")

    matched = False
    for event in sysmon.get("events", []):
        if not isinstance(event, dict):
            continue

        fields = event.get("fields", {})
        if not isinstance(fields, dict):
            continue

        event_time = _parse_time(event.get("timestamp_utc"))
        if event_time is None:
            continue

        if (
            str(event.get("event_id")) == "3"
            and str(event.get("process_guid", "")).lower() == guid
            and str(fields.get("DestinationIp")) == ip
            and str(fields.get("DestinationPort")) == str(port)
            and abs((event_time - alert_time).total_seconds()) <= 300
        ):
            matched = True
            break

    if not matched:
        return _unknown("No matching Sysmon network event")

    expected = spec.get("expected_policy")

    if expected == "authorized":
        approval = evidence.get("approval", {})
        if (
            isinstance(approval, dict)
            and approval.get("alert_id") == alert_id
            and str(approval.get("agent_id")) == str(alert["agent_id"])
            and str(approval.get("process_guid", "")).lower() == guid
            and approval.get("destination") == f"{ip}:{port}"
            and approval.get("approved_by")
            and approval.get("approval_reference")
            and approval.get("authorized") is True
        ):
            return {
                "decision": VERIFIED_FP,
                "scenario": scenario_name,
                "reason": "Matching Sysmon event and trusted authorization",
                "suppress_alert": False,
            }
        return _unknown("Trusted authorization is missing or mismatched")

    if expected == "prohibited":
        receipt = evidence.get("receiver_receipt", {})
        manifest = evidence.get("source_manifest", {})
        violation = evidence.get("violation_attestation", {})

        if not all(isinstance(x, dict) for x in (receipt, manifest, violation)):
            return _unknown("Invalid transfer evidence")

        receipt_hash = str(receipt.get("sha256", ""))
        manifest_hash = str(manifest.get("sha256", ""))

        if not (
            receipt.get("alert_id") == alert_id
            and receipt.get("destination") == f"{ip}:{port}"
            and receipt.get("upload_confirmed") is True
            and receipt.get("receipt_reference")
            and manifest.get("agent_id") == alert["agent_id"]
            and str(manifest.get("process_guid", "")).lower() == guid
            and manifest.get("file_reference")
            and SHA256_PATTERN.fullmatch(receipt_hash)
            and receipt_hash.lower() == manifest_hash.lower()
        ):
            return _unknown("Receiver receipt or file hash not corroborated")

        if not (
            violation.get("alert_id") == alert_id
            and violation.get("classification") == "CONFIDENTIAL"
            and violation.get("authorized") is False
            and violation.get("reviewed_by")
            and violation.get("policy_reference")
        ):
            return _unknown("Trusted policy violation evidence missing")

        return {
            "decision": VERIFIED_TP,
            "scenario": scenario_name,
            "reason": "Matching Sysmon event, receiver receipt, hash and policy violation",
            "suppress_alert": False,
        }

    return _unknown("Authorization undetermined; analyst review required")
