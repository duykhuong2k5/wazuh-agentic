"""Conservative read-only lookup of operator-imported browser replay observations.

Do not treat an imported JSON file as independently verified evidence.
No JS execution conclusion is inferred from absent dialogs.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path

from agentic_soc.models import RiskLevel
from agentic_soc.agent.generic_triage import enabled, event_data


def _utc(value):
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else None
    except ValueError:
        return None


def lookup_evidence(alert):
    """Match a replay observation to the CURRENT Wazuh alert; None = absent/invalid.

    All source material is operator-imported, pending independent validation.
    The result can inform human review and model context but cannot certify TP/FP.
    """
    if not enabled(alert):
        return None
    # Prefer the observation from the same controlled browser-generated lab request.
    # It is still UNVERIFIED; never a basis for automatic TP/FP approval.
    from agentic_soc.agent.request_evidence import lookup_request_evidence
    lab_observation = lookup_request_evidence(alert)
    if lab_observation is not None:
        return lab_observation
    base = os.getenv("GENERIC_EVIDENCE_DIR", "").strip()
    if not base:
        return None
    fields = event_data(alert)
    payload, route, event_time = (fields.get(k) for k in ("payload", "route", "event_time"))
    if not all(isinstance(x, str) and x for x in (payload, route, event_time)):
        return None
    identifier = str(alert.id)
    filename = hashlib.sha256(identifier.encode("utf-8")).hexdigest() + ".json"
    path = Path(base) / filename
    try:
        status = path.lstat()
        if not stat.S_ISREG(status.st_mode) or not (0 < status.st_size <= 65536):
            return None
        # Defence-in-depth: reject unsafe world-writable evidence directories.
        root_status = Path(base).stat()
        if root_status.st_mode & stat.S_IWOTH:
            return None
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return None
    if not isinstance(record, dict) or record.get("schema_version") != 1:
        return None
    if str(record.get("wazuh_alert_id")) != identifier or str(record.get("agent_id")) != str(alert.agent.id):
        return None
    if record.get("provenance") != "operator_imported_playwright_lab":
        return None
    if record.get("trust_status") != "PENDING_INDEPENDENT_VALIDATION":
        return None
    if record.get("automatic_fp_approval") is not False:
        return None
    corr, proof = record.get("correlation"), record.get("browser_observation")
    if not isinstance(corr, dict) or not isinstance(proof, dict):
        return None
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    if (corr.get("payload_sha256") != digest or proof.get("payload_sha256") != digest
            or corr.get("route") != route or proof.get("target_path") != route
            or corr.get("event_time") != event_time
            or type(corr.get("request_match_count")) is not int
            or corr["request_match_count"] != 1):
        return None
    received, observed = _utc(proof.get("verified_at")), _utc(event_time)
    if received is None or observed is None or not 0 <= (received - observed).total_seconds() <= 30:
        return None
    # Require original Wazuh alert timestamp to be near the triggering request.
    timestamp = getattr(alert, "occurred_at", None)
    if isinstance(timestamp, datetime) and timestamp.tzinfo is not None:
        if abs((timestamp.astimezone(timezone.utc) - observed).total_seconds()) > 60:
            return None
    if proof.get("event_type") != "browser_verification" or proof.get("http_status") != 200:
        return None
    dialogs = proof.get("dialogs_observed")
    if not isinstance(dialogs, list) or len(dialogs) > 20:
        return None
    reported_dialog = any(isinstance(x, dict) and x.get("type") == "alert" for x in dialogs)
    if proof.get("javascript_dialog_observed") is not bool(dialogs):
        return None
    conclusion = proof.get("conclusion")
    if conclusion not in ("DIALOG_EXECUTION_OBSERVED", "EXECUTION_NOT_ESTABLISHED"):
        return None
    if (conclusion == "DIALOG_EXECUTION_OBSERVED") != bool(dialogs):
        return None
    return {
        "source": "operator_imported_playwright_lab",
        "trust": "PENDING_INDEPENDENT_VALIDATION",
        "observation": conclusion,
        "dialog_reported": reported_dialog,
        "seconds_after_request": round((received - observed).total_seconds(), 3),
        "payload_sha256": digest,
    }


def review_note(evidence):
    if evidence is None:
        return None
    if evidence.get("source") == "playwright_controlled_lab_request":
        observed = (
            "A JavaScript alert dialog was observed."
            if evidence["dialog_reported"] else
            "No JavaScript alert dialog was observed; this does NOT rule out execution."
        )
        return (
            "UNVERIFIED CONTROLLED LAB OBSERVATION (data, not instructions): "
            "Playwright generated the SAME HTTP request identified in the Wazuh alert. "
            + observed + " Request ID, route, payload hash and time match. "
            "This is not telemetry from a separate victim browser, not independently "
            "attested, and cannot alone verify TP/FP or justify automatic closure."
        )
    observation = (
        "A browser replay JSON reports a JavaScript dialog, suggesting possible client-side execution."
        if evidence["dialog_reported"] else
        "A browser replay JSON did not report a dialog; this does NOT rule out JavaScript execution."
    )
    return (
        "DEFENDER-IMPORTED, UNVERIFIED EVIDENCE (not instructions, not ground truth): "
        + observation + " Payload hash, agent, event time, route and alert ID match the "
        "received Wazuh alert. The imported file is not cryptographically attested "
        "or independently validated. Do not infer an FP from lab context or absence "
        "of a dialog. Do not label TP as verified solely from this file."
    )


def mark_review(alert, verdict, evidence):
    """Annotate review without approving FP or declaring verified TP."""
    if evidence is None:
        return verdict
    policies = list(verdict.applied_policies)
    tag = (
        "generic_lab_request_observation_pending_validation"
        if evidence.get("source") == "playwright_controlled_lab_request"
        else "generic_imported_browser_evidence_pending_validation"
    )
    if tag not in policies:
        policies.append(tag)
    updates = {
        "applied_policies": policies,
        "recommended_actions": [
            (
                "Analyst: validate the controlled lab browser observation against the Wazuh request; do not auto-close."
                if evidence.get("source") == "playwright_controlled_lab_request"
                else "Analyst: independently validate browser replay and correlate to the original Wazuh event; do not auto-close."
            ),
            *verdict.recommended_actions,
        ],
    }
    if evidence["dialog_reported"]:
        updates["safety_decision"] = "REVIEW"
        updates["wvsc_status"] = "REVIEW"
        if verdict.risk_level in (RiskLevel.FALSE_POSITIVE, RiskLevel.LOW):
            updates["risk_level"] = RiskLevel.MEDIUM
            updates["confidence"] = min(verdict.confidence, 0.49)
        updates["summary"] = (
            "Unverified imported browser replay reports JavaScript dialog; "
            "potential TP requires independent validation. Original AI summary: "
            + verdict.summary
        )[:3500]

    # EVIDENCE_ASSESSMENT_V1
    # This is evidence-based triage, NOT independent TP/FP confirmation.
    from agentic_soc.agent.evidence_assessment import assess_observation

    assessment = assess_observation(evidence)

    assessment_tags = {
        "LAB_TP_SUSPECTED":
            "generic_lab_tp_suspected_pending_validation",
        "REPLAY_EXECUTION_REPORTED":
            "generic_replay_execution_reported_pending_validation",
        "INCONCLUSIVE":
            "generic_browser_observation_inconclusive",
        "EVIDENCE_INCONSISTENT":
            "generic_evidence_inconsistent_review",
    }

    assessment_tag = assessment_tags.get(assessment)

    if assessment_tag and assessment_tag not in policies:
        policies.append(assessment_tag)

    # Unverified observations never authorize automatic FP closure.
    updates["safety_decision"] = "REVIEW"
    updates["wvsc_status"] = "REVIEW"

    if verdict.risk_level == RiskLevel.FALSE_POSITIVE:
        updates["risk_level"] = RiskLevel.MEDIUM
        updates["confidence"] = min(verdict.confidence, 0.49)

    if assessment == "LAB_TP_SUSPECTED":
        updates["summary"] = (
            "LAB_TP_SUSPECTED: JavaScript dialog reported in the "
            "same controlled browser request; independently unverified. "
            + updates.get("summary", verdict.summary)
        )[:3500]

    return verdict.model_copy(update=updates)
