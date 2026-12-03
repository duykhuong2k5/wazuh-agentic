"""WVSC v1: deterministic, conservative verification of proposed FP verdicts.

Scope: validate evidence integrity and stop unverified *automatic suppression*.
No command names are considered malicious/benign by this module. A successful
execve is evidence of execution, not evidence of an attack.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

from agentic_soc.models import Alert, RiskLevel, Verdict
from agentic_soc.agent.cmdi_tp_guard import guard_tp_verdict
from agentic_soc.agent.cmdi_fp_verification import verify_approved_fp


@dataclass(frozen=True)
class AnalystAttestation:
    """Explicit trusted approval, supplied by the defender—not the LLM or log.

    Audit event IDs must be reviewed jointly with alert ID, endpoint and time.
    Do NOT build this object from data supplied in a model tool-call argument.
    """
    alert_id: str
    agent_id: str
    approved_event_ids: frozenset[str]
    approved_by: str
    reason: str


def _parse_dt(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else None


def _validate_records(alert: Alert, records: Sequence[dict[str, Any]]) -> tuple[set[str], str | None]:
    """Return observed event identifiers, or an evidence-quality failure.

    This does NOT establish causal association to the triggering request.
    """
    if not records:
        return set(), "audit_tool_not_called"

    seen: set[str] = set()
    for record in records:
        if not isinstance(record, dict) or record.get("tool") != "query_audit_events":
            return seen, "invalid_evidence_record"
        status = record.get("status")
        if status not in ("found", "empty"):
            return seen, "audit_query_error_or_partial"

        query = record.get("query")
        if not isinstance(query, dict) or str(query.get("agent_id")) != str(alert.agent.id):
            return seen, "endpoint_mismatch"

        q_start = _parse_dt(query.get("time_from"))
        q_end = _parse_dt(query.get("time_to"))
        alert_time = alert.occurred_at.astimezone(timezone.utc)
        is_lab_cmdi = (
            str(alert.agent.id) == "006"
            and str(alert.rule.id) in {"100101", "100102", "100103", "100104"}
        )
        # Preserve the original strict time bound for other workflows.
        maximum_end = alert_time + timedelta(seconds=10) if is_lab_cmdi else alert_time
        if not q_start or not q_end or q_start > q_end or q_end > maximum_end:
            return seen, "invalid_or_future_query_window"
        if is_lab_cmdi and (
            query.get("key") != "cmdi_lab_exec" or str(query.get("euid")) != "33"
        ):
            return seen, "cmdi_evidence_scope_mismatch"
        if q_end - q_start > timedelta(minutes=30):
            return seen, "query_window_too_large"

        events = record.get("events")
        if not isinstance(events, list) or (status == "found") != bool(events):
            return seen, "invalid_event_list"

        # Stage 3C.1: reject incomplete CMDI audit evidence.
        if is_lab_cmdi:
            total = record.get("reported_total")
            if total is not None:
                if type(total) is not int or total < 0:
                    return seen, "invalid_audit_total"
                if total != len(events):
                    return seen, "incomplete_audit_results"
        for event in events:
            if not isinstance(event, dict):
                return seen, "invalid_event"
            if str(event.get("agent_id")) != str(alert.agent.id):
                return seen, "event_endpoint_mismatch"
            timestamp = _parse_dt(event.get("timestamp"))
            if timestamp is None or not (q_start <= timestamp <= q_end):
                return seen, "event_timestamp_mismatch"
            if not event.get("document_id") or not event.get("source_index"):
                return seen, "missing_provenance"
            if is_lab_cmdi and (
                not str(event.get("source_index", "")).startswith("wazuh-archives-")
                or str(event.get("euid")) != "33"
                or event.get("key") != "cmdi_lab_exec"
            ):
                return seen, "cmdi_event_provenance_mismatch"
            success = event.get("success")
            if success not in ("yes", "no"):
                return seen, "unknown_execve_outcome"
            if success == "yes":
                event_id = event.get("audit_event_id")
                if not isinstance(event_id, str) or not event_id:
                    return seen, "missing_audit_event_id"
                seen.add(event_id)

    if not seen:
        return seen, "no_confirmed_execution_evidence"
    return seen, None


def _approved(alert: Alert, event_ids: set[str], approval: AnalystAttestation | None) -> bool:
    if approval is None:
        return False
    return (
        approval.alert_id == alert.id
        and approval.agent_id == alert.agent.id
        and bool(approval.approved_by.strip())
        and bool(approval.reason.strip())
        and bool(event_ids)
        and event_ids == set(approval.approved_event_ids)
    )


def verify_verdict(
    alert: Alert,
    proposed: Verdict,
    evidence_store: Sequence[dict[str, Any]],
    *,
    analyst_attestation: AnalystAttestation | None = None,
) -> Verdict:
    """Fail closed on automatic false-positive verdicts with unverified evidence.

    An attestation is deliberately absent from the live agent integration.
    This conservative v1 routes unverified FP proposals to analyst review.
    Other risk levels are left unchanged for existing policy floors to apply.
    """
    # V3 Stage 3B: off by default. DeepSeek still proposes risk; this only
    # blocks lower risk when trusted CMDI audit shows an extra execve.
    tp_guarded = guard_tp_verdict(alert, proposed, evidence_store)
    if tp_guarded is not proposed:
        return tp_guarded

    if proposed.risk_level != RiskLevel.FALSE_POSITIVE:
        return proposed

    is_lab_cmdi = (
        str(alert.agent.id) == "006"
        and str(alert.rule.id) in {"100101", "100102", "100103", "100104"}
    )
    if is_lab_cmdi:
        verified, failure = verify_approved_fp(alert, evidence_store)
        if verified:
            return proposed.model_copy(update={
                "applied_policies": [*proposed.applied_policies, "wvsc_3c2_fp_verified"],
            })
    else:
        audit_records = [r for r in evidence_store if isinstance(r, dict) and r.get("tool") == "query_audit_events"]
        event_ids, failure = _validate_records(alert, audit_records)
        if failure is None and _approved(alert, event_ids, analyst_attestation):
            return proposed.model_copy(update={
                "applied_policies": [*proposed.applied_policies, "wvsc_analyst_attested_fp"],
            })

    reason = failure or "execution_seen_but_not_causally_explained"
    note = (
        "WVSC withheld automatic FP: " + reason + ". "
        "Audit execution alone does not prove an attack or benign origin."
    )
    actions = list(proposed.recommended_actions)
    actions = [a for a in actions if "no analyst action" not in a.lower()]
    actions.insert(0, "Analyst review required: correlate HTTP request, audit PID/PPID, timestamp and execution provenance.")
    return proposed.model_copy(update={
        "risk_level": RiskLevel.MEDIUM,
        "confidence": min(proposed.confidence, 0.49),
        "summary": note,
        "root_cause": (proposed.root_cause + " | " + note)[:1600],
        "recommended_actions": actions,
        "applied_policies": [*proposed.applied_policies, f"wvsc_fp_guard:{reason}"],
    })
