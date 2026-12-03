"""Stage 3B: evidence-grounded TP priority guard for CMDI lab Agent 006.

This is a *safety floor*, NOT a general-purpose TP/FP classifier.
DeepSeek remains responsible for proposing risk (including LOW for likely FP).
Only a unique request-matching shell + a directly linked unexpected execve
can raise LOW/MEDIUM/FP to HIGH in explicitly enabled lab enforcement mode.

A process-tree match is not a cryptographic HTTP-request-to-PID proof.
No absence of evidence is interpreted as false positive.
"""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

from agentic_soc.models import Alert, RiskLevel, Verdict

logger = logging.getLogger(__name__)
_RULES = frozenset({"100101", "100102", "100103", "100104"})


@dataclass(frozen=True)
class TPGuardFinding:
    status: str
    shell_document_id: str = ""
    unexpected_event_ids: tuple[str, ...] = ()


def _dt(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        val = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return val.astimezone(timezone.utc) if val.tzinfo else None


def _scoped(alert: Alert) -> bool:
    return str(alert.agent.id) == "006" and str(alert.rule.id) in _RULES


def inspect_extra_exec(
    alert: Alert, evidence_store: Sequence[dict[str, Any]],
) -> TPGuardFinding:
    """Inspect actual captured audit MCP results, never LLM claims.

    Fail safely on missing/partial/stale/ambiguous evidence. Only a *direct*
    successful child of an exact request-matching shell, other than the lab's
    intended timeout wrapper, is treated as an extra executable. Child PID
    lineage plus shell-text/time equality is a candidate correlation, not a
    definitive authenticated HTTP request ID.
    """
    if not _scoped(alert):
        return TPGuardFinding("out_of_scope")
    at = alert.occurred_at
    target = getattr(alert.data, "target", None) if alert.data is not None else None
    operation = getattr(alert.data, "command", None) if alert.data is not None else None
    if not isinstance(at, datetime) or at.tzinfo is None or operation != "ping":
        return TPGuardFinding("invalid_alert")
    if not isinstance(target, str) or not target or len(target) > 1024:
        return TPGuardFinding("invalid_alert")
    at = at.astimezone(timezone.utc)
    expected_shell = f"timeout 10 ping -c 4 {target} 2>&1"
    records = [r for r in evidence_store if isinstance(r, dict) and r.get("tool") == "query_audit_events"]
    if not records:
        return TPGuardFinding("no_audit_evidence")

    all_events: dict[tuple[str, str], dict[str, Any]] = {}
    for record in records:
        if record.get("status") != "found":
            return TPGuardFinding("partial_or_failed_audit_query")
        query = record.get("query")
        events = record.get("events")
        if not isinstance(query, dict) or not isinstance(events, list) or not events:
            return TPGuardFinding("invalid_audit_record")
        if (str(query.get("agent_id")) != "006"
            or str(query.get("euid")) != "33"
            or query.get("key") != "cmdi_lab_exec"
            or query.get("command_filter") not in ("", None)):
            return TPGuardFinding("audit_scope_mismatch")
        q_start, q_end = _dt(query.get("time_from")), _dt(query.get("time_to"))
        # Need to cover the late child execve (~4 sec after shell in TP-01).
        if (q_start is None or q_end is None or q_start > at
            or q_end < at + timedelta(seconds=6)
            or q_end > at + timedelta(seconds=10)
            or q_end - q_start > timedelta(minutes=30)):
            return TPGuardFinding("insufficient_audit_time_window")
        total = record.get("reported_total")
        if isinstance(total, int) and total > len(events):
            return TPGuardFinding("incomplete_audit_results")
        for ev in events:
            if not isinstance(ev, dict):
                return TPGuardFinding("invalid_audit_event")
            ts = _dt(ev.get("timestamp"))
            if (str(ev.get("agent_id")) != "006"
                or str(ev.get("euid")) != "33"
                or ev.get("key") != "cmdi_lab_exec"
                or not str(ev.get("source_index", "")).startswith("wazuh-archives-")
                or not isinstance(ev.get("document_id"), str) or not ev["document_id"]
                or not ev.get("audit_event_id")
                or ev.get("success") not in ("yes", "no")
                or ts is None or not q_start <= ts <= q_end):
                return TPGuardFinding("invalid_audit_provenance")
            identity = (ev["source_index"], ev["document_id"])
            all_events[identity] = ev

    # Include only events within this request's short time neighborhood.
    near: list[dict[str, Any]] = []
    for ev in all_events.values():
        ts = _dt(ev["timestamp"])
        if ts is not None and at - timedelta(seconds=2) <= ts <= at + timedelta(seconds=10):
            near.append(ev)

    shells: list[dict[str, Any]] = []
    for ev in near:
        argv = ev.get("argv")
        shell_text = ev.get("shell_command")
        if (not shell_text and isinstance(argv, list) and len(argv) >= 3
            and argv[:2] == ["sh", "-c"]):
            shell_text = argv[2]
        if (ev.get("command") == "sh" and ev.get("success") == "yes"
            and isinstance(argv, list) and len(argv) >= 3
            and argv[:2] == ["sh", "-c"]
            and argv[2] == expected_shell
            and shell_text == expected_shell
            and str(ev.get("pid", "")) not in ("", "None")
            and abs((_dt(ev["timestamp"]) - at).total_seconds()) <= 2):
            shells.append(ev)
    if len(shells) != 1:
        return TPGuardFinding("no_unique_request_shell")

    root = shells[0]
    root_pid = str(root["pid"])
    root_time = _dt(root["timestamp"])
    children = [
        ev for ev in near
        if ev is not root
        and str(ev.get("ppid", "")) == root_pid
        and ev.get("success") == "yes"
        and _dt(ev["timestamp"]) >= root_time
    ]
    expected_timeout = [
        ev for ev in children
        if ev.get("command") == "timeout"
        and isinstance(ev.get("argv"), list)
        and ev["argv"][:5] == ["timeout", "10", "ping", "-c", "4"]
    ]
    if len(expected_timeout) != 1:
        return TPGuardFinding("no_unique_expected_timeout")

    # An additional *direct shell child* proves more than the intended wrapper
    # was execve'd, without a hardcoded list of attack programs (ls/cat/id/etc).
    others = [ev for ev in children if ev is not expected_timeout[0]]
    if not others:
        return TPGuardFinding("no_confirmed_extra_exec")
    if any(str(ev.get("pid", "")) in ("", "None") for ev in others):
        return TPGuardFinding("invalid_child_pid")
    extra_ids = tuple(sorted({str(ev["audit_event_id"]) for ev in others}))
    return TPGuardFinding("confirmed_extra_exec", root["document_id"], extra_ids)


def guard_tp_verdict(
    alert: Alert, proposed: Verdict, evidence_store: Sequence[dict[str, Any]],
) -> Verdict:
    """Opt-in shadow/enforce safety floor. Default is OFF."""
    mode = os.environ.get("CMDI_V3_TP_GUARD_MODE", "off").strip().lower()
    if mode not in {"shadow", "enforce"} or not _scoped(alert):
        return proposed
    result = inspect_extra_exec(alert, evidence_store)
    logger.info(
        "CMDI_V3_TP_GUARD mode=%s alert_id=%s rule=%s status=%s extra_count=%d",
        mode, alert.id, alert.rule.id, result.status, len(result.unexpected_event_ids),
    )
    if mode != "enforce" or result.status != "confirmed_extra_exec":
        return proposed
    if proposed.risk_level not in (RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.FALSE_POSITIVE):
        return proposed

    # Keep confidence unchanged: the LLM's number is not an evidence-derived
    # probability. The policy name makes this deterministic safety floor visible.
    note = (
        "WVSC TP safety floor: a request-matching shell has an additional "
        "successfully execve'd direct child outside the expected ping wrapper; "
        "verify HTTP-to-process attribution before incident closure."
    )
    actions = [
        "Preserve this alert; review the correlated audit event IDs and HTTP request.",
        *[a for a in proposed.recommended_actions if "no analyst action" not in a.lower()],
    ]
    logger.warning(
        "CMDI_V3_TP_GUARD_ELEVATED alert_id=%s rule=%s previous=%s new=high extra_ids=%s",
        alert.id, alert.rule.id, proposed.risk_level, ",".join(result.unexpected_event_ids)[:200],
    )
    return proposed.model_copy(update={
        "risk_level": RiskLevel.HIGH,
        "summary": note,
        "root_cause": (proposed.root_cause + " | " + note)[:1600],
        "recommended_actions": actions,
        "applied_policies": [*proposed.applied_policies, "wvsc_v3_extra_exec_tp_floor"],
    })
