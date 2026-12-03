"""Opt-in generic alert publishing and fail-closed FP routing.

Eligibility is controlled by defender-owned GENERIC_TRIAGE_EVENT_TYPES, not rule IDs
or payload examples. An AI proposal is not verified TP/FP evidence.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime
from collections.abc import Mapping

from agentic_soc.models import RiskLevel


def _value(value):
    return getattr(value, "value", value)


def event_data(alert) -> dict:
    raw = getattr(alert, "full_log", "")
    result = {}
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                result.update(parsed)
        except (TypeError, ValueError):
            pass
    data = getattr(alert, "data", None)
    for key in ("event_type", "payload", "route", "srcip", "event_time", "input_field"):
        field = data.get(key) if isinstance(data, Mapping) else getattr(data, key, None)
        if field is not None:
            result[key] = field
    return result


def enabled(alert) -> bool:
    configured = {s.strip() for s in os.getenv("GENERIC_TRIAGE_EVENT_TYPES", "").split(",") if s.strip()}
    event_type = event_data(alert).get("event_type")
    return isinstance(event_type, str) and bool(configured) and event_type in configured


def guard_unverified_fp(alert, verdict):
    """Preserve the AI proposal but never operationally approve an unverified FP."""
    if not enabled(alert):
        return verdict
    proposed = _value(getattr(verdict, "ai_proposal", None)) or _value(verdict.risk_level)
    changes = {"ai_proposal": RiskLevel(proposed)}
    if proposed == RiskLevel.FALSE_POSITIVE.value:
        changes.update({
            "wvsc_status": "REVIEW",
            "safety_decision": "REVIEW",
            "applied_policies": [*verdict.applied_policies, "generic_fp_requires_independent_evidence"],
            "recommended_actions": [
                "Analyst review: correlate request, response and trusted execution evidence; do not auto-close.",
                *verdict.recommended_actions,
            ],
        })
        if verdict.risk_level == RiskLevel.FALSE_POSITIVE:
            changes["risk_level"] = RiskLevel.MEDIUM
            changes["confidence"] = min(verdict.confidence, 0.49)
    else:
        changes["wvsc_status"] = getattr(verdict, "wvsc_status", None) or "NO_FP_PROPOSAL"
    return verdict.model_copy(update=changes)


def _category(event_type: str) -> str:
    name = event_type.lower()
    if name.startswith("soc_"):
        name = name[4:]
    for suffix in ("_request", "_event", "_alert"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    name = re.sub(r"[^a-z0-9_-]", "_", name)[:60]
    return name or "security"


def _severity(alert, verdict, *, unverified_fp: bool) -> int:
    try:
        score = int(getattr(alert.rule, "level", 0) or 0)
    except (TypeError, ValueError):
        score = 0
    wazuh = 4 if score >= 15 else 3 if score >= 8 else 2 if score >= 4 else 1
    ai_risk = _value(verdict.risk_level)
    proposed = {"critical": 4, "high": 3, "medium": 2, "low": 1,
                "false_positive": 1}.get(ai_risk, 2)
    evaluated = getattr(verdict, "operational_severity", None)
    if type(evaluated) is int and 1 <= evaluated <= 4:
        proposed = max(proposed, evaluated)
    return max(wazuh, proposed, 2 if unverified_fp else 1)


def make_generic_job(alert, verdict):
    if not enabled(alert):
        return None
    fields = event_data(alert)
    event_type = fields["event_type"]
    category = _category(event_type)
    rule_id = str(alert.rule.id)
    agent_id = str(alert.agent.id)
    agent_name = str(getattr(alert.agent, "name", "unknown"))
    ai = _value(getattr(verdict, "ai_proposal", None)) or _value(verdict.risk_level)
    final = _value(verdict.risk_level)
    fp_pending = ai == "false_positive" and getattr(verdict, "wvsc_status", None) != "FP_VERIFIED"
    label = ("AI_SUGGESTED_FP" if ai == "false_positive" else
             "AI_SUGGESTED_TP" if ai in ("critical", "high") else "AI_REVIEW")
    severity = _severity(alert, verdict, unverified_fp=fp_pending)
    safety = getattr(verdict, "safety_decision", None) or "REVIEW"
    tags = ["ai-triage", category, label, f"rule-{rule_id}", "SAFETY_" + str(safety)]
    if fp_pending:
        tags += ["FP_NOT_VERIFIED", "ANALYST_REVIEW_REQUIRED"]
    description = (
        "AI-ASSISTED SOC TRIAGE -- AWAITING HUMAN ANALYST REVIEW\n"
        f"Wazuh alert ID: {alert.id}\nRule: {rule_id}\n"
        f"Agent: {agent_id} / {agent_name}\nEvent time: {alert.timestamp}\n"
        f"Event type: {event_type}\nAttack category (metadata): {category}\n"
        f"AI proposal: {ai}\nOperational risk: {final}\n"
        f"WVSC status: {getattr(verdict, 'wvsc_status', None) or 'NOT_REPORTED'}\n"
        f"Safety decision: {safety}\nConfidence: {verdict.confidence}\n"
        f"AI summary: {str(verdict.summary)[:3000]}\n"
        f"Applied policies: {json.dumps(verdict.applied_policies, default=str)}\n"
        f"Event fields (untrusted input): {json.dumps(fields, ensure_ascii=False, default=str)[:6000]}\n"
        "No automatic suppression, closure, or confirmed FP/TP classification."
    )
    from agentic_soc.agent.generic_evidence import lookup_evidence
    evidence = lookup_evidence(alert)
    if evidence is not None:
        tags.append("EVIDENCE_IMPORT_PENDING_VALIDATION")
        if evidence["dialog_reported"]:
            tags.append("BROWSER_DIALOG_REPORTED")
        description += (
            "\nImported browser replay (UNVERIFIED): " + evidence["observation"]
            + "; trust=" + evidence["trust"]
            + "; SHA256=" + evidence["payload_sha256"] + "\n"
        )
    title = f"[{label}] {category.upper()} Rule {rule_id} - {agent_name}"
    payload = {
        "type": category, "source": "Agentic-SOC", "sourceRef": str(alert.id),
        "title": title, "description": description, "severity": severity, "tags": tags,
    }
    occurred = getattr(alert, "occurred_at", None)
    if isinstance(occurred, datetime) and occurred.tzinfo is not None:
        payload["date"] = int(occurred.timestamp() * 1000)
    return {
        "version": 1, "wazuh_alert_id": str(alert.id), "alert": payload,
        "case": {"title": "[SOC REVIEW] " + title, "description": description,
                 "severity": severity, "tags": tags},
    }
