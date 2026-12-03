"""Evidence-driven CMDI lab routing policy (experimental, opt-in).

AI proposal, independently checked evidence, final risk, and TheHive priority are
separate dimensions. This does NOT certify FP from absence of evidence, and it
never suppresses, closes or deletes an alert. Applies only to the currently
supported ping-wrapper CMDI lab alert families (Wazuh agent 006 / rules
100101-100104); additional rules require an audited adapter and regression.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Sequence

logger = logging.getLogger(__name__)
CMDI_RULES = frozenset({"100101", "100102", "100103", "100104"})
_SHELL = re.compile(r";|&&?|\|\|?|[<>]|`|\$\(|\$\{|\$IFS\b|[\r\n]", re.I)
_HOST = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?\Z")
_DUP_PING = re.compile(r"ping\s+-c\s+\d+\s+[a-zA-Z0-9.-]+\Z", re.I)


@dataclass(frozen=True)
class Decision:
    safety: str
    severity: int
    evidence_status: str
    indicators: tuple[str, ...]
    note: str
    raise_high: bool = False
    withhold_unverified_fp: bool = False


def input_indicators(target: str) -> tuple[str, ...]:
    """Conservative *signals*, not a shell parser or a proof of execution."""
    if not isinstance(target, str) or not target or len(target) > 1024:
        return ("input_missing_or_oversized",)
    found = []
    if _SHELL.search(target):
        found.append("shell_metacharacter_or_expansion")
    if any(ord(c) < 32 for c in target):
        found.append("control_character")
    if not (_HOST.fullmatch(target) or _DUP_PING.fullmatch(target)):
        found.append("nonstandard_target_syntax")
    return tuple(found)


def classify(
    *,
    target: str,
    ai_proposal: str,
    final_risk: str,
    evidence_status: str,
    independent_fp_approval: bool = False,
) -> Decision:
    """Deterministic routing; does not treat model claims as audit evidence."""
    indicators = input_indicators(target)
    risky_syntax = bool(indicators)
    if evidence_status == "confirmed_extra_exec":
        return Decision("TP_CONFIRMED", 4 if final_risk == "critical" else 3,
                        evidence_status, indicators,
                        "Request-correlated unexpected execve observed; preserve TP and review attribution.",
                        raise_high=final_risk not in ("high", "critical"))
    # Existing context/policy floors or AI HIGH must never be lowered by this layer.
    if final_risk in ("high", "critical"):
        return Decision("HIGH_PRIORITY_REVIEW", 4 if final_risk == "critical" else 3,
                        evidence_status, indicators,
                        "Current high-risk assessment preserved; extra execution is not independently confirmed.")
    if (ai_proposal == "false_positive" and independent_fp_approval
            and evidence_status == "no_confirmed_extra_exec"):
        # Trusted approval is supplied ONLY by WVSC's exact-alert verification,
        # which checks authorization, positive context and detection objective.
        # Shell punctuation is *not* a veto on an independently verified FP,
        # but merits MEDIUM priority for analyst visibility.
        return Decision("FP_VERIFIED", 2 if risky_syntax else 1,
                        evidence_status, indicators,
                        "WVSC independently verified that the rule objective was not met; "
                        "suspicious syntax remains visible when present.")
    if (ai_proposal in ("false_positive", "low") and not risky_syntax
            and evidence_status == "no_confirmed_extra_exec"):
        return Decision("REVIEW_LOW", 1, evidence_status, indicators,
                        "Low-priority benign candidate; FP is NOT verified without independent approval.",
                        withhold_unverified_fp=final_risk == "false_positive")
    if risky_syntax:
        return Decision("REVIEW", 2, evidence_status, indicators,
                        "Potential shell/argument injection or unusual target syntax. "
                        "An AI-suggested FP may be retained as a proposal, but must "
                        "not be independently confirmed without verified approval.",
                        withhold_unverified_fp=final_risk == "false_positive")
    return Decision("REVIEW", 2, evidence_status, indicators,
                    "Audit correlation, authorization or risk assessment insufficient for FP verification.",
                    withhold_unverified_fp=final_risk == "false_positive")


def _value(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def apply_cmdi_policy(alert: Any, verdict: Any, evidence_store: Sequence[dict[str, Any]] | None) -> Any:
    """Apply generic policy to this app's currently audited lab CMDI rules only.

    Must be called AFTER WVSC and the other existing context risk floors.
    The original AI proposal is always preserved. Does not mutate tool evidence.
    """
    if str(alert.agent.id) != "006" or str(alert.rule.id) not in CMDI_RULES:
        return verdict
    from agentic_soc.agent.cmdi_tp_guard import inspect_extra_exec
    from agentic_soc.models import RiskLevel

    target = getattr(alert.data, "target", "") if alert.data is not None else ""
    proposal = _value(getattr(verdict, "ai_proposal", None)) or _value(verdict.risk_level)
    final = _value(verdict.risk_level)
    finding = inspect_extra_exec(alert, evidence_store or [])
    approved = "wvsc_3c2_fp_verified" in getattr(verdict, "applied_policies", [])
    d = classify(target=str(target or ""), ai_proposal=proposal,
                 final_risk=final, evidence_status=finding.status,
                 independent_fp_approval=approved)
    updates: dict[str, Any] = {
        "operational_severity": d.severity,
        "safety_decision": d.safety,
        "cmdi_evidence_status": d.evidence_status,
        "cmdi_indicators": list(d.indicators),
        # Preserve the original WVSC status separately; do not rewrite history.
        "applied_policies": [*getattr(verdict, "applied_policies", []),
                             "cmdi_general_policy_v1:" + d.safety],
    }
    if d.raise_high:
        updates["risk_level"] = RiskLevel.HIGH
        updates["summary"] = "CMDI safety escalation: " + d.note
        updates["recommended_actions"] = [
            "Review correlated audit event IDs and verify HTTP-to-PID attribution.",
            *[a for a in verdict.recommended_actions if "no analyst action" not in a.lower()],
        ]
    elif d.withhold_unverified_fp:
        # Still keep AI proposal, but operational risk is no longer asserted FP.
        updates["risk_level"] = RiskLevel.MEDIUM
        updates["summary"] = "CMDI FP not independently verified: " + d.note
        updates["recommended_actions"] = [
            "Analyst review required before confirming or suppressing FP.",
            *[a for a in verdict.recommended_actions if "no analyst action" not in a.lower()],
        ]
    logger.info("CMDI_GENERAL_POLICY alert_id=%s rule=%s ai=%s final=%s "
                "safety=%s severity=%s evidence=%s indicators=%s",
                alert.id, alert.rule.id, proposal,
                _value(updates.get("risk_level", verdict.risk_level)),
                d.safety, d.severity, d.evidence_status, ",".join(d.indicators) or "-")
    return verdict.model_copy(update=updates)
