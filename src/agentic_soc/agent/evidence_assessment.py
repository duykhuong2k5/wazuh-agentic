
"""Conservative classification of already-correlated browser observations.

This does NOT independently attest the source or confirm a TP/FP.
No rule ID, payload string or scenario is used to determine a verdict.
"""

from __future__ import annotations


def assess_observation(evidence: dict | None) -> str:
    if evidence is None:
        return "NO_EVIDENCE"

    if not isinstance(evidence, dict):
        return "EVIDENCE_INCONSISTENT"

    source = evidence.get("source")
    trust = evidence.get("trust")
    observation = evidence.get("observation")
    dialog = evidence.get("dialog_reported")

    allowed_sources = {
        "playwright_controlled_lab_request",
        "operator_imported_playwright_lab",
    }

    if (
        source not in allowed_sources
        or trust != "PENDING_INDEPENDENT_VALIDATION"
        or type(dialog) is not bool
    ):
        return "EVIDENCE_INCONSISTENT"

    if observation == "DIALOG_EXECUTION_OBSERVED":
        if not dialog:
            return "EVIDENCE_INCONSISTENT"

        if source == "playwright_controlled_lab_request":
            return "LAB_TP_SUSPECTED"

        return "REPLAY_EXECUTION_REPORTED"

    if observation == "EXECUTION_NOT_ESTABLISHED":
        if dialog:
            return "EVIDENCE_INCONSISTENT"

        return "INCONCLUSIVE"

    return "EVIDENCE_INCONSISTENT"
