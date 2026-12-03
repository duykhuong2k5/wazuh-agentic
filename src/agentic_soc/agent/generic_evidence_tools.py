"""Read-only, opt-in imported-evidence lookup for the existing Agentic SOC tool loop.

The model cannot select an arbitrary alert: the dispatcher supplies the current
validated Wazuh alert. This tool does not run browser JavaScript, make network
requests, verify truth, classify incidents or perform response actions.
"""
from __future__ import annotations

import json
from typing import Any

from agentic_soc.agent.generic_evidence import lookup_evidence
from agentic_soc.agent.generic_triage import enabled
from agentic_soc.agent.tools import Tool


def _handler(arguments: dict[str, Any], alert) -> str:
    if not isinstance(arguments, dict) or arguments:
        return json.dumps({
            "tool_error": "no_arguments_allowed",
            "status": "invalid_request"
        })
    if not enabled(alert):
        return json.dumps({
            "status": "not_applicable",
            "basis": "event_type_not_enabled",
        })
    evidence = lookup_evidence(alert)
    if evidence is None:
        return json.dumps({
            "status": "not_found_or_invalid",
            "alert_id": str(alert.id),
            "interpretation": "Missing evidence is not evidence of safety or non-execution",
            "automatic_fp_approval": False,
        })
    lab_request = evidence["source"] == "playwright_controlled_lab_request"
    # Keep the result narrow: no raw payload, no filesystem path, no case
    # descriptions or instructions from imported files are shown to the LLM.
    return json.dumps({
        "status": (
            "found_unverified_lab_request_observation"
            if lab_request else "found_unverified_replay"
        ),
        "alert_id": str(alert.id),
        "agent_id": str(alert.agent.id),
        "observation": evidence["observation"],
        "browser_dialog_reported": evidence["dialog_reported"],
        "seconds_after_request": evidence["seconds_after_request"],
        "payload_sha256": evidence["payload_sha256"],
        "provenance": evidence["source"],
        "trust": evidence["trust"],
        "observation_scope": (
            "playwright_generated_same_lab_request_not_external_victim_telemetry"
            if lab_request else "isolated_browser_replay_not_original_request_telemetry"
        ),
        "automatic_fp_approval": False,
        "independent_tp_confirmation": False,
        "interpretation": (
            "A reported dialog supports prioritizing an execution investigation, "
            "but is not independently verified. No reported dialog cannot prove no XSS."
        ),
    }, ensure_ascii=False)


def make_lookup_correlated_evidence_tool() -> Tool:
    return Tool(
        name="lookup_correlated_evidence",
        description=(
            "Read an unverified controlled-lab browser observation or imported replay "
            "correlated to the CURRENT Wazuh alert only. No arguments. "
            "Do not infer a verified TP/FP, and do not suppress or close alerts. "
            "Use with other independently collected evidence."
        ),
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        handler=_handler,
    )
