"""CMDI stage-2: annotate observed evidence, NEVER classify or approve an FP.

This module is scoped to Wazuh agent 006 and CMDI rules 100101-100104.
A matching shell command and time is a CANDIDATE relation, not cryptographic
request-to-process provenance. Historical Wazuh alerts are context only.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

SUPPORTED_RULES = frozenset({"100101", "100102", "100103", "100104"})
EXPECTED_INDEX_PREFIX = "wazuh-archives-"


def _scoped(alert: Any) -> bool:
    return (
        str(getattr(getattr(alert, "agent", None), "id", "")) == "006"
        and str(getattr(getattr(alert, "rule", None), "id", "")) in SUPPORTED_RULES
    )


def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else None
    except ValueError:
        return None


def _summary(event: dict[str, Any]) -> dict[str, Any]:
    """Bounded, traceable event summary; do not reconstruct missing values."""
    argv = event.get("argv")
    if not isinstance(argv, list):
        argv = []
    return {
        "timestamp": event.get("timestamp"),
        "command": event.get("command"),
        "argv": [str(x)[:250] for x in argv[:20]],
        "pid": str(event.get("pid", ""))[:32],
        "ppid": str(event.get("ppid", ""))[:32],
        "success": event.get("success"),
        "euid": event.get("euid"),
        "audit_event_id": event.get("audit_event_id"),
        "source_index": event.get("source_index"),
        "document_id": event.get("document_id"),
    }


def _correlate(alert: Any, payload: dict[str, Any]) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema_version": "cmdi_stage2_v1",
        "kind": "request_evidence_candidate",
        "status": "insufficient_evidence",
        "causal_link_verified": False,
        "auto_fp_approved": False,
        "notes": [
            "Candidate correlation is based on endpoint, audit provenance, "
            "time, exact shell text and parent PID; it is NOT a proven HTTP-to-PID link.",
            "Do not infer FP from missing events or failed execve.",
            "Do not attribute historical alerts to this request.",
        ],
        "matched_shell_count": 0,
        "linked_process_events": [],
        "unlinked_events_count": 0,
    }
    source = payload.get("source")
    index = payload.get("index_pattern")
    query = payload.get("query")
    events = payload.get("events")
    truncated = payload.get("partial_results_possible")
    count = payload.get("returned_count")
    if (
        source != "wazuh_indexer"
        or index != "wazuh-archives-*"
        or not isinstance(query, dict)
        or str(query.get("agent_id")) != str(alert.agent.id)
        or str(query.get("euid")) != "33"
        or query.get("key") != "cmdi_lab_exec"
        or not isinstance(events, list)
        or any(not isinstance(e, dict) for e in events)
        or type(truncated) is not bool
        or type(count) is not int
        or count != len(events)
    ):
        base["status"] = "invalid_or_mismatched_mcp_response"
        return base
    if truncated:
        base["status"] = "partial_mcp_response"
        return base

    target = getattr(getattr(alert, "data", None), "target", None)
    if not isinstance(target, str) or not target or len(target) > 1024:
        base["status"] = "missing_or_invalid_request_target"
        return base
    at = getattr(alert, "occurred_at", None)
    if not isinstance(at, datetime) or not at.tzinfo:
        base["status"] = "missing_alert_time"
        return base
    at = at.astimezone(timezone.utc)
    q_start, q_end = _timestamp(query.get("time_from")), _timestamp(query.get("time_to"))
    if not q_start or not q_end or q_start > q_end or not (q_start <= at <= q_end):
        base["status"] = "invalid_query_time_range"
        return base
    if q_end - q_start > timedelta(minutes=30):
        base["status"] = "unbounded_query_time_range"
        return base

    # Lab application command construction, not a whitelist of benign targets.
    # A dangerous TP such as '127.0.0.1; id' also matches this structure.
    expected = f"timeout 10 ping -c 4 {target} 2>&1"
    eligible: list[dict[str, Any]] = []
    for event in events:
        event_at = _timestamp(event.get("timestamp"))
        if event_at is None or not (at - timedelta(seconds=2) <= event_at <= at + timedelta(seconds=10)):
            continue
        if (
            str(event.get("agent_id")) != "006"
            or str(event.get("euid")) != "33"
            or event.get("key") != "cmdi_lab_exec"
            or not str(event.get("source_index", "")).startswith(EXPECTED_INDEX_PREFIX)
            or not event.get("document_id")
            or not event.get("audit_event_id")
            or event.get("success") not in ("yes", "no")
        ):
            continue
        eligible.append(event)

    matches = []
    for e in eligible:
        if e.get("command") != "sh" or e.get("success") != "yes":
            continue
        argv = e.get("argv")
        shell = e.get("shell_command")
        if not shell and isinstance(argv, list) and len(argv) >= 3 and argv[0] in ("sh", "/bin/sh") and argv[1] == "-c":
            shell = argv[2]
        if shell == expected and isinstance(e.get("pid"), (str, int)):
            matches.append(e)

    base["matched_shell_count"] = len(matches)
    if not matches:
        base["status"] = "no_matching_shell_process"
        base["unlinked_events_count"] = len(events)
        return base
    if len(matches) > 1:
        base["status"] = "ambiguous_multiple_matching_shells"
        base["unlinked_events_count"] = len(events)
        return base

    root_pid = str(matches[0]["pid"])
    linked = [matches[0]]
    known_pids = {root_pid}
    remaining = [e for e in eligible if e is not matches[0]]
    # Only recursively include child processes with directly matching PPID.
    for _ in range(len(remaining)):
        added = False
        for e in list(remaining):
            if str(e.get("ppid")) in known_pids and str(e.get("pid", "")) not in ("", "None"):
                linked.append(e)
                known_pids.add(str(e["pid"]))
                remaining.remove(e)
                added = True
        if not added:
            break

    base["status"] = "candidate_process_tree" if len(linked) > 1 else "candidate_shell_only"
    base["shell_document_id"] = matches[0].get("document_id")
    base["matched_shell_command"] = expected
    base["linked_process_events"] = [_summary(e) for e in linked[:20]]
    base["unlinked_events_count"] = len(events) - len(linked)
    return base


def annotate_cmdi_tool_message(alert: Any, tool_name: str, result: str) -> str:
    """Return an LLM-facing tool message; never mutate the raw evidence store.

    The caller should capture the original MCP response BEFORE invoking this.
    Returns bytes-equivalent text for all non-scoped cases or unrelated tools.
    """
    if not _scoped(alert) or tool_name not in ("query_audit_events", "search_alerts"):
        return result
    if tool_name == "search_alerts":
        return (
            "HISTORICAL_CONTEXT_ONLY: The following alerts occurred before the "
            "current request. They are NOT evidence that any command executed "
            "in the current HTTP request. Use the current request's audit "
            "process evidence for execution claims.\n" + result
        )
    try:
        payload = json.loads(result)
        if not isinstance(payload, dict) or payload.get("tool_error"):
            return result
        # Preserve every original MCP field and add derived metadata only.
        enriched = dict(payload)
        enriched["request_correlation"] = _correlate(alert, payload)
        return json.dumps(enriched, ensure_ascii=False, separators=(",", ":"))
    except (ValueError, TypeError, AttributeError, OverflowError):
        # Malformed evidence must remain unchanged, never become a FP approval.
        return result
