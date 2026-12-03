"""Collect untrusted MCP evidence separately from LLM interpretation.

Never accept evidence summaries authored by the LLM. Call only on the actual
result returned by a registered tool handler inside the agent loop.
"""
from __future__ import annotations

import json
from typing import Any


def capture_tool_result(tool_name: str, raw_result: str, store: list[dict[str, Any]]) -> None:
    """Capture a bounded, structured record of one audit MCP tool result."""
    if tool_name != "query_audit_events":
        return

    record: dict[str, Any] = {
        "tool": tool_name,
        "status": "error",
        "query": {},
        "events": [],
        "reported_total": None,
        "reason": None,
    }
    try:
        payload = json.loads(raw_result)
        if not isinstance(payload, dict):
            raise ValueError("MCP result is not an object")
        if payload.get("tool_error"):
            raise ValueError("MCP reported tool_error")
        if payload.get("source") != "wazuh_indexer":
            raise ValueError("Unexpected evidence source")
        query = payload.get("query")
        events = payload.get("events")
        if not isinstance(query, dict) or not isinstance(events, list):
            raise ValueError("Missing query or events")
        if len(events) > 50 or any(not isinstance(e, dict) for e in events):
            raise ValueError("Invalid or oversized events")
        returned_count = payload.get("returned_count")
        if type(returned_count) is not int or returned_count != len(events):
            raise ValueError("Inconsistent returned_count")
        truncated = payload.get("partial_results_possible")
        if type(truncated) is not bool:
            raise ValueError("Missing partial_results_possible")
        record["query"] = query
        record["events"] = events
        record["reported_total"] = payload.get("total_index_hits")
        record["status"] = "partial" if truncated else ("found" if events else "empty")
    except (ValueError, TypeError) as exc:
        record["reason"] = str(exc)[:160]
    store.append(record)
