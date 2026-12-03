#!/usr/bin/env python3
"""Offline regression: scoped evidence correlation, no network/LLM/service calls.

Run with ./.venv/bin/python cmdi_v3_stage2_regression.py from repo root.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from agentic_soc.agent.cmdi_evidence_correlator import annotate_cmdi_tool_message
from agentic_soc.agent.llm import LLMResponse, ToolCall, ToolSpec
from agentic_soc.agent.loop import Budget, run_agent
from agentic_soc.models import Alert

AT = datetime(2026, 11, 12, 17, 26, 29, 531000, tzinfo=timezone.utc)


def new_alert(rule="100104", target="example.com;", agent_id="006"):
    return Alert.model_validate({
        "id": "sample-http-id",
        "timestamp": AT.isoformat(),
        "agent": {"id": agent_id, "name": "kali"},
        "rule": {"id": rule, "level": 6, "description": "LAB CMDI"},
        "data": {"command": "ping", "target": target, "srcip": "172.25.0.1"},
    })


def event(command, pid, ppid, argv, success="yes", time_ms=3, *, target=None, euid="33", key="cmdi_lab_exec"):
    ev = {
        "timestamp": (AT + timedelta(milliseconds=time_ms)).isoformat(),
        "agent_id": "006", "audit_event_id": str(pid) + ":1", "euid": euid,
        "key": key, "pid": str(pid), "ppid": str(ppid),
        "source_index": "wazuh-archives-4.x-2026.11.12",
        "document_id": f"doc-{pid}", "command": command,
        "argv": argv, "success": success,
    }
    if target is not None:
        ev["shell_command"] = f"timeout 10 ping -c 4 {target} 2>&1"
    return ev


def mcp(alert, events, *, partial=False, override=None):
    query = {
        "agent_id": alert.agent.id, "user": "www-data", "euid": "33",
        "key": "cmdi_lab_exec",
        "time_from": (AT - timedelta(seconds=60)).isoformat(),
        "time_to": (AT + timedelta(seconds=10)).isoformat(),
        "command_filter": "",
    }
    data = {
        "source": "wazuh_indexer", "index_pattern": "wazuh-archives-*",
        "query": query, "events": events,
        "returned_count": len(events), "partial_results_possible": partial,
        "total_index_hits": len(events), "classification": None,
    }
    if override:
        data.update(override)
    return json.dumps(data)


def regression():
    for rule, target in [
        ("100103", "ping -c 4 8.8.8.8"),
        ("100104", "example.com;"),
        ("100101", "127.0.0.1; ls -lia /"),
        ("100102", "127.0.0.1;cat /secret.txt"),
    ]:
        alert = new_alert(rule, target)
        children = [
            event("sh", 101, 99, ["sh", "-c", f"timeout 10 ping -c 4 {target} 2>&1"], target=target),
            event("timeout", 102, 101, ["timeout", "10", "ping", "-c", "4", target], time_ms=4),
            event("ping", 103, 102, ["ping", "-c", "4", target], success="no", time_ms=5),
        ]
        if rule in ("100101", "100102"):
            children.append(event("ls" if rule == "100101" else "cat", 104, 101, ["ls", "-lia", "/"] if rule == "100101" else ["cat", "/secret.txt"], time_ms=6))
        children.append(event("cat", 900, 1000, ["cat", "/old"] , time_ms=7))
        raw = mcp(alert, children)
        result = json.loads(annotate_cmdi_tool_message(alert, "query_audit_events", raw))
        c = result["request_correlation"]
        assert c["status"] == "candidate_process_tree", c
        assert c["matched_shell_count"] == 1 and c["causal_link_verified"] is False
        assert c["auto_fp_approved"] is False
        assert len(c["linked_process_events"]) == len(children) - 1, c
        assert c["unlinked_events_count"] == 1
        assert result["events"] == children  # preserve raw fields
    print("PASS: FP and TP shells are correlated, never auto-labelled; unrelated processes excluded")

    a = new_alert()
    shell = event("sh", 101, 99, ["sh", "-c", "timeout 10 ping -c 4 example.com; 2>&1"], target="example.com;")
    base = mcp(a, [shell])
    assert json.loads(annotate_cmdi_tool_message(a, "query_audit_events", base))["request_correlation"]["status"] == "candidate_shell_only"
    assert json.loads(annotate_cmdi_tool_message(a, "query_audit_events", mcp(a, [shell], partial=True)))["request_correlation"]["status"] == "partial_mcp_response"
    assert json.loads(annotate_cmdi_tool_message(a, "query_audit_events", mcp(a, [shell, dict(shell, pid="111", document_id="doc-111")])))["request_correlation"]["status"] == "ambiguous_multiple_matching_shells"
    assert json.loads(annotate_cmdi_tool_message(a, "query_audit_events", mcp(a, [dict(shell, euid="0")])))["request_correlation"]["status"] == "no_matching_shell_process"
    assert json.loads(annotate_cmdi_tool_message(a, "query_audit_events", mcp(a, [dict(shell, timestamp=(AT + timedelta(minutes=5)).isoformat())])))["request_correlation"]["status"] == "no_matching_shell_process"
    assert json.loads(annotate_cmdi_tool_message(a, "query_audit_events", mcp(a, [shell], override={"index_pattern":"wazuh-alerts-*"})))["request_correlation"]["status"] == "invalid_or_mismatched_mcp_response"
    print("PASS: ambiguous / partial / invalid provenance / time all fail closed")

    history = "Found 2 alert(s):\n- ... rule 100101"
    labelled = annotate_cmdi_tool_message(a, "search_alerts", history)
    assert labelled.startswith("HISTORICAL_CONTEXT_ONLY:")
    for rule, agent_id in [("100201", "003"), ("100201", "006"), ("100104", "003")]:
        x = new_alert(rule, "example.com;", agent_id)
        assert annotate_cmdi_tool_message(x, "search_alerts", history) == history
        assert annotate_cmdi_tool_message(x, "query_audit_events", base) == base
    assert annotate_cmdi_tool_message(a, "investigate_cmdi", "raw") == "raw"
    assert annotate_cmdi_tool_message(a, "query_audit_events", "bad JSON") == "bad JSON"
    print("PASS: EXFIL, unrelated agents and tools unchanged; historic alerts explicitly labelled")

    # Integration test: Loop MUST capture original MCP JSON, but give annotated
    # evidence to model, without changing its verdict or making real API calls.
    class OfflineLLM:
        def __init__(self):
            self.n = 0
            self.seen = None

        def complete(self, messages, specs):
            self.n += 1
            if self.n == 1:
                return LLMResponse(tool_calls=[ToolCall(id="call_1", name="query_audit_events", arguments={})])
            self.seen = messages
            return LLMResponse(text=json.dumps({
                "risk_level":"medium", "confidence":0.7,
                "summary":"Needs investigation", "root_cause":"Not proven benign",
                "recommended_actions":["Analyst review"]
            }))

    handler = SimpleNamespace(
        spec=ToolSpec(name="query_audit_events", description="test", input_schema={"type":"object"}),
        run=lambda arguments, alert: base,
    )
    model = OfflineLLM()
    store = []
    verdict = run_agent(a, model, {"query_audit_events": handler}, Budget(max_seconds=5), evidence_store=store)
    assert str(verdict.risk_level) == "medium" and verdict.confidence == 0.7
    assert store and store[0]["status"] == "found"
    assert len(store[0]["events"]) == 1 and "request_correlation" not in store[0]
    tool_msgs = [m.content for m in model.seen if m.role == "tool"]
    assert len(tool_msgs) == 1
    assert json.loads(tool_msgs[0])["request_correlation"]["status"] == "candidate_shell_only"
    print("PASS: real agent loop keeps original MCP evidence; only LLM-facing message annotated")
    print("ALL STAGE-2 OFFLINE CHECKS PASSED. No network, no live LLM, no service restart.")


if __name__ == "__main__":
    regression()
