#!/usr/bin/env python3
"""Offline regression checks for safe TheHive historical lookup (no network)."""
from __future__ import annotations
import importlib.util
import json
import sys
import tempfile
import types
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

root = Path(__file__).resolve().parent
# Self-contained test: fake only the project Tool/Alert definitions; test real handler.
for name in ("agentic_soc", "agentic_soc.agent", "agentic_soc.agent.tools", "agentic_soc.models"):
    module = types.ModuleType(name)
    module.__path__ = []
    sys.modules[name] = module

@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict
    handler: object
    def run(self, args, alert):
        return self.handler(args, alert)

sys.modules["agentic_soc.agent.tools"].Tool = Tool
sys.modules["agentic_soc.models"].Alert = object
spec = importlib.util.spec_from_file_location("lookup_under_test", root / "thehive_history_tools.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

case = {
    "_id": "~122892320",
    "number": 10,
    "status": "FalsePositive",
    "stage": "Closed",
    "closedDate": 1794646142150,
    "_updatedAt": 1794646200000,
    "tags": ["AI_REVIEW", "LAB_FP_REFERENCE", "SIMULATED_FP", "cmdi", "rule-100104"],
    "description": "Wazuh alert ID: 1794645206.67737\nRule: 100104\nAgent: 006 / kali\nTarget: example.com;",
    "summary": "**Rule ID:** 100104\n**Agent:** 006 – Kali\n**Target:** `example.com;`\nLab reference only",
}

now = datetime(2026, 11, 14, 9, 0, 0, tzinfo=timezone.utc)
old = datetime(2026, 11, 14, 8, 40, 0, tzinfo=timezone.utc)

def alert(*, rule="100104", agent="006", target="example.com;", when=now, aid="new-123"):
    return SimpleNamespace(
        id=aid, rule=SimpleNamespace(id=rule), agent=SimpleNamespace(id=agent),
        data=SimpleNamespace(target=target), occurred_at=when,
    )

assert module._text_field(case, "target") == "example.com;"
assert module._text_field(case, "agent") == "006 – Kali"
assert module._match_case(case, rule_id="100104", agent_id="006", target="example.com;",
                          current_alert_id="new-123", cutoff_ms=int(now.timestamp()*1000)) is not None
for kwargs in (
    {"rule_id": "100103"}, {"agent_id": "007"}, {"target": "example.com; id"},
    {"current_alert_id": "1794645206.67737"},
):
    params = {"rule_id":"100104", "agent_id":"006", "target":"example.com;",
              "current_alert_id":"new-123", "cutoff_ms":int(now.timestamp()*1000)}
    params.update(kwargs)
    assert module._match_case(case, **params) is None, kwargs
assert module._match_case(case, rule_id="100104", agent_id="006", target="example.com;",
                           current_alert_id="new-123", cutoff_ms=int(old.timestamp()*1000)) is None

with tempfile.TemporaryDirectory() as d:
    keyfile = Path(d) / "key"
    keyfile.write_text("dummy-key")
    keyfile.chmod(0o640)
    tool = module.make_search_reviewed_cmdi_cases_tool("http://100.76.246.2:9000/thehive", str(keyfile), "SOC")
    assert tool.input_schema["properties"] == {}
    with patch.object(module, "_post_query", return_value=[case]) as fake_post:
        result = json.loads(tool.run({"rule_id":"100101", "target":"bad input"}, alert()))
    assert result["case_count"] == 1, result
    assert result["cases"][0]["case_number"] == 10
    assert result["cases"][0]["is_simulated_reference"] is True
    assert result["cases"][0]["verified_ground_truth"] is False
    assert result["cases"][0]["auto_suppress_permitted"] is False
    assert fake_post.call_count == 1
    assert fake_post.call_args.args[3]["query"][0]["_name"] == "listCase"
    assert json.loads(tool.run({}, alert(rule="100201")))["tool_error"] == "out_of_scope"
    assert json.loads(tool.run({}, alert(agent="007")))["tool_error"] == "out_of_scope"
    with patch.object(module, "_post_query", return_value=[case]):
        assert json.loads(tool.run({}, alert(target="example.com; id")))["case_count"] == 0
        assert json.loads(tool.run({}, alert(when=old)))["case_count"] == 0
    with patch.object(module, "_post_query", side_effect=TimeoutError()):
        result = json.loads(tool.run({}, alert()))
        assert result["tool_error"] == "thehive_unavailable"
    keyfile.chmod(0o644)
    assert json.loads(tool.run({}, alert()))["tool_error"] == "unsafe_or_missing_api_key_file"

print("STAGE 3D.3 tests PASS: exact case match, simulation flag, as-of cutoff, scope, read-only, failure-safe")
