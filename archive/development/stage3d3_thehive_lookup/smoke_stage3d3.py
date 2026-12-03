#!/usr/bin/env python3
"""Live READ-ONLY smoke test. Uses synthetic current alert solely as lookup scope."""
from __future__ import annotations
import json
import os
from datetime import datetime, timezone
from types import SimpleNamespace

from agentic_soc.agent.thehive_history_tools import make_search_reviewed_cmdi_cases_tool

url = os.environ.get("THEHIVE_URL", "").strip()
key_file = os.environ.get("THEHIVE_API_KEY_FILE", "").strip()
org = os.environ.get("THEHIVE_ORGANISATION", "SOC").strip()
if not url or not key_file:
    raise SystemExit("Missing THEHIVE_URL or THEHIVE_API_KEY_FILE; no request sent")

alert = SimpleNamespace(
    id="stage3d3-local-readonly-smoke",
    rule=SimpleNamespace(id="100104"),
    agent=SimpleNamespace(id="006"),
    data=SimpleNamespace(target="example.com;"),
    occurred_at=datetime.now(timezone.utc),
)
tool = make_search_reviewed_cmdi_cases_tool(url, key_file, org)
result = json.loads(tool.run({}, alert))
print("TOOL:", tool.name)
if result.get("tool_error"):
    print("LOOKUP ERROR:", result["tool_error"])
    if result.get("http_status"):
        print("HTTP STATUS:", result["http_status"])
    raise SystemExit(1)
print("LOOKUP STATUS: OK")
print("MATCHED CASES:", result["case_count"])
for entry in result.get("cases", []):
    print("CASE:", entry.get("case_number"),
          "STATUS:", entry.get("status"),
          "SIMULATED:", entry.get("is_simulated_reference"),
          "AUTO_SUPPRESS:", entry.get("auto_suppress_permitted"))
print("NOTE: This test only verifies read-only historical lookup, not a valid FP decision.")
