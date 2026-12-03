from datetime import datetime, timezone
import json

from agentic_soc.agent.audit_mcp_tools import make_query_audit_events_tool
from agentic_soc.models import Alert

alert = Alert.model_validate({
    "id": "cmdi-live-evidence-test",
    "timestamp": "2026-11-08T04:26:00Z",
    "rule": {
        "id": "80792",
        "level": 3,
        "description": "CMDI execution investigation",
        "groups": ["audit"],
    },
    "agent": {
        "id": "006",
        "name": "kali",
    },
})

tool = make_query_audit_events_tool()

raw = tool.run({
    "user": "www-data",
    "minutes": 2,
    "key": "audit-wazuh-c",
    "command_filter": "",
}, alert)

data = json.loads(raw)

if data.get("tool_error"):
    print("MCP ERROR:", data)
    raise SystemExit(1)

print("SOURCE:", data.get("source"))
print("RETURNED COUNT:", data.get("returned_count"))
print("PARTIAL:", data.get("partial_results_possible"))

for event in data.get("events", []):
    print(json.dumps({
        "audit_event_id": event.get("audit_event_id"),
        "timestamp": event.get("timestamp"),
        "command": event.get("command"),
        "exe": event.get("exe"),
        "pid": event.get("pid"),
        "ppid": event.get("ppid"),
        "argv": event.get("argv"),
        "success": event.get("success"),
    }, ensure_ascii=False))
