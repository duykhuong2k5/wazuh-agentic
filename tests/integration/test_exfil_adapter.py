import json

from agentic_soc.models import Alert
from agentic_soc.agent.exfil_mcp_tools import (
    make_query_sysmon_tool,
)

alert = Alert.model_validate({
    "id": "exfil02-adapter-test",
    "timestamp": "2026-11-08T11:54:31.1696693Z",
    "rule": {
        "id": "100201",
        "level": 8,
        "description": "EXFIL LAB"
    },
    "agent": {
        "id": "003",
        "name": "win10"
    },
    "data": {
        "win": {
            "system": {
                "eventID": "3"
            },
            "eventdata": {
                "processGuid":
                    "{5658504c-2e30-6af0-fa00-000000001a00}",
                "image":
                    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "destinationIp": "192.168.11.100",
                "destinationPort": "18082"
            }
        }
    }
})

tool = make_query_sysmon_tool()

result = json.loads(tool.run({}, alert))

print("Status:", result.get("status"))
print("Events:", len(result.get("events", [])))
print("Coverage:", result.get("event_coverage"))

for event in result.get("events", []):
    print(
        "Event ID:", event.get("event_id"),
        "Record ID:", event.get("record_id")
    )

if result.get("tool_error"):
    raise SystemExit(result)

ids = {
    str(e.get("record_id"))
    for e in result.get("events", [])
}

if not {"40781", "40797"}.issubset(ids):
    raise SystemExit("Expected EXFIL-02 events not found")

print("ADAPTER TEST PASSED")
