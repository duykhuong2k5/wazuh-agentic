
import json
import logging
from datetime import datetime, timezone
from types import SimpleNamespace

from agentic_soc.agent.llm import ToolCall
from agentic_soc.agent.loop import _dispatch
from agentic_soc.agent.audit_mcp_tools import (
    make_query_audit_events_tool,
)

logging.basicConfig(level=logging.INFO)

tool = make_query_audit_events_tool()

# Alert giả lập để truy vấn sự kiện audit 4100
alert = SimpleNamespace(
    id="audit-dispatch-test",
    agent=SimpleNamespace(id="006"),
    occurred_at=datetime(
        2026, 11, 2, 17, 44, 0,
        tzinfo=timezone.utc,
    ),
)

call = ToolCall(
    id="call_audit_test",
    name="query_audit_events",
    arguments={
        "user": "www-data",
        "minutes": 2,
        "key": "audit-wazuh-c",
        "command_filter": "id",
    },
)

result = _dispatch(
    call,
    {"query_audit_events": tool},
    alert,
)

data = json.loads(result)

print("EVENT COUNT:", data.get("returned_count"))
print("CLASSIFICATION:", data.get("classification"))

for event in data.get("events", []):
    print(
        "AUDIT EVENT:",
        event.get("audit_event_id"),
        event.get("exe"),
        event.get("success"),
    )
