
from datetime import datetime, timezone
from types import SimpleNamespace

from agentic_soc.agent.audit_mcp_tools import (
    make_query_audit_events_tool
)

tool = make_query_audit_events_tool()

# Alert giả lập có thời gian phù hợp với
# audit event 4100 đã xác minh trong Indexer.
alert = SimpleNamespace(
    agent=SimpleNamespace(id="006"),
    occurred_at=datetime(
        2026, 11, 2, 17, 44, 0,
        tzinfo=timezone.utc
    )
)

arguments = {
    "user": "www-data",
    "minutes": 2,
    "key": "audit-wazuh-c",
    "command_filter": "id"
}

print("CALLING TOOL:", tool.name)

result = tool.run(arguments, alert)

print("TOOL RESULT:")
print(result)
