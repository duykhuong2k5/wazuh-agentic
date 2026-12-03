
from agentic_soc.agent.audit_mcp_tools import (
    make_query_audit_events_tool
)

tool = make_query_audit_events_tool()

print("TOOL NAME:", tool.name)
print("TOOL DESCRIPTION:", tool.description)
print("INPUT SCHEMA:", tool.input_schema)
