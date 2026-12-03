
import asyncio
import json
import os
from datetime import timedelta, timezone
from pathlib import Path

from dotenv import dotenv_values
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from agentic_soc.agent.tools import Tool


MCP_DIR = Path.home() / "soc-audit-mcp"
MCP_ENV = Path.home() / ".config/wazuh-mcp/env"


async def call_audit_mcp(arguments):
    config = dotenv_values(MCP_ENV)

    params = StdioServerParameters(
        command=str(MCP_DIR / ".venv/bin/python"),
        args=[str(MCP_DIR / "server.py")],
        env={
            **os.environ,
            **{
                k: v for k, v in config.items()
                if v is not None
            },
        },
    )

    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()

            result = await session.call_tool(
                "query_audit_events",
                arguments=arguments,
            )

            if result.isError:
                raise RuntimeError(
                    "Audit MCP reported a tool error"
                )

            return "\n".join(
                item.text
                for item in result.content
                if item.type == "text"
            )


def make_query_audit_events_tool():
    def handler(arguments, alert):
        try:
            # Only the four Kali CMDI lab rules use the new evidence source.
            is_lab_cmdi = (
                str(alert.agent.id) == "006"
                and str(alert.rule.id) in {"100101", "100102", "100103", "100104"}
            )
            end = alert.occurred_at.astimezone(timezone.utc)
            if is_lab_cmdi:
                # Execution can occur just after a Wazuh request alert.
                end += timedelta(seconds=10)

            minutes = int(arguments.get("minutes", 2))
            if not 1 <= minutes <= 30:
                raise ValueError("minutes must be 1-30")

            start = (
                alert.occurred_at.astimezone(timezone.utc) - timedelta(seconds=3)
                if is_lab_cmdi else end - timedelta(minutes=minutes)
            )

            # Prevent model-supplied parameters from silently excluding CMDI
            # evidence. Preserve every legacy default outside this lab scope.
            user = "www-data" if is_lab_cmdi else arguments.get("user", "www-data")
            key = "cmdi_lab_exec" if is_lab_cmdi else arguments.get("key", "audit-wazuh-c")
            command_filter = (
                "" if is_lab_cmdi else arguments.get("command_filter", "")
            )

            query = {
                "agent_id": alert.agent.id,
                "user": user,
                "time_from": start.isoformat(),
                "time_to": end.isoformat(),
                "key": key,
                "command_filter": command_filter,
                "limit": 40 if is_lab_cmdi else 20,
            }

            # The existing agent loop runs tool handlers
            # in a worker thread.
            return asyncio.run(call_audit_mcp(query))

        except Exception as exc:
            return json.dumps({
                "tool_error": type(exc).__name__,
                "message": str(exc)[:300],
                "evidence_available": False,
            })

    return Tool(
        name="query_audit_events",
        description=(
            "Retrieve Linux audit EXECVE evidence for "
            "the current alert's endpoint and a bounded "
            "time window ending at the alert timestamp. "
            "Returns observed commands, users, PIDs and "
            "execution status. Does not classify TP or FP. "
            "Missing events do not prove no execution."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "user": {
                    "type": "string",
                    "description": (
                        "Linux username or UID, e.g. "
                        "www-data, kali, root"
                    ),
                },
                "minutes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 30,
                    "description": (
                        "Lookback period ending at "
                        "the current alert timestamp"
                    ),
                },
                "key": {
                    "type": "string",
                    "description": "Linux audit rule key",
                },
                "command_filter": {
                    "type": "string",
                    "description": (
                        "Optional command text filter. "
                        "Leave empty to retrieve all commands."
                    ),
                },
            },
            "required": ["user"],
        },
        handler=handler,
    )
