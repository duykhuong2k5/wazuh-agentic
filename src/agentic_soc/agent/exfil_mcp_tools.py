"""Read-only Windows EXFIL tools via SSH + MCP stdio."""

from __future__ import annotations

import asyncio
import json
import os
import re
from datetime import timedelta
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from agentic_soc.agent.tools import Tool
from agentic_soc.models import Alert


WINDOWS_HOST = "100.108.62.43"
WINDOWS_USER = "admin"
WINDOWS_AGENT_ID = "003"

SSH_KEY = Path.home() / ".ssh/id_ed25519_windows_mcp"

WINDOWS_PYTHON = (
    r"C:\SOC-Lab\MCP\.venv\Scripts\python.exe"
)

WINDOWS_SERVER = (
    r"C:\SOC-Lab\MCP\endpoint_mcp.py"
)

GUID_RE = re.compile(
    r"^\{[0-9a-fA-F]{8}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{12}\}$"
)


def tool_error(reason: str) -> str:
    return json.dumps({
        "tool_error": "exfil_mcp_error",
        "reason": reason,
        "evidence_available": False,
    })


def get_eventdata(alert: Alert) -> dict:
    """Extract Sysmon fields from the validated alert."""

    if alert.rule.id != "100201":
        raise ValueError("Not an EXFIL lab rule")

    if alert.agent.id != WINDOWS_AGENT_ID:
        raise ValueError("Endpoint identity mismatch")

    if alert.data is None:
        raise ValueError("Missing alert data")

    data = alert.data.model_dump()
    win = data.get("win")

    if not isinstance(win, dict):
        raise ValueError("Missing data.win")

    system = win.get("system", {})
    if (
        not isinstance(system, dict)
        or str(system.get("eventID")) != "3"
    ):
        raise ValueError("Expected Sysmon Event ID 3")

    fields = win.get("eventdata")

    if not isinstance(fields, dict):
        raise ValueError("Missing Sysmon eventdata")

    guid = fields.get("processGuid")

    if not isinstance(guid, str) or not GUID_RE.fullmatch(guid):
        raise ValueError("Invalid ProcessGuid")

    if alert.occurred_at is None:
        raise ValueError("Missing alert timestamp")

    return fields


async def call_windows_mcp(
    tool_name: str,
    arguments: dict,
) -> str:
    """Start Windows MCP through authenticated SSH."""

    if tool_name not in ("query_sysmon", "run_sigcheck"):
        raise ValueError("Tool not allowed")

    if not SSH_KEY.is_file():
        raise FileNotFoundError("Windows MCP SSH key missing")

    params = StdioServerParameters(
        command="/usr/bin/ssh",
        args=[
            "-T",
            "-i", str(SSH_KEY),
            "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes",
            f"{WINDOWS_USER}@{WINDOWS_HOST}",
            WINDOWS_PYTHON,
            WINDOWS_SERVER,
        ],
        env=os.environ.copy(),
    )

    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await asyncio.wait_for(
                session.initialize(),
                timeout=15,
            )

            result = await asyncio.wait_for(
                session.call_tool(
                    tool_name,
                    arguments=arguments,
                ),
                timeout=50,
            )

            if result.isError:
                raise RuntimeError("Windows MCP tool failed")

            content = [
                item.text
                for item in result.content
                if item.type == "text"
            ]

            if not content:
                raise RuntimeError("Empty MCP response")

            return "\n".join(content)


def make_query_sysmon_tool() -> Tool:
    def handler(arguments: dict, alert: Alert) -> str:
        try:
            fields = get_eventdata(alert)

            guid = fields["processGuid"]

            # Alert timestamp is authoritative.
            event_time = alert.occurred_at.isoformat()

            query = {
                "process_guid": guid,
                "event_time_utc": event_time,
                "minutes_back": 30,
                "max_events": 100,
            }

            return asyncio.run(
                call_windows_mcp("query_sysmon", query)
            )

        except Exception as exc:
            return tool_error(
                f"{type(exc).__name__}: {str(exc)[:200]}"
            )

    return Tool(
        name="query_sysmon",
        description=(
            "Investigate the current Windows EXFIL alert. "
            "Read local Sysmon Event IDs 1, 3 and 11 "
            "from the observed endpoint using ProcessGuid "
            "and alert timestamp. Returns process, file "
            "creation and network evidence. "
            "Call this tool when investigating rule 100201. "
            "Missing events are not proof of benign activity."
        ),
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        handler=handler,
    )


def make_run_sigcheck_tool() -> Tool:
    def handler(arguments: dict, alert: Alert) -> str:
        try:
            fields = get_eventdata(alert)

            image = fields.get("image")

            if not isinstance(image, str) or not image:
                raise ValueError("Missing executable image")

            # The path comes from the alert, not the LLM.
            return asyncio.run(
                call_windows_mcp(
                    "run_sigcheck",
                    {"image_path": image},
                )
            )

        except Exception as exc:
            return tool_error(
                f"{type(exc).__name__}: {str(exc)[:200]}"
            )

    return Tool(
        name="run_sigcheck",
        description=(
            "Check the signature and SHA256 of the "
            "executable associated with the current "
            "Windows EXFIL alert. "
            "A valid signature does not mean benign "
            "or authorized activity. "
            "Use only when relevant to investigation."
        ),
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        handler=handler,
    )
