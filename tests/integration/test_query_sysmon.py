import asyncio
import json
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PROCESS_GUID = "{5658504c-2e30-6af0-fa00-000000001a00}"

async def main():
    params = StdioServerParameters(
        command="/usr/bin/ssh",
        args=[
            "-T",
            "-i", str(Path.home() / ".ssh/id_ed25519_windows_mcp"),
            "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=10",
            "admin@100.108.62.43",
            r"C:\SOC-Lab\MCP\.venv\Scripts\python.exe",
            r"C:\SOC-Lab\MCP\endpoint_mcp.py",
        ],
    )

    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()

            result = await session.call_tool(
                "query_sysmon",
                arguments={
                    "process_guid": PROCESS_GUID,
                    "minutes_back": 30,
                    "event_time_utc": "2026-11-08T11:54:29.387Z",
                    "max_events": 100,
                },
            )

            if result.isError:
                print("MCP tool reported an error")

            for item in result.content:
                if item.type == "text":
                    try:
                        data = json.loads(item.text)
                        print(json.dumps(
                            data,
                            indent=2,
                            ensure_ascii=False
                        ))
                    except json.JSONDecodeError:
                        print(item.text)

asyncio.run(main())
