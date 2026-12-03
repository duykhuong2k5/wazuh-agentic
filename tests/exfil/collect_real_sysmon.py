from datetime import timedelta
import asyncio
import json
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

# Sự kiện EXFIL-02 đã được quan sát trong lab trước đó.
PROCESS_GUID = "{5658504c-2e30-6af0-fa00-000000001a00}"
EVENT_TIME_UTC = "2026-11-08T11:54:29.387Z"

OUTPUT = Path("tests/exfil/evidence/exfil02_sysmon.json")


async def main():
    params = StdioServerParameters(
        command="/usr/bin/ssh",
        args=[
            "-T",
            "-i", str(Path.home() / ".ssh/id_ed25519_windows_mcp"),
            "-o", "BatchMode=yes",
            "-o", "IdentitiesOnly=yes",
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
                    "event_time_utc": EVENT_TIME_UTC,
                    "minutes_back": 30,
                    "max_events": 100,
                },
                read_timeout_seconds=timedelta(seconds=150),
            )

            if result.isError:
                raise RuntimeError("Windows MCP returned an error")

            texts = [
                item.text
                for item in result.content
                if item.type == "text"
            ]

            if not texts:
                raise RuntimeError("MCP returned no text evidence")

            evidence = json.loads(texts[0])

            if evidence.get("status") != "ok":
                raise RuntimeError(
                    f"Sysmon query failed: {evidence.get('reason')}"
                )

            OUTPUT.parent.mkdir(parents=True, exist_ok=True)
            OUTPUT.write_text(
                json.dumps(evidence, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

            print("STATUS:", evidence.get("status"))
            print("PROCESS GUID:", evidence.get("process_guid"))
            print("SCANNED:", evidence.get("scanned_events"))
            print("MATCHED:", evidence.get("matched_events"))
            print("TRUNCATED:", evidence.get("truncated"))
            print("EVENT COVERAGE:", evidence.get("event_coverage"))

            for event in evidence.get("events", []):
                print(
                    "EVENT:",
                    event.get("event_id"),
                    "RECORD:",
                    event.get("record_id"),
                    "TIME:",
                    event.get("timestamp_utc"),
                )

            print("SAVED:", OUTPUT)


asyncio.run(main())
