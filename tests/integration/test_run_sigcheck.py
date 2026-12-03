import asyncio
import json
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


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
                "run_sigcheck",
                arguments={
                    "image_path": (
                        r"C:\Windows\System32\WindowsPowerShell"
                        r"\v1.0\powershell.exe"
                    )
                },
            )

            print("MCP error:", result.isError)

            for item in result.content:
                if item.type == "text":
                    try:
                        data = json.loads(item.text)
                        print(json.dumps(data, indent=2))
                    except json.JSONDecodeError:
                        print(item.text)


asyncio.run(main())
