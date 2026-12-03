import asyncio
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

            result = await session.list_tools()

            print("=== WINDOWS ENDPOINT MCP ===")
            for tool in result.tools:
                print("Tool:", tool.name)


asyncio.run(main())
