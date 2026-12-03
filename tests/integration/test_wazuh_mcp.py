import asyncio
import os
from pathlib import Path

from dotenv import dotenv_values
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

MCP_DIR = Path.home() / "wazuh-mcp"
ENV_FILE = Path.home() / ".config/wazuh-mcp/env"

config = dotenv_values(ENV_FILE)

params = StdioServerParameters(
    command="node",
    args=[str(MCP_DIR / "dist/mcp-bin.js")],
    env={
        **os.environ,
        **{
            key: value
            for key, value in config.items()
            if value is not None
        },
    },
)

async def main():
    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()

            result = await session.list_tools()

            print("MCP CONNECTED")
            print("AVAILABLE TOOLS:")

            for tool in result.tools:
                print("-", tool.name)

                if tool.name in ("search_alerts", "get_alerts", "get_alert"):
                    print("  INPUT SCHEMA:", tool.inputSchema)

asyncio.run(main())
