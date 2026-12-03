import asyncio
import json

from mcp import ClientSession
from mcp.client.stdio import stdio_client

from test_wazuh_mcp import params


async def main():
    async with stdio_client(params) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()

            result = await session.call_tool(
                "get_alerts",
                arguments={
                    "agent_id": "006",
                    "rule_id": "100101",
                    "limit": 3,
                    "include_full_log": False
                }
            )

            print("MCP TOOL: get_alerts")
            print("IS ERROR:", result.isError)

            for item in result.content:
                if item.type == "text":
                    print(item.text[:6000])


if __name__ == "__main__":
    asyncio.run(main())
