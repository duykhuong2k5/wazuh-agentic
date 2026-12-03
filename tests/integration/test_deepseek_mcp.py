
import logging

from agentic_soc.agent.deepseek_client import DeepSeekLLM
from agentic_soc.agent.audit_mcp_tools import (
    make_query_audit_events_tool,
)
from agentic_soc.agent.loop import run_agent, Budget
from agentic_soc.config import Settings
from agentic_soc.models import Alert

logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s:%(name)s:%(message)s",
)

settings = Settings()

if not settings.anthropic_api_key:
    raise SystemExit("DeepSeek API key is not configured")

llm = DeepSeekLLM(
    api_key=settings.anthropic_api_key,
    model=settings.model,
    max_tokens=settings.max_tokens,
)

# Synthetic alert for testing tool selection only.
# The timestamp is chosen to cover known audit event 4100.
alert = Alert.model_validate({
    "id": "test-deepseek-mcp-001",
    "timestamp": "2026-11-02T17:44:00Z",
    "rule": {
        "id": "80792",
        "level": 3,
        "description": (
            "SOC LAB: Verify Linux command execution evidence "
            "for a web-service account using the available "
            "audit tool before reaching a conclusion."
        ),
        "groups": ["audit", "audit_command"],
    },
    "agent": {
        "id": "006",
        "name": "kali",
        "ip": "192.168.71.129",
    },
    "data": {
        "audit": {
            "command": "id",
            "euid": "33",
            "key": "audit-wazuh-c",
        }
    },
    "full_log": (
        "Synthetic investigation request. "
        "Check recorded EXECVE events for www-data near "
        "the alert timestamp. Do not infer that an HTTP "
        "attack occurred from unrelated process execution."
    ),
})

audit_tool = make_query_audit_events_tool()

tools = {
    audit_tool.name: audit_tool
}

print("MODEL:", settings.model)
print("AVAILABLE TOOLS:", list(tools))
print("STARTING DEEPSEEK AGENT TEST", flush=True)

verdict = run_agent(
    alert=alert,
    llm=llm,
    tools=tools,
    budget=Budget(
        max_tool_calls=4,
        max_seconds=120.0,
    ),
    context_notes=(
        "This is a lab test of evidence retrieval. "
        "Use the audit evidence tool if needed to verify "
        "the recorded process execution.",
        "The recorded event was created by docker exec, "
        "not by an HTTP exploitation attempt.",
        "Missing evidence is not proof that execution "
        "did not occur.",
    ),
)

print("\nFINAL VERDICT:")
print(verdict.model_dump_json(indent=2))
