
"""Read-only CMDI alert investigation tool.

Examines observed Wazuh fields without executing user-supplied commands.
Does not equate suspicious input with confirmed command execution.
"""

from __future__ import annotations

import json
import re
from typing import Any

from agentic_soc.agent.tools import Tool
from agentic_soc.models import Alert


def make_investigate_cmdi_tool() -> Tool:
    def handler(arguments: dict[str, Any], alert: Alert) -> str:
        data = alert.data.model_dump() if alert.data else {}

        command = str(data.get("command") or "")
        target = str(data.get("target") or "")
        srcip = str(data.get("srcip") or "")

        # Recognize selected shell-injection indicators.
        # This is not a complete CMDI detector.
        patterns = {
            "semicolon_command": r";\s*(?:ls|cat|id|whoami|uname)\b",
            "and_chain": r"&&\s*\S+",
            "or_chain": r"\|\|\s*\S+",
            "pipe": r"(?<!\|)\|(?!\|)\s*\S+",
            "command_substitution": r"\$\([^)]{1,200}\)",
            "backtick_substitution": r"`[^`]{1,200}`",
        }

        indicators = [
            name
            for name, pattern in patterns.items()
            if re.search(pattern, target, re.IGNORECASE)
        ]

        # A trailing semicolon is ambiguous without execution evidence.
        if target.rstrip().endswith(";"):
            indicators.append("trailing_semicolon")

        evidence = {
            "tool": "investigate_cmdi",
            "alert_id": alert.id,
            "rule": {
                "id": alert.rule.id,
                "level": alert.rule.level,
                "description": alert.rule.description,
            },
            "agent": {
                "id": alert.agent.id,
                "name": alert.agent.name,
            },
            "observed_request": {
                "command": command,
                "target": target,
                "srcip": srcip,
                "event_time": data.get("event_time"),
            },
            "indicators": indicators,
            "suspicious_input": bool(indicators),
            "execution_confirmed": False,
            "execution_evidence_available": False,
            "limitations": [
                "The alert records supplied input, not proof of execution.",
                "No endpoint process or command-output telemetry was queried.",
                "Source IP may be a Docker gateway rather than the client IP.",
                "Absence of these indicators does not prove the request benign.",
                "Do not assign TP or FP solely from this tool result.",
            ],
        }

        if not command or not target:
            evidence["limitations"].append(
                "Command or target is missing from the Wazuh alert."
            )

        return json.dumps(evidence, ensure_ascii=False)

    return Tool(
        name="investigate_cmdi",
        description=(
            "Inspect the current Wazuh Command Injection alert. "
            "Extract command, target and source IP; identify selected "
            "injection indicators and report evidence limitations. "
            "This tool does not prove command execution or decide TP/FP. "
            "Use for CMDI alerts before forming a verdict."
        ),
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        handler=handler,
    )
