"""Read-only, evidence-limited FP-03 investigation tool."""
from __future__ import annotations

import json
from typing import Any

from agentic_soc.agent.text_search_policy import inspect_text_search
from agentic_soc.agent.tools import Tool
from agentic_soc.models import Alert


def make_inspect_text_search_tool() -> Tool:
    def handler(_arguments: dict[str, Any], alert: Alert) -> str:
        return json.dumps(inspect_text_search(alert), ensure_ascii=False)
    return Tool(
        name='inspect_text_search',
        description=(
            'For Kali SOC lab text-search rule 100106, inspect the recorded '
            'search text and route. Distinguish text data from shell execution. '
            'Recorded event cannot prove actual runtime behavior or verify FP.'
        ),
        input_schema={'type': 'object', 'properties': {}, 'additionalProperties': False},
        handler=handler,
    )

