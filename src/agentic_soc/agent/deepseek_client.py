"""DeepSeek adapter: implements the LLMClient interface via DeepSeek's
Anthropic-compatible endpoint.

DeepSeek exposes an Anthropic-format API, so we reuse the same message and
response translation as the Anthropic adapter and only change the base URL and
default model. Isolated so the rest of the service stays provider-agnostic.
"""

from __future__ import annotations

from collections.abc import Sequence
import logging
from typing import Any, cast

import anthropic

from agentic_soc.agent.anthropic_client import _from_anthropic, _to_anthropic
from agentic_soc.agent.llm import LLMResponse, Message, ToolSpec

DEEPSEEK_BASE_URL = "https://api.deepseek.com/anthropic"
logger = logging.getLogger(__name__)


class DeepSeekLLM:
    """LLMClient backed by DeepSeek's Anthropic-compatible Messages API."""

    def __init__(
        self,
        api_key: str,
        model: str = "deepseek-v4-pro",
        max_tokens: int = 2048,
        base_url: str = DEEPSEEK_BASE_URL,
    ) -> None:
        self._client = anthropic.Anthropic(api_key=api_key, base_url=base_url)
        self._model = model
        self._max_tokens = max_tokens

    def complete(self, messages: Sequence[Message], tools: Sequence[ToolSpec]) -> LLMResponse:
        system, conversation = _to_anthropic(messages)
        api_tools = [
            {"name": t.name, "description": t.description, "input_schema": t.input_schema}
            for t in tools
        ]
        if api_tools:
            response = self._client.messages.create(
                model=self._model,
                max_tokens=self._max_tokens,
                system=system,
                messages=cast("list[Any]", conversation),
                tools=cast("list[Any]", api_tools),
            )
        else:
            response = self._client.messages.create(
                model=self._model,
                max_tokens=self._max_tokens,
                system=system,
                messages=cast("list[Any]", conversation),
            )
        mapped = _from_anthropic(response)
        if not mapped.text and not mapped.tool_calls:
            # Metadata only: do NOT log alert bodies, prompts, tokens or keys.
            logger.warning(
                "DEEPSEEK_EMPTY_OUTPUT stop_reason=%s output_tokens=%s block_types=%s",
                getattr(response, "stop_reason", None),
                getattr(getattr(response, "usage", None), "output_tokens", None),
                [getattr(b, "type", type(b).__name__) for b in response.content],
            )
        return mapped

    def complete_final(self, messages: Sequence[Message]) -> LLMResponse:
        """Tool-free, non-thinking finalization; used ONLY by scoped FP recovery.

        Existing complete() (all TP, EXFIL and normal turns) is unchanged.
        """
        system, conversation = _to_anthropic(messages)
        response = self._client.messages.create(
            model=self._model,
            max_tokens=self._max_tokens,
            system=system,
            messages=cast("list[Any]", conversation),
            thinking={"type": "disabled"},
        )
        mapped = _from_anthropic(response)
        logger.info(
            "DEEPSEEK_FINAL_ONLY stop_reason=%s output_tokens=%s has_text=%s",
            getattr(response, "stop_reason", None),
            getattr(getattr(response, "usage", None), "output_tokens", None),
            bool(mapped.text),
        )
        return mapped
