"""FastAPI ingestion service.

The endpoint authenticates, validates, enqueues, and returns 202 in
milliseconds. A background worker runs the full analysis pipeline (environment
facts -> bounded agent -> policy floors), offloaded to a thread so the event
loop stays free, then writes the verdict to a log that Wazuh ingests.

Verdicts become Wazuh alerts, and high ones are level 12+, above the level-9
integration threshold. So alerts tagged agentic_soc are ignored here as well as
in the Wazuh hook: two independent guards against a feedback loop.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import json
import os
import secrets
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from agentic_soc.agent.cmdi_tools import make_investigate_cmdi_tool
from agentic_soc.agent.text_search_tools import make_inspect_text_search_tool
from agentic_soc.agent.audit_mcp_tools import make_query_audit_events_tool
from agentic_soc.agent.anthropic_client import AnthropicLLM
from agentic_soc.agent.deepseek_client import DeepSeekLLM
from agentic_soc.agent.llm import LLMClient
from agentic_soc.agent.loop import analyze_alert
from agentic_soc.agent.prompt import PROMPT_VERSION
from agentic_soc.agent.tools import Tool
from agentic_soc.agent.exfil_mcp_tools import (
    make_query_sysmon_tool,
    make_run_sigcheck_tool,
)
from agentic_soc.agent.wazuh_tools import make_search_alerts_tool
from agentic_soc.agent.thehive_history_tools import make_search_reviewed_cmdi_cases_tool
from agentic_soc.auth import verify
from agentic_soc.clients.indexer import IndexerClient
from agentic_soc.config import Settings, get_settings
from agentic_soc.context import EnvironmentContext, load_context
from agentic_soc.logging_config import configure_logging
from agentic_soc.models import Alert
from agentic_soc.writeback import VerdictLog
from agentic_soc.agent.thehive_publisher import TheHivePublisher
from agentic_soc.agent.generic_evidence_tools import make_lookup_correlated_evidence_tool

logger = logging.getLogger(__name__)

OWN_ALERT_GROUP = "agentic_soc"


async def _thehive_sender(publisher: TheHivePublisher) -> None:
    """Retry pending jobs without affecting HTTP ingestion or AI analysis."""
    while True:
        try:
            await asyncio.to_thread(publisher.send_pending)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("THEHIVE_PUBLISHER_LOOP_FAILED")
        await asyncio.sleep(20)

def _build_default_tools(settings: Settings) -> dict[str, Tool]:
    tools: dict[str, Tool] = {
        "investigate_cmdi": make_investigate_cmdi_tool(),
        "inspect_text_search": make_inspect_text_search_tool(),
        "query_audit_events": make_query_audit_events_tool(),
        "query_sysmon": make_query_sysmon_tool(),
        "run_sigcheck": make_run_sigcheck_tool(),
    }

    tools["lookup_correlated_evidence"] = make_lookup_correlated_evidence_tool()

    if settings.indexer_url:
        indexer = IndexerClient(
            base_url=settings.indexer_url,
            user=settings.indexer_user,
            password=settings.indexer_password,
            verify_tls=settings.indexer_verify_tls,
        )
        tools["search_alerts"] = make_search_alerts_tool(indexer)

    # Stage 3D.3: allow the LLM to query analyst-reviewed historical cases.
    # A read-only tool; no API key is exposed to DeepSeek.
    thehive_url = os.environ.get("THEHIVE_URL", "").strip()
    thehive_key_file = os.environ.get("THEHIVE_API_KEY_FILE", "").strip()
    if thehive_url and thehive_key_file:
        tools["search_reviewed_cmdi_cases"] = make_search_reviewed_cmdi_cases_tool(
            base_url=thehive_url,
            api_key_file=thehive_key_file,
            organisation=os.environ.get("THEHIVE_ORGANISATION", "SOC"),
        )
        logger.info("THEHIVE_HISTORY_TOOL_REGISTERED")

    return tools


def _load_default_context(settings: Settings) -> EnvironmentContext | None:
    path = Path(settings.context_path)
    if not settings.context_path or not path.is_file():
        logger.warning("no environment context at %r; running without it", settings.context_path)
        return None
    context = load_context(path)
    logger.info("loaded environment context from %s (%d policies)", path, len(context.policies))
    return context


def _build_verdict_log(settings: Settings) -> VerdictLog | None:
    if not settings.verdict_log_path:
        logger.warning("verdict writeback disabled (no verdict_log_path)")
        return None
    path = Path(settings.verdict_log_path)
    logger.info("writing verdicts to %s", path)
    return VerdictLog(path, prompt_version=PROMPT_VERSION, model=settings.model)


async def _worker(
    queue: asyncio.Queue[Alert],
    llm: LLMClient,
    tools: dict[str, Tool],
    context: EnvironmentContext | None,
    verdict_log: VerdictLog | None,
    thehive_publisher: TheHivePublisher | None = None,
) -> None:
    while True:
        alert = await queue.get()
        try:
            verdict = await asyncio.to_thread(analyze_alert, alert, llm, tools, context)
            logger.info(
                "verdict rule=%s risk=%s confidence=%.2f policies=%s summary=%s",
                alert.rule.id,
                verdict.risk_level.value,
                verdict.confidence,
                ",".join(verdict.applied_policies) or "-",
                verdict.summary,
            )
            if verdict_log is not None:
                verdict_log.write(alert, verdict)
            if thehive_publisher is not None:
                try:
                    await asyncio.to_thread(thehive_publisher.stage, alert, verdict)
                except Exception:
                    # Verdict stays in Wazuh; a failed outbox write is always logged.
                    logger.exception("THEHIVE_STAGE_FAILED alert_id=%s", alert.id)
        except Exception:
            logger.exception("agent failed for rule=%s", alert.rule.id)
        finally:
            queue.task_done()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    settings: Settings = app.state.settings
    llm: LLMClient | None = app.state.llm
    if llm is None:
        if settings.provider == "deepseek":
            llm = DeepSeekLLM(
                api_key=settings.anthropic_api_key,
                model=settings.model,
                max_tokens=settings.max_tokens,
            )
        else:
            llm = AnthropicLLM(
                api_key=settings.anthropic_api_key,
                model=settings.model,
                max_tokens=settings.max_tokens,
            )
    tools: dict[str, Tool] | None = app.state.tools
    if tools is None:
        tools = _build_default_tools(settings)
    context: EnvironmentContext | None = app.state.context
    if context is None:
        context = _load_default_context(settings)
    verdict_log = _build_verdict_log(settings)
    try:
        thehive_publisher = TheHivePublisher.from_environment()
        if thehive_publisher is not None:
            logger.info("THEHIVE_PUBLISHER_ENABLED")
    except Exception:
        logger.exception("THEHIVE_INIT_FAILED; processing Wazuh alerts without publisher")
        thehive_publisher = None
    queue: asyncio.Queue[Alert] = asyncio.Queue()
    app.state.queue = queue
    task = asyncio.create_task(_worker(queue, llm, tools, context, verdict_log, thehive_publisher))
    sender_task = (asyncio.create_task(_thehive_sender(thehive_publisher))
                   if thehive_publisher is not None else None)
    try:
        yield
    finally:
        task.cancel()
        if sender_task is not None:
            sender_task.cancel()
        await asyncio.gather(*(t for t in (task, sender_task) if t is not None),
                             return_exceptions=True)


def create_app(
    settings: Settings | None = None,
    llm: LLMClient | None = None,
    tools: dict[str, Tool] | None = None,
    context: EnvironmentContext | None = None,
) -> FastAPI:
    configure_logging()
    settings = settings or get_settings()
    app = FastAPI(title="Agentic SOC Analyst", lifespan=lifespan)
    app.state.settings = settings
    app.state.llm = llm
    app.state.tools = tools
    app.state.context = context

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/alerts", status_code=202)
    async def ingest(request: Request, x_signature: str = Header(default="")) -> dict[str, str]:
        body = await request.body()
        if not verify(body, settings.hmac_secret, x_signature):
            raise HTTPException(status_code=401, detail="invalid signature")
        try:
            alert = Alert.model_validate_json(body)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="invalid alert") from exc
        # Feedback-loop guard: never analyse our own verdict alerts.
        if OWN_ALERT_GROUP in alert.rule.groups:
            return {"status": "ignored"}
        if alert.rule.level < settings.min_rule_level:
            return {"status": "skipped"}
        await request.app.state.queue.put(alert)
        return {"status": "accepted"}
    @app.post("/v1/shuffle/alerts", status_code=202)
    async def ingest_shuffle(
        request: Request,
        x_shuffle_token: str = Header(default=""),
    ) -> dict[str, str]:

        expected = settings.shuffle_token

        if not expected or not secrets.compare_digest(
            x_shuffle_token, expected
        ):
            raise HTTPException(
                status_code=401,
                detail="unauthorized",
            )

        raw_body = await request.body()

        if len(raw_body) > 1024 * 1024:
            raise HTTPException(
                status_code=413,
                detail="alert too large",
            )

        try:
            payload = json.loads(raw_body)

            if not isinstance(payload, dict):
                raise ValueError("expected JSON object")

            # Shuffle may send its complete execution argument.
            raw_alert = payload.get("all_fields", payload)

            if not isinstance(raw_alert, dict):
                raise ValueError("invalid alert envelope")

            raw_alert = raw_alert.copy()

            # The Wazuh webhook provides full_log as an object,
            # but the Agent model requires a string.
            if isinstance(raw_alert.get("full_log"), (dict, list)):
                raw_alert["full_log"] = json.dumps(
                    raw_alert["full_log"],
                    ensure_ascii=False,
                )

            alert = Alert.model_validate(raw_alert)

        except (ValueError, TypeError):
            raise HTTPException(
                status_code=422,
                detail="invalid alert",
            )

        if OWN_ALERT_GROUP in alert.rule.groups:
            return {"status": "ignored"}

        if alert.rule.level < settings.min_rule_level:
            return {"status": "skipped"}

        await request.app.state.queue.put(alert)

        logger.info(
            "shuffle alert accepted id=%s rule=%s agent=%s",
            alert.id,
            alert.rule.id,
            alert.agent.id,
        )

        return {"status": "accepted"}
    return app
    

app = create_app()
