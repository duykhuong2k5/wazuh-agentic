"""Patch the supplied agentic_soc/api.py with a durable TheHive outbox sender.

Usage:
    python3 install_stage3d.py --repo .
    python3 install_stage3d.py --repo . --apply
"""
from __future__ import annotations
import argparse
import ast
import shutil
from datetime import datetime, timezone
from pathlib import Path


IMPORT_ANCHOR = 'from agentic_soc.writeback import VerdictLog\n'
IMPORT_ADD = IMPORT_ANCHOR + 'from agentic_soc.agent.thehive_publisher import TheHivePublisher\n'
SENDER_ANCHOR = 'OWN_ALERT_GROUP = "agentic_soc"\n'
SENDER_ADD = '''OWN_ALERT_GROUP = "agentic_soc"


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
'''
WORKER_ANCHOR = '''    verdict_log: VerdictLog | None,
) -> None:
    while True:
'''
WORKER_ADD = '''    verdict_log: VerdictLog | None,
    thehive_publisher: TheHivePublisher | None = None,
) -> None:
    while True:
'''
STAGE_ANCHOR = '''            if verdict_log is not None:
                verdict_log.write(alert, verdict)
        except Exception:
'''
STAGE_ADD = '''            if verdict_log is not None:
                verdict_log.write(alert, verdict)
            if thehive_publisher is not None:
                try:
                    await asyncio.to_thread(thehive_publisher.stage, alert, verdict)
                except Exception:
                    # Verdict stays in Wazuh; a failed outbox write is always logged.
                    logger.exception("THEHIVE_STAGE_FAILED alert_id=%s", alert.id)
        except Exception:
'''
LIFESPAN_ANCHOR = '''    verdict_log = _build_verdict_log(settings)
    queue: asyncio.Queue[Alert] = asyncio.Queue()
    app.state.queue = queue
    task = asyncio.create_task(_worker(queue, llm, tools, context, verdict_log))
    try:
        yield
    finally:
        task.cancel()
'''
LIFESPAN_ADD = '''    verdict_log = _build_verdict_log(settings)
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
'''


def replace_once(body, before, after):
    number = body.count(before)
    if number != 1:
        raise ValueError(f"Expected exactly 1 anchor, found {number}: {before[:90]!r}")
    return body.replace(before, after, 1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repo', default='.')
    parser.add_argument('--apply', action='store_true')
    args = parser.parse_args()
    repo = Path(args.repo).resolve()
    api = repo / 'src/agentic_soc/api.py'
    target = repo / 'src/agentic_soc/agent/thehive_publisher.py'
    publisher_source = Path(__file__).with_name('thehive_publisher.py')
    if not api.is_file() or not publisher_source.is_file():
        raise SystemExit('Missing project api.py or bundled thehive_publisher.py')
    source = api.read_text(encoding='utf-8')
    if 'THEHIVE_PUBLISHER_ENABLED' in source:
        raise SystemExit('Stage 3D already patched; not applying twice')
    for before, after in (
        (IMPORT_ANCHOR, IMPORT_ADD),
        (SENDER_ANCHOR, SENDER_ADD),
        (WORKER_ANCHOR, WORKER_ADD),
        (STAGE_ANCHOR, STAGE_ADD),
        (LIFESPAN_ANCHOR, LIFESPAN_ADD),
    ):
        source = replace_once(source, before, after)
    ast.parse(source, filename=str(api))
    ast.parse(publisher_source.read_text(encoding='utf-8'), filename=str(target))
    print('Stage 3D: API syntax and all 5 patch anchors PASS')
    if not args.apply:
        print('DRY RUN: no files changed. Re-run with --apply.')
        return
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    backup_dir = repo / f'stage3d_backup_{stamp}'
    backup_dir.mkdir()
    shutil.copy2(api, backup_dir / 'api.py')
    if target.exists():
        shutil.copy2(target, backup_dir / 'thehive_publisher.py')
    if not target.parent.is_dir():
        raise SystemExit('Missing agent package folder')
    target.write_text(publisher_source.read_text(encoding='utf-8'), encoding='utf-8')
    api.write_text(source, encoding='utf-8')
    print('PATCH APPLIED; backup:', backup_dir)
    print('No service has been restarted; credentials have not been configured.')


if __name__ == '__main__':
    main()
