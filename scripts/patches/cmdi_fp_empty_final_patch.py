#!/usr/bin/env python3
"""Scoped, reversible fix for empty final LLM responses in Kali CMDI FP-01/FP-02.

Changes only:
  src/agentic_soc/agent/loop.py
  src/agentic_soc/agent/deepseek_client.py

Does NOT change the shared Anthropic adapter, the metering wrapper, WVSC,
MCP, detection rules, TP-01/TP-02, or Windows EXFIL. Does not restart services.

Run from ~/wazuh-agentic-soc:
  python3 cmdi_fp_empty_final_patch.py --check
  python3 cmdi_fp_empty_final_patch.py --apply
  python3 cmdi_fp_empty_final_patch.py --restore BACKUP_DIR
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import difflib
import json
from pathlib import Path
import shutil


def replace_one(text: str, before: str, after: str, label: str) -> str:
    n = text.count(before)
    if n != 1:
        raise RuntimeError(f'{label}: expected one exact anchor, found {n}; NO FILES CHANGED')
    return text.replace(before, after, 1)


def patch_loop(text: str) -> str:
    # This replaces ONLY the no-tool-call branch. All ordinary model replies
    # continue through _parse_verdict with exactly the original behavior.
    old = '''        if not response.tool_calls:
            return _parse_verdict(response.text)
'''
    new = '''        if not response.tool_calls:
            # Only these two known Kali CMDI FP-candidate rules may recover an
            # empty final response. Other cases take their original path.
            is_kali_fp_candidate = (
                str(alert.agent.id) == "006"
                and str(alert.rule.id) in {"100103", "100104"}
            )
            if not is_kali_fp_candidate or (response.text and response.text.strip()):
                return _parse_verdict(response.text)

            # An empty LLM answer is NOT a false positive. Attempt at most
            # one additional, tool-free final answer while budget remains.
            remaining = budget.max_seconds - (time.monotonic() - started)
            if remaining < 10.0:
                logger.warning(
                    "CMDI_FP_EMPTY_FINAL_SKIP alert_id=%s remaining=%.1fs",
                    alert.id, remaining,
                )
                return _degraded_verdict("Model returned no final answer; insufficient retry budget.")

            logger.warning(
                "CMDI_FP_EMPTY_FINAL_RETRY alert_id=%s rule=%s remaining=%.1fs",
                alert.id, alert.rule.id, remaining,
            )
            messages.append(Message(
                role="user",
                content=(
                    "Finish this investigation now using ONLY the evidence already "
                    "provided. Do not call tools. Return ONLY the required JSON verdict. "
                    "Never infer false_positive solely from missing audit evidence; "
                    "when the evidence is insufficient, choose medium and request "
                    "analyst review. Do not invent evidence or approval."
                ),
            ))
            try:
                # DeepSeek's optional final-only call disables thinking, so
                # the small output budget can be used to produce verdict JSON.
                # FakeLLM/other wrappers without this extension use the same
                # provider-agnostic interface with an empty tools list.
                final_only = getattr(llm, "complete_final", None)
                if callable(final_only):
                    recovered = final_only(messages)
                else:
                    recovered = llm.complete(messages, [])
            except Exception:
                logger.exception("CMDI_FP_FINAL_RETRY_FAILED alert_id=%s", alert.id)
                return _degraded_verdict("Scoped final response recovery failed.")

            if time.monotonic() - started > budget.max_seconds:
                return _degraded_verdict("Wall-clock budget exhausted during final recovery.")
            if recovered.tool_calls or not recovered.text or not recovered.text.strip():
                return _degraded_verdict("Model returned no final answer after one scoped retry.")
            logger.info("CMDI_FP_FINAL_RETRY_RETURNED alert_id=%s", alert.id)
            return _parse_verdict(recovered.text)
'''
    return replace_one(text, old, new, 'run_agent no-tool-call branch')


def patch_deepseek(text: str) -> str:
    text = replace_one(
        text,
        'from collections.abc import Sequence\n',
        'from collections.abc import Sequence\nimport logging\n',
        'DeepSeek logging import',
    )
    text = replace_one(
        text,
        'DEEPSEEK_BASE_URL = "https://api.deepseek.com/anthropic"\n',
        'DEEPSEEK_BASE_URL = "https://api.deepseek.com/anthropic"\nlogger = logging.getLogger(__name__)\n',
        'DeepSeek logger',
    )
    text = replace_one(
        text,
        '        return _from_anthropic(response)\n',
        '''        mapped = _from_anthropic(response)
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
''',
        'DeepSeek response instrumentation and final-only call',
    )
    return text

TARGETS = {
    'loop': ('src/agentic_soc/agent/loop.py', patch_loop),
    'deepseek': ('src/agentic_soc/agent/deepseek_client.py', patch_deepseek),
}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    options = parser.add_mutually_exclusive_group(required=True)
    options.add_argument('--check', action='store_true')
    options.add_argument('--apply', action='store_true')
    options.add_argument('--restore', metavar='BACKUP_DIR')
    args = parser.parse_args()
    base = Path.cwd().resolve()

    if args.restore:
        backup = Path(args.restore).expanduser().resolve()
        saved = json.loads((backup / 'manifest.json').read_text())
        for name, filepath in saved.items():
            if name not in TARGETS or not (backup / f'{name}.py').is_file() or not Path(filepath).is_file():
                raise RuntimeError(f'Cannot restore {name} from backup; nothing restored')
        for name, filepath in saved.items():
            shutil.copy2(backup / f'{name}.py', Path(filepath))
            print('Restored:', filepath)
        print('Restart the service manually only after verification.')
        return

    updated = {}
    for name, (rel, fn) in TARGETS.items():
        path = base / rel
        if not path.is_file():
            raise RuntimeError(f'Missing {path}')
        old = path.read_text(encoding='utf-8')
        new = fn(old)
        ast.parse(new, filename=str(path))
        updated[name] = (path, old, new)
        changes = list(difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm=''))
        added = sum(1 for s in changes if s.startswith('+') and not s.startswith('+++'))
        removed = sum(1 for s in changes if s.startswith('-') and not s.startswith('---'))
        print(f'CHECK {name}: {added} lines added, {removed} removed; syntax valid')

    if args.check:
        print('DRY RUN OK; no files changed.')
        return

    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backup = Path.home() / 'cmdi_wvsc_backups' / f'fp_empty_final_{stamp}'
    backup.mkdir(parents=True, mode=0o700, exist_ok=False)
    manifest = {}
    for name, (path, old, _) in updated.items():
        manifest[name] = str(path)
        shutil.copy2(path, backup / f'{name}.py')
    (backup / 'manifest.json').write_text(json.dumps(manifest, indent=2))

    changed = []
    try:
        for name, (path, _, new) in updated.items():
            path.write_text(new, encoding='utf-8')
            changed.append(name)
        for name, (path, _, _) in updated.items():
            ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
    except BaseException:
        for name in changed:
            shutil.copy2(backup / f'{name}.py', updated[name][0])
        raise
    print('PATCH APPLIED; backup:', backup)
    print('No service restarted. Run the offline regression before restarting.')


if __name__ == '__main__':
    main()
