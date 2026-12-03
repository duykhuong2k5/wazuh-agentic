#!/usr/bin/env python3
"""Stage 3D.8 safe calibration installer; dry-run by default, fail-closed.

Purpose: provide bounded operator context to DeepSeek, preserve WVSC/TP floors,
fix publisher to present AI FP proposal independently from a guarded status.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path
import shutil

parser = argparse.ArgumentParser()
parser.add_argument('--repo', type=Path, required=True)
parser.add_argument('--apply', action='store_true')
args = parser.parse_args()
root = args.repo.resolve()
base = root / 'src/agentic_soc'
paths = {
    'loop': base / 'agent/loop.py',
    'prompt': base / 'agent/prompt.py',
    'publisher': base / 'agent/thehive_publisher.py',
    'context': base / 'agent/cmdi_lab_session_context.py',
}
for name in ('loop', 'prompt', 'publisher'):
    if not paths[name].is_file():
        raise SystemExit(f'BLOCKED: missing source {paths[name]}')
if paths['context'].exists():
    raise SystemExit('BLOCKED: new context module already exists; inspect before reapplying')
s = {k: paths[k].read_text('utf-8') for k in ('loop', 'prompt', 'publisher')}


def one(name: str, before: str, after: str) -> None:
    count = s[name].count(before)
    if count != 1:
        raise SystemExit(f'BLOCKED: {name} anchor matches {count}, expected 1. No changes made.')
    s[name] = s[name].replace(before, after, 1)


# No effect on any rule outside 006/100103,100104. No model-output override.
one('loop',
    'from agentic_soc.agent.wvsc import verify_verdict\n',
    'from agentic_soc.agent.wvsc import verify_verdict\n'
    'from agentic_soc.agent.cmdi_lab_session_context import session_notes\n')
one('loop',
    '    notes = context.notes_for(alert) if context is not None else []\n',
    '    notes = context.notes_for(alert) if context is not None else []\n'
    '    # Read-only defender session data. No session -> no extra model context.\n'
    '    notes = [*notes, *session_notes(alert)]\n')

# Clarify valid detection vs false security incident at an AI PROPOSAL level.
one('prompt',
    '        model_system += CMDI_AI_TRIAGE_GUIDANCE\n',
    '        model_system += CMDI_AI_TRIAGE_GUIDANCE\n'
    '        if str(alert.rule.id) in {"100103", "100104"}:\n'
    '            model_system += (\n'
    '                "\\nAI proposal calibration for a training environment: "\n'
    '                "An accurately matched regex is not necessarily an "\n'
    '                "actionable unauthorized incident. If there is a VERIFIED "\n'
    '                "defender-side LAB OPERATOR DECLARATION in trusted context "\n'
    '                "and the live HTTP/audit evidence fits it without conflict, "\n'
    '                "you MAY propose false_positive at the SOC incident "\n'
    '                "triage level. Do not infer authorization from the input, "\n'
    '                "Docker gateway IP, old TheHive cases, missing logs, "\n'
    '                "or the rule ID alone. A semicolon may be an attempted "\n'
    '                "injection even with no extra exec; an ATTEMPT detector "\n'
    '                "may therefore be TP. When uncertain, choose medium "\n'
    '                "and request review. Never claim FP_VERIFIED.\\n"\n'
    '            )\n')

# A 'guarded' operational verdict must not erase the model's recorded FP
# proposal on the card; separate safety tag remains visible. High/critical
# still overrides an FP proposal (confirmed TP cannot be disguised).
branch = '''    elif wvsc == "GUARDED":
        label = "AI_REVIEW"
    elif ai == "false_positive":
        label = "AI_SUGGESTED_FP"
'''
revised = '''    elif ai == "false_positive":
        label = "AI_SUGGESTED_FP"
    elif wvsc == "GUARDED":
        label = "AI_REVIEW"
'''
one('publisher', branch, revised)

payload = (Path(__file__).parent / 'cmdi_lab_session_context.py').read_text('utf-8')
for key, source in (*s.items(), ('context', payload)):
    compile(source, str(paths[key]), 'exec')
print('CHECK PASS: exact source anchors and four module syntax checks')
print('Scope: 006 / 100103,100104; no fixed payload matching, no automatic FP conversion.')
if not args.apply:
    print('DRY RUN ONLY: nothing modified')
    raise SystemExit(0)
backup = root / ('cmdi_fp01_fp02_stage3d8_backup_' + datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S'))
backup.mkdir(mode=0o700)
for key in ('loop', 'prompt', 'publisher'):
    dst = backup / f'{key}.py'
    shutil.copy2(paths[key], dst)
try:
    for key, source in (*s.items(), ('context', payload)):
        paths[key].write_text(source, encoding='utf-8')
except Exception:
    for key in ('loop', 'prompt', 'publisher'):
        shutil.copy2(backup / f'{key}.py', paths[key])
    paths['context'].unlink(missing_ok=True)
    raise
print('APPLIED; backup:', backup)
print('Service was NOT restarted, .env/systemd unchanged, and no verdict was forged.')
