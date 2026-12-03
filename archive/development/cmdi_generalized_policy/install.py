#!/usr/bin/env python3
"""Safe opt-in CMDI generalized policy installer for the Stage 3D/3D.5 repo.

Dry run by default. Exact anchor checks; fail closed on unfamiliar source.
Backups are created BEFORE applying changes. No service restarts or .env edits.
"""
from __future__ import annotations
import argparse
import datetime as dt
from pathlib import Path
import shutil
import sys

parser = argparse.ArgumentParser()
parser.add_argument('--repo', type=Path, required=True)
parser.add_argument('--apply', action='store_true')
args = parser.parse_args()
repo = args.repo.resolve()
base = repo / 'src/agentic_soc'
files = {
    'loop': base / 'agent/loop.py',
    'verdict': base / 'models/verdict.py',
    'publisher': base / 'agent/thehive_publisher.py',
    'policy': base / 'agent/cmdi_general_policy.py',
}
for key in ('loop', 'verdict', 'publisher'):
    if not files[key].is_file():
        raise SystemExit(f'ERROR: missing {files[key]} (pass repository root)')
if files['policy'].exists():
    raise SystemExit('ERROR: cmdi_general_policy.py exists; refusing duplicate patch')

s = {name: path.read_text(encoding='utf-8') for name, path in files.items() if name != 'policy'}

def one(name: str, old: str, new: str) -> None:
    count = s[name].count(old)
    if count != 1:
        raise SystemExit(f'ERROR: {name} anchor count={count} (expected 1); no changes made')
    s[name] = s[name].replace(old, new, 1)

one('loop',
    'from agentic_soc.agent.wvsc import verify_verdict\n',
    'from agentic_soc.agent.wvsc import verify_verdict\n'
    'from agentic_soc.agent.cmdi_general_policy import apply_cmdi_policy\n')

old_end = '''    if context is None:
        return verdict
    return context.apply_policies(alert, verdict)
'''
new_end = '''    if context is not None:
        verdict = context.apply_policies(alert, verdict)
    # Independent operational routing after existing WVSC and risk floors.
    # Opt-in, and only for the audited Kali CMDI application/rules.
    if is_lab_cmdi and __import__("os").getenv("CMDI_GENERAL_POLICY_MODE", "0") == "1":
        verdict = apply_cmdi_policy(alert, verdict, evidence_store)
    return verdict
'''
one('loop', old_end, new_end)

old_field = '    applied_policies: list[str] = Field(default_factory=list)\n'
new_field = old_field + '''    # Independent operational routing: these are NOT LLM-generated fields.
    operational_severity: int | None = Field(default=None, ge=1, le=4)
    safety_decision: str | None = None
    cmdi_evidence_status: str | None = None
    cmdi_indicators: list[str] = Field(default_factory=list)
'''
one('verdict', old_field, new_field)

old_severity = '    severity = 4 if final == "critical" else 3 if final == "high" else 2\n'
new_severity = '''    # Prefer code-derived operational priority, never a hardcoded payload value.
    evaluated = getattr(verdict, "operational_severity", None)
    severity = evaluated if type(evaluated) is int and 1 <= evaluated <= 4 else (
        4 if final == "critical" else 3 if final == "high" else 2
    )
'''
one('publisher', old_severity, new_severity)
old_tags = '    tags = ["ai-triage", "cmdi", label, f"rule-{rule_id}"]\n'
new_tags = old_tags + '''    safety = str(getattr(verdict, "safety_decision", "") or "")
    if safety:
        tags.append("SAFETY_" + safety)
        if ai == "false_positive" and safety != "FP_VERIFIED":
            tags.append("FP_NOT_VERIFIED")
'''
one('publisher', old_tags, new_tags)
old_desc = '        f"WVSC Safety Guard status: {wvsc}\\n"\n'
new_desc = old_desc + '''        f"CMDI safety decision: {getattr(verdict, 'safety_decision', None) or 'NOT_EVALUATED'}\\n"
        f"CMDI evidence status: {getattr(verdict, 'cmdi_evidence_status', None) or 'NOT_EVALUATED'}\\n"
        f"Operational TheHive severity: {severity}\\n"
        f"CMDI input indicators: {getattr(verdict, 'cmdi_indicators', [])}\\n"
'''
one('publisher', old_desc, new_desc)

payload = (Path(__file__).parent / 'cmdi_general_policy.py').read_text(encoding='utf-8')
for name, source in (*s.items(), ('policy', payload)):
    compile(source, str(files[name]), 'exec')
print('CHECK PASS: expected anchors found and all 4 modules compile')
print('Scope: agent 006, rules 100101-100104; generic input syntax, no payload equality')
print('DEFAULT OFF: CMDI_GENERAL_POLICY_MODE=1 required')
if not args.apply:
    print('DRY RUN ONLY: no file changed; use --apply to install')
    sys.exit(0)
backup = repo / ('cmdi_general_policy_backup_' + dt.datetime.now().strftime('%Y%m%d_%H%M%S'))
backup.mkdir(exist_ok=False)
for key in ('loop', 'verdict', 'publisher'):
    shutil.copy2(files[key], backup / files[key].name)
try:
    for name, source in (*s.items(), ('policy', payload)):
        files[name].write_text(source, encoding='utf-8')
except Exception:
    for key in ('loop','verdict','publisher'):
        shutil.copy2(backup / files[key].name, files[key])
    files['policy'].unlink(missing_ok=True)
    raise
print('INSTALLED. Backups at:', backup)
print('No service restarted; no environment or secrets touched')
