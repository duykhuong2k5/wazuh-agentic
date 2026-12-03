#!/usr/bin/env python3
"""Conservative installer for Stage 3C.2 matching the user's 2026-11-14 source."""
from __future__ import annotations
import argparse
import ast
from pathlib import Path
import shutil
from datetime import datetime

p = argparse.ArgumentParser()
p.add_argument('--repo', default='.')
p.add_argument('--apply', action='store_true', help='actually patch; without it, only checks')
a = p.parse_args()
root = Path(a.repo).resolve()
installer_dir = Path(__file__).parent
wvsc = root / 'src/agentic_soc/agent/wvsc.py'
loop = root / 'src/agentic_soc/agent/loop.py'
verdict = root / 'src/agentic_soc/models/verdict.py'
new_module = root / 'src/agentic_soc/agent/cmdi_fp_verification.py'
files = [wvsc, loop, verdict]
for f in files:
    if not f.is_file():
        raise SystemExit(f'ABORT missing {f}')
original = {f: f.read_text(encoding='utf-8') for f in files}
if new_module.exists() or any('wvsc_3c2_fp_verified' in s for s in original.values()):
    raise SystemExit('ABORT Stage3C2 appears already installed; no overwrite')

def replace_once(src, old, new, label):
    count = src.count(old)
    if count != 1:
        raise SystemExit(f'ABORT {label}: expected one anchor, got {count}; no file changed')
    return src.replace(old, new, 1)

v = original[wvsc]
v = replace_once(v,
    'from agentic_soc.agent.cmdi_tp_guard import guard_tp_verdict\n',
    'from agentic_soc.agent.cmdi_tp_guard import guard_tp_verdict\n'
    'from agentic_soc.agent.cmdi_fp_verification import verify_approved_fp\n', 'wvsc import')
v = replace_once(v,
'''    audit_records = [r for r in evidence_store if isinstance(r, dict) and r.get("tool") == "query_audit_events"]
    event_ids, failure = _validate_records(alert, audit_records)
    if failure is None and _approved(alert, event_ids, analyst_attestation):
        return proposed.model_copy(update={
            "applied_policies": [*proposed.applied_policies, "wvsc_analyst_attested_fp"],
        })
''',
'''    is_lab_cmdi = (
        str(alert.agent.id) == "006"
        and str(alert.rule.id) in {"100101", "100102", "100103", "100104"}
    )
    if is_lab_cmdi:
        verified, failure = verify_approved_fp(alert, evidence_store)
        if verified:
            return proposed.model_copy(update={
                "applied_policies": [*proposed.applied_policies, "wvsc_3c2_fp_verified"],
            })
    else:
        audit_records = [r for r in evidence_store if isinstance(r, dict) and r.get("tool") == "query_audit_events"]
        event_ids, failure = _validate_records(alert, audit_records)
        if failure is None and _approved(alert, event_ids, analyst_attestation):
            return proposed.model_copy(update={
                "applied_policies": [*proposed.applied_policies, "wvsc_analyst_attested_fp"],
            })
''', 'WVSC FP branch')

l = original[loop]
l = replace_once(l,
    'from agentic_soc.agent.wvsc import verify_verdict\n',
    'from agentic_soc.agent.wvsc import verify_verdict\n'
    'from agentic_soc.agent.cmdi_fp_verification import trusted_fp_notes\n', 'loop import')
l = replace_once(l,
'''    evidence_store: list[dict[str, Any]] | None = [] if is_lab_cmdi else None
    if is_lab_cmdi:
        verdict = run_agent(
            alert, llm, tools, budget,
            context_notes=notes, evidence_store=evidence_store,
        )
        # WVSC v1 is an FP guard, not a TP classifier.
        verdict = verify_verdict(alert, verdict, evidence_store)
''',
'''    evidence_store: list[dict[str, Any]] | None = [] if is_lab_cmdi else None
    if is_lab_cmdi:
        notes = [*notes, *trusted_fp_notes(alert)]
        verdict = run_agent(
            alert, llm, tools, budget,
            context_notes=notes, evidence_store=evidence_store,
        )
        ai_proposal = verdict.risk_level
        # WVSC checks TP Guard first, before accepting any FP proposal.
        verdict = verify_verdict(alert, verdict, evidence_store)
        fp_verified = "wvsc_3c2_fp_verified" in verdict.applied_policies
        wvsc_status = (
            "FP_VERIFIED" if fp_verified else
            "REVIEW" if ai_proposal == RiskLevel.FALSE_POSITIVE and verdict.risk_level == RiskLevel.MEDIUM else
            "GUARDED" if ai_proposal != verdict.risk_level else "NO_FP_PROPOSAL"
        )
        verdict = verdict.model_copy(update={
            "ai_proposal": ai_proposal,
            "wvsc_status": wvsc_status,
        })
''', 'loop CMDI analysis')

m = original[verdict]
m = replace_once(m,
    '    applied_policies: list[str] = Field(default_factory=list)\n',
    '    applied_policies: list[str] = Field(default_factory=list)\n'
    '    ai_proposal: RiskLevel | None = None  # Pre-WVSC; not authored by LLM\n'
    '    wvsc_status: str | None = None  # FP_VERIFIED / REVIEW / GUARDED / NO_FP_PROPOSAL\n',
    'Verdict fields')
updates = {wvsc:v, loop:l, verdict:m}
for f, src in updates.items():
    try:
        ast.parse(src, filename=str(f))
    except SyntaxError as e:
        raise SystemExit(f'ABORT patched syntax error in {f}: {e}')
ast.parse((installer_dir/'cmdi_fp_verification.py').read_text(encoding='utf-8'))
print('Verified anchors and syntax for:', *(str(f.relative_to(root)) for f in files), sep='\n  ')
if not a.apply:
    print('DRY RUN only. To patch: python3 install_stage3c2.py --repo . --apply')
    raise SystemExit(0)
backup = root / ('stage3c2_backup_' + datetime.now().strftime('%Y%m%d_%H%M%S'))
backup.mkdir(exist_ok=False)
for f, src in original.items():
    target = backup / f.relative_to(root)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(src, encoding='utf-8')
for f, src in updates.items():
    f.write_text(src, encoding='utf-8')
shutil.copyfile(installer_dir/'cmdi_fp_verification.py', new_module)
print('Patched. Backup at', backup)
print('No service restarted, no approvals created. Default behavior: REVIEW on FP proposals.')
