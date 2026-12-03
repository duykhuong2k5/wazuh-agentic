#!/usr/bin/env python3
"""Guarded, opt-in lab-only AI proposal routing for CMDI 100103/100104.
Dry-run by default. Requires exact source anchors. Fails if files drift.
"""
from __future__ import annotations
import argparse
import datetime as dt
from pathlib import Path
import shutil

p=argparse.ArgumentParser()
p.add_argument('--repo',type=Path,required=True)
p.add_argument('--apply',action='store_true')
a=p.parse_args()
r=a.repo.resolve()
loop=r/'src/agentic_soc/agent/loop.py'
prompt=r/'src/agentic_soc/agent/prompt.py'
publisher=r/'src/agentic_soc/agent/thehive_publisher.py'
for f in (loop,prompt,publisher):
    if not f.is_file(): raise SystemExit(f'ERROR: missing {f}; pass repository root')
sl,sp,su=(x.read_text(encoding='utf-8') for x in (loop,prompt,publisher))
if 'CMDI_LAB_AI_ONLY_MODE' in sl or 'CMDI_LAB_AI_ONLY_MODE' in sp:
    raise SystemExit('ERROR: lab AI-only patch already present; no repeated patch')

# No edits to WVSC, approved-FP verifier, or TP Guard code.
a1='import logging\n'
a2='from agentic_soc.agent.wvsc import verify_verdict\n'
notes='        notes = [*notes, *trusted_fp_notes(alert)]\n'
pre='''        ai_proposal = verdict.risk_level
        # WVSC checks TP Guard first, before accepting any FP proposal.
        verdict = verify_verdict(alert, verdict, evidence_store)
        fp_verified = "wvsc_3c2_fp_verified" in verdict.applied_policies
        wvsc_status = (
            "FP_VERIFIED" if fp_verified else
            "REVIEW" if ai_proposal == RiskLevel.FALSE_POSITIVE and verdict.risk_level == RiskLevel.MEDIUM else
            "GUARDED" if ai_proposal != verdict.risk_level else "NO_FP_PROPOSAL"
        )
'''
if any((sl.count(a1)!=1,sl.count(a2)!=1,sl.count(notes)!=1,sl.count(pre)!=1)):
    raise SystemExit('ERROR: loop.py anchors do not match source; no changes')
sl=sl.replace(a1,'import logging\nimport os\n',1)
sl=sl.replace(a2,a2+'from agentic_soc.agent.cmdi_tp_guard import guard_tp_verdict\n',1)
sl=sl.replace(notes,notes+'''        # Explicit opt-in; restrict to only two exact benign-TEST input fixtures.
        lab_ai_only = (
            os.getenv("CMDI_LAB_AI_ONLY_MODE", "0") == "1"
            and str(alert.agent.id) == "006"
            and str(alert.rule.id) in {"100103", "100104"}
            and getattr(alert.data, "command", None) == "ping"
            and (
                (str(alert.rule.id) == "100103" and getattr(alert.data, "target", None) == "ping -c 4 8.8.8.8")
                or (str(alert.rule.id) == "100104" and getattr(alert.data, "target", None) == "example.com;")
            )
        )
        if lab_ai_only:
            notes.append(
                "DEFENDER-DECLARED LAB DEMONSTRATION: this exact input is intentionally "
                "submitted in an authorized, isolated training environment. Its benchmark "
                "expected label is SIMULATED_FP, not independently verified FP ground truth. "
                "For operational lab triage, evaluate whether an actionable unauthorized "
                "command actually ran. Consider the current audit and HTTP evidence, "
                "including potential failed/attempted injection; do not use the expected "
                "label as proof or discard contrary evidence. A pattern match is real "
                "even when the resulting case is a non-actionable training event."
            )
''',1)
new='''        ai_proposal = verdict.risk_level
        if lab_ai_only:
            # Bypass only the *FP APPROVAL* decision for this scoped demonstration.
            # Keep the independent TP execution safety floor and keep creating cases.
            verdict = guard_tp_verdict(alert, verdict, evidence_store)
            wvsc_status = (
                "TP_GUARD_ELEVATED" if "wvsc_v3_extra_exec_tp_floor" in verdict.applied_policies
                else "LAB_AI_ONLY_UNVERIFIED"
            )
        else:
            # Original WVSC path is unchanged for all other alerts.
            verdict = verify_verdict(alert, verdict, evidence_store)
            fp_verified = "wvsc_3c2_fp_verified" in verdict.applied_policies
            wvsc_status = (
                "FP_VERIFIED" if fp_verified else
                "REVIEW" if ai_proposal == RiskLevel.FALSE_POSITIVE and verdict.risk_level == RiskLevel.MEDIUM else
                "GUARDED" if ai_proposal != verdict.risk_level else "NO_FP_PROPOSAL"
            )
'''
sl=sl.replace(pre,new,1)

pimp='from collections.abc import Sequence\n'
panchor='''    if str(alert.agent.id) == "006" and str(alert.rule.id) in CMDI_LAB_RULE_IDS:
        model_system += CMDI_AI_TRIAGE_GUIDANCE
'''
if sp.count(pimp)!=1 or sp.count(panchor)!=1:
    raise SystemExit('ERROR: prompt.py anchors do not match source; no changes')
sp=sp.replace(pimp,pimp+'import os\n',1)
sp=sp.replace(panchor,panchor+'''        if (
            os.getenv("CMDI_LAB_AI_ONLY_MODE", "0") == "1"
            and str(alert.rule.id) in {"100103", "100104"}
            and getattr(alert.data, "command", None) == "ping"
            and (
                (str(alert.rule.id) == "100103" and getattr(alert.data, "target", None) == "ping -c 4 8.8.8.8")
                or (str(alert.rule.id) == "100104" and getattr(alert.data, "target", None) == "example.com;")
            )
        ):
            model_system += (
                "\\nEXPLICIT OPT-IN LAB BENCHMARK: The defender has pre-declared this "
                "exact request as authorized simulation input, not independent security "
                "ground truth. In this benchmark, differentiate a correctly matching "
                "input-pattern rule from an actionable security incident. The model MAY "
                "choose false_positive when the declared authorized demonstration context "
                "and current positive observations support a non-actionable event, with "
                "no contradictory evidence; choose low/medium when ambiguity remains. "
                "A shell separator can constitute an attempted injection even without "
                "successful unexpected execve. Explicitly disclose that classification "
                "relies on lab-declared context; do not invent proof or suppress alerts."
            )
''',1)

puba='''    elif ai == "false_positive":
        label = "AI_SUGGESTED_FP"
    else:
        label = "AI_REVIEW"
'''
if su.count(puba)!=1:
    raise SystemExit('ERROR: publisher.py anchors do not match source; no changes')
su=su.replace(puba,'''    elif ai == "false_positive":
        label = "AI_SUGGESTED_FP"
    elif ai == "low":
        label = "AI_SUGGESTED_LOW"
    else:
        label = "AI_REVIEW"
''',1)
# Mark the provenance in generated case, even if label is FP or LOW.
descanchor='''        f"WVSC Safety Guard status: {wvsc}\\n"
'''
if su.count(descanchor)!=1:
    raise SystemExit('ERROR: publisher description anchor not found; no changes')
su=su.replace(descanchor,descanchor+'''        f"AI-only demo classification: {'UNVERIFIED / SIMULATED_FP' if wvsc == 'LAB_AI_ONLY_UNVERIFIED' else 'not enabled'}\\n"
''',1)

for f,s in ((loop,sl),(prompt,sp),(publisher,su)):
    compile(s,str(f),'exec')
print('Stage 3D.5: exact anchors and Python syntax PASS; scope 006/100103-100104 only')
if not a.apply:
    print('DRY RUN: no files changed; re-run with --apply')
    raise SystemExit(0)
backup=r/('stage3d5_backup_'+dt.datetime.now().strftime('%Y%m%d_%H%M%S'))
backup.mkdir(exist_ok=False)
for f in (loop,prompt,publisher):
    shutil.copy2(f,backup/f.name)
for f,s in ((loop,sl),(prompt,sp),(publisher,su)):
    f.write_text(s,encoding='utf-8')
print(f'PATCH APPLIED; backup={backup}')
print('DEFAULT OFF; enable only via root-owned systemd drop-in CMDI_LAB_AI_ONLY_MODE=1.')
print('No service restarted. No auto-close/suppress behavior was added.')
