#!/usr/bin/env python3
"""Measure SOC FP reduction and TP retention on independently labeled CMDI alerts.

Input labels are ground truth determined independently of AI and WVSC.
Wazuh baseline is the same labeled set, all delivered (no suppression).
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path

p=argparse.ArgumentParser()
p.add_argument('--verdicts', required=True, help='Agent verdict JSONL, one object per line')
p.add_argument('--labels', required=True, help='JSON mapping alert IDs to FP/TP')
a=p.parse_args()
labels=json.loads(Path(a.labels).read_text(encoding='utf-8'))
if not isinstance(labels,dict) or not labels or any(v not in ('FP','TP') for v in labels.values()):
    p.error('labels must be a non-empty JSON object with values FP or TP')
latest={}
for linenum, raw in enumerate(Path(a.verdicts).read_text(encoding='utf-8').splitlines(),1):
    if not raw.strip():
        continue
    try:
        record=json.loads(raw)
        item=record.get('agentic_soc',record)
        src=item.get('source_alert',{})
        aid=str(src.get('id',''))
    except (ValueError,TypeError,AttributeError):
        print(f'WARNING unreadable verdict line {linenum}; not counted')
        continue
    if aid in labels and str(src.get('rule_id')) in {'100101','100102','100103','100104'} and str(src.get('agent_id'))=='006':
        latest[aid]=item
missing=set(labels)-set(latest)
if missing:
    print('WARNING missing verdicts for labeled alerts:', ', '.join(sorted(missing)))
count_fp=count_tp=fp_suppressed=tp_suppressed=review=0
for aid,record in latest.items():
    truth=labels[aid]
    actually_suppressed=(record.get('risk_level')=='false_positive' and
                         record.get('wvsc_status')=='FP_VERIFIED' and
                         'wvsc_3c2_fp_verified' in record.get('applied_policies',[]))
    if truth=='FP':
        count_fp+=1
        fp_suppressed+=bool(actually_suppressed)
    else:
        count_tp+=1
        tp_suppressed+=bool(actually_suppressed)
    if record.get('wvsc_status')=='REVIEW':
        review+=1
print(f'Processed labeled alerts: {len(latest)} (FP={count_fp}, TP={count_tp})')
print(f'Baseline FP sent to SOC: {count_fp}')
print(f'After WVSC FP sent to SOC: {count_fp-fp_suppressed}')
print(f'Correct FP suppressed: {fp_suppressed}')
print(f'TP suppressed by mistake: {tp_suppressed}')
print(f'Review results: {review}')
print('FP reduction: {:.2f}%'.format(100*fp_suppressed/count_fp) if count_fp else 'FP reduction: N/A (no labeled FP)')
print('TP retention: {:.2f}%'.format(100*(count_tp-tp_suppressed)/count_tp) if count_tp else 'TP retention: N/A (no labeled TP)')
if missing:
    print('INCOMPLETE: do not report aggregate success until labeled alerts have verdicts')
