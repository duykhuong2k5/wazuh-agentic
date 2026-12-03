#!/usr/bin/env python3
"""Build a Stage3C2 per-alert approval AFTER human review of source evidence.

This utility does not decide FP, collect evidence, or approve anything itself.
Use only with real, independently reviewed HTTP/application evidence.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

p=argparse.ArgumentParser()
p.add_argument('--alert', required=True, help='Wazuh raw alert JSON file')
p.add_argument('--reviewed-evidence', required=True, help='JSON with 4 positive evidence fields')
p.add_argument('--approved-by', required=True)
p.add_argument('--authorization-ref', required=True)
p.add_argument('--activity', required=True)
p.add_argument('--rule-objective-reason', required=True)
p.add_argument('--output-dir', default='./stage3c2_approval_output')
p.add_argument('--i-reviewed-independent-evidence', action='store_true', required=True,
               help='Must be explicitly set, after manual review of source logs and rule objective')
a=p.parse_args()
raw=json.loads(Path(a.alert).read_text(encoding='utf-8'))
alert=raw.get('source_alert',raw) if isinstance(raw,dict) else raw
if not isinstance(alert,dict):
    p.error('alert must be a JSON object')
rule=str(alert.get('rule',{}).get('id',''))
agent=str(alert.get('agent',{}).get('id',''))
if agent!='006' or rule not in {'100101','100102','100103','100104'}:
    p.error('alert outside Stage3C2 CMDI 006 / 100101..100104')
alert_id=alert.get('id'); timestamp=alert.get('timestamp'); full_log=alert.get('full_log')
target=alert.get('data',{}).get('target')
if not all(isinstance(s,str) and s for s in (alert_id,timestamp,full_log,target)):
    p.error('alert missing id, timestamp, full_log or data.target')
proof_data=json.loads(Path(a.reviewed_evidence).read_text(encoding='utf-8'))
for field in ('http_request_observation','http_response_observation',
              'evidence_source','reviewed_benign_explanation'):
    if not isinstance(proof_data.get(field),str) or not proof_data[field].strip():
        p.error('reviewed evidence must include positive field: '+field)
full_log_hash=hashlib.sha256(full_log.encode('utf-8')).hexdigest()
proof={
    'alert_id':alert_id,'agent_id':agent,'rule_id':rule,
    'alert_timestamp':timestamp,'request_target':target,
    'full_log_sha256':full_log_hash,
    **{k:proof_data[k] for k in (
        'http_request_observation','http_response_observation',
        'evidence_source','reviewed_benign_explanation')}
}
serialized=json.dumps(proof,sort_keys=True,ensure_ascii=False,indent=2).encode('utf-8')
evidence_id=hashlib.sha256(serialized).hexdigest()
approval={
    'alert_id':alert_id,'agent_id':agent,'rule_id':rule,
    'alert_timestamp':timestamp,'request_target':target,
    'full_log_sha256':full_log_hash,
    'approved_by':a.approved_by,'authorization_ref':a.authorization_ref,
    'approved_activity_description':a.activity,
    'rule_objective_not_met_reason':a.rule_objective_reason,
    'authorized_activity':True,'rule_objective_not_met':True,
    'evidence_id':evidence_id,'evidence_sha256':evidence_id
}
out=Path(a.output_dir)
(out/'evidence').mkdir(parents=True,exist_ok=True)
(out/'evidence'/(evidence_id+'.json')).write_bytes(serialized)
store_file=out/'cmdi-fp-approvals.json'
if store_file.exists():
    store=json.loads(store_file.read_text(encoding='utf-8'))
    if store.get('version')!=1 or not isinstance(store.get('approvals'),list):
        p.error('invalid existing approval file')
    if any(x.get('alert_id')==alert_id for x in store['approvals']):
        p.error('duplicate alert approval; manual review required')
    store['approvals'].append(approval)
else:
    store={'version':1,'approvals':[approval]}
store_file.write_text(json.dumps(store,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
print('Prepared scoped root-installable evidence and approval in',out)
print('NO FILES DEPLOYED; NO FP VERIFIED; MANUAL EVIDENCE REVIEW REMAINS ESSENTIAL')
