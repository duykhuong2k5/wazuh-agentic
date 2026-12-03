#!/usr/bin/env python3
"""Offline regression checks. Does not invoke DeepSeek, Wazuh or TheHive."""
from __future__ import annotations
import sys
import types
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from cmdi_general_policy import classify, input_indicators, apply_cmdi_policy


def check(target, ai, final, status, wanted, severity, approved=False):
    d = classify(target=target, ai_proposal=ai, final_risk=final,
                 evidence_status=status, independent_fp_approval=approved)
    assert (d.safety, d.severity) == (wanted, severity), (target, d)

check('ping -c 4 8.8.8.8', 'false_positive','medium', 'no_confirmed_extra_exec','REVIEW_LOW',1)
check('ping -c 4 example.org', 'false_positive','medium', 'no_confirmed_extra_exec','REVIEW_LOW',1)
check('example.com;', 'false_positive','medium', 'no_confirmed_extra_exec','REVIEW',2)
check('example.net;', 'false_positive','medium', 'no_confirmed_extra_exec','REVIEW',2)
check('8.8.8.8 && id', 'false_positive','medium', 'no_confirmed_extra_exec','REVIEW',2)
check('8.8.8.8 && id', 'false_positive','false_positive', 'no_confirmed_extra_exec','FP_VERIFIED',2,True)
check('8.8.8.8 | id', 'false_positive','medium', 'no_confirmed_extra_exec','REVIEW',2)
check('8.8.8.8 $(id)', 'false_positive','medium', 'no_confirmed_extra_exec','REVIEW',2)
check('8.8.8.8; whoami', 'false_positive','medium', 'confirmed_extra_exec','TP_CONFIRMED',3)
check('8.8.8.8', 'false_positive','medium', 'no_unique_request_shell','REVIEW',2)
check('ping -c 4 8.8.8.8','false_positive','false_positive','no_confirmed_extra_exec','FP_VERIFIED',1,True)
check('example.com;','false_positive','false_positive','no_confirmed_extra_exec','FP_VERIFIED',2,True)
check('8.8.8.8; id','high','high','no_audit_evidence','HIGH_PRIORITY_REVIEW',3)
check('8.8.8.8','low','medium','no_audit_evidence','REVIEW',2)
check('8.8.8.8','false_positive','false_positive','partial_or_failed_audit_query','REVIEW',2)
assert not input_indicators('ping -c 4 1.1.1.1')
assert input_indicators('8.8.8.8 `id`')
assert input_indicators('8.8.8.8\nid')

# Integration exercise with an explicit fake TP guard and real Pydantic-like model_copy.
class RiskLevel(StrEnum):
    CRITICAL = 'critical'
    HIGH = 'high'
    MEDIUM = 'medium'
    LOW = 'low'
    FALSE_POSITIVE = 'false_positive'

@dataclass
class Finding:
    status: str

@dataclass
class Verdict:
    risk_level: RiskLevel
    ai_proposal: RiskLevel
    confidence: float = 0.85
    applied_policies: list[str] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)
    summary: str = ''
    wvsc_status: str = 'REVIEW'
    def model_copy(self, update):
        data = vars(self).copy(); data.update(update)
        v = Verdict(data.pop('risk_level'), data.pop('ai_proposal'))
        for k, val in data.items(): setattr(v,k,val)
        return v

@dataclass
class Stub:
    id: str

@dataclass
class Alert:
    id: str
    agent: Stub
    rule: Stub
    data: object

mod_models = types.ModuleType('agentic_soc.models'); mod_models.RiskLevel = RiskLevel
mod_guard = types.ModuleType('agentic_soc.agent.cmdi_tp_guard')
mod_guard.inspect_extra_exec = lambda alert, records: Finding(records[0]['status'])
sys.modules['agentic_soc'] = types.ModuleType('agentic_soc')
sys.modules['agentic_soc.agent'] = types.ModuleType('agentic_soc.agent')
sys.modules['agentic_soc.agent.cmdi_tp_guard'] = mod_guard
sys.modules['agentic_soc.models'] = mod_models

a = Alert('id1',Stub('006'),Stub('100103'),types.SimpleNamespace(target='ping -c 4 8.8.8.8'))
v = apply_cmdi_policy(a, Verdict(RiskLevel.MEDIUM,RiskLevel.FALSE_POSITIVE), [{'status':'no_confirmed_extra_exec'}])
assert v.operational_severity == 1 and v.safety_decision == 'REVIEW_LOW'
assert v.risk_level == RiskLevel.MEDIUM and v.ai_proposal == RiskLevel.FALSE_POSITIVE
assert v.wvsc_status == 'REVIEW', 'Original WVSC result must not be overwritten' 

a = Alert('id2',Stub('006'),Stub('100104'),types.SimpleNamespace(target='example.net;'))
v = apply_cmdi_policy(a, Verdict(RiskLevel.FALSE_POSITIVE,RiskLevel.FALSE_POSITIVE), [{'status':'no_confirmed_extra_exec'}])
assert v.operational_severity == 2 and v.risk_level == RiskLevel.MEDIUM
assert v.safety_decision == 'REVIEW'

a = Alert('id3',Stub('006'),Stub('100101'),types.SimpleNamespace(target='8.8.8.8; id'))
v = apply_cmdi_policy(a, Verdict(RiskLevel.LOW,RiskLevel.LOW), [{'status':'confirmed_extra_exec'}])
assert v.risk_level == RiskLevel.HIGH and v.operational_severity == 3

# Do not affect another endpoint or Windows EXFIL.
a = Alert('id4',Stub('003'),Stub('100201'),types.SimpleNamespace(target='ping -c 4 8.8.8.8'))
original = Verdict(RiskLevel.MEDIUM,RiskLevel.LOW)
assert apply_cmdi_policy(a, original, [{'status':'confirmed_extra_exec'}]) is original
print('PASS: offline classification and integration checks, including approved suspicious syntax')
