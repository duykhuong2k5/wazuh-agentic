#!/usr/bin/env python3
"""Mocked safety tests (no Azure, DeepSeek, or TheHive I/O)."""
import enum
import importlib.util
import json
import sys
import types
from pathlib import Path
from types import SimpleNamespace as NS

class RiskLevel(str, enum.Enum):
    FALSE_POSITIVE = 'false_positive'
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    CRITICAL = 'critical'

root = Path(__file__).parent
soc = types.ModuleType('agentic_soc')
models = types.ModuleType('agentic_soc.models')
models.RiskLevel = RiskLevel
sys.modules['agentic_soc'] = soc
sys.modules['agentic_soc.models'] = models
spec = importlib.util.spec_from_file_location('agentic_soc.agent.text_search_policy', root / 'text_search_policy.py')
policy = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = policy
spec.loader.exec_module(policy)

class Verdict:
    def __init__(self, risk_level):
        self.risk_level = risk_level
        self.applied_policies = []
    def model_copy(self, update):
        c = Verdict(self.risk_level)
        c.__dict__.update(self.__dict__)
        c.__dict__.update(update)
        return c

def alert(rule='100106', event_type='soc_cmdi_text_search', route='/soc_text_search.php',
          query='Hướng dẫn sử dụng lệnh echo; ls trong Linux', agent='006'):
    return NS(
        id='example-unique-alert', rule=NS(id=rule), agent=NS(id=agent),
        full_log=json.dumps({'event_type': event_type, 'route': route, 'search_query': query}, ensure_ascii=False),
    )

valid = alert()
finding = policy.inspect_text_search(valid)
assert finding['recognized_text_route'] is True
assert finding['request']['has_shell_like_text'] is True
assert finding['no_execution_independently_verified'] is False
v = policy.route_text_search(valid, Verdict(RiskLevel.FALSE_POSITIVE))
assert v.ai_proposal == RiskLevel.FALSE_POSITIVE
assert v.risk_level == RiskLevel.MEDIUM
assert v.operational_severity == 1
assert v.safety_decision == 'REVIEW_LOW'
assert v.wvsc_status == 'REVIEW'
assert 'FP_VERIFIED' not in v.applied_policies
not_route = policy.route_text_search(alert(route='/ping.php'), Verdict(RiskLevel.FALSE_POSITIVE))
assert not_route.operational_severity == 2
assert not_route.wvsc_status == 'GUARDED'
high = policy.route_text_search(valid, Verdict(RiskLevel.HIGH))
assert high.risk_level == RiskLevel.HIGH and high.operational_severity == 3
other = Verdict(RiskLevel.HIGH)
assert policy.route_text_search(alert(rule='100101'), other) is other
print('PASS: legitimate text candidate / invalid route / TP high floor / non-CMDI unaffected')
