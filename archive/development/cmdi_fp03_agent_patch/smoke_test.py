#!/usr/bin/env python3
"""Run in project venv AFTER installing to check model, policy and Publisher.
No network requests, no changes in Wazuh, TheHive or filesystem.
"""
from __future__ import annotations

import json
from agentic_soc.agent.text_search_policy import inspect_text_search, route_text_search
from agentic_soc.agent.thehive_publisher import make_job
from agentic_soc.models import Alert, RiskLevel, Verdict

base = {
    'timestamp': '2026-11-14T18:02:22.599+0000',
    'id': 'fp03-local-dry-test',
    'rule': {'id': '100106', 'level': 6, 'description': 'SOC LAB: CMDI-like text in search input'},
    'agent': {'id': '006', 'name': 'kali', 'ip': '192.168.71.129'},
    'full_log': json.dumps({
        'event_type': 'soc_cmdi_text_search',
        'search_query': 'Hướng dẫn sử dụng lệnh echo; ls trong Linux',
        'route': '/soc_text_search.php',
        'srcip': '172.25.0.1',
        'event_time': '2026-11-14T18:02:21Z',
    }, ensure_ascii=False),
}
alert = Alert.model_validate(base)
assert inspect_text_search(alert)['recognized_text_route'] is True
v = Verdict(
    risk_level=RiskLevel.FALSE_POSITIVE,
    confidence=0.86,
    summary='Test AI proposal for text-only benign search',
    root_cause='Regex matched text containing shell-like punctuation',
    recommended_actions=['Review and confirm deployed text-only handler'],
)
routed = route_text_search(alert, v)
job = make_job(alert, routed)
assert job is not None
assert 'AI_SUGGESTED_FP' in job['alert']['tags'], job['alert']['tags']
assert job['alert']['severity'] == 1, job['alert']['severity']
assert 'FP_NOT_VERIFIED' in job['alert']['tags'], job['alert']['tags']
assert 'SAFETY_REVIEW_LOW' in job['alert']['tags'], job['alert']['tags']
assert job['wazuh_alert_id'] == 'fp03-local-dry-test'
print('PASS: Alert → FP-03 policy → TheHive job (AI_SUGGESTED_FP / LOW / FP_NOT_VERIFIED)')
