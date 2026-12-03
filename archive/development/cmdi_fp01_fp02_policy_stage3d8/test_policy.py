#!/usr/bin/env python3
"""Deterministic session-context and source safety tests; no live services."""
from __future__ import annotations
import importlib.util
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

path = Path(__file__).with_name('cmdi_lab_session_context.py')
spec = importlib.util.spec_from_file_location('cmdictx', path)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

now = datetime.now(timezone.utc)

def alert(rule, target, when=now, agent='006', command='ping'):
    return SimpleNamespace(
        id='test-alert', agent=SimpleNamespace(id=agent),
        rule=SimpleNamespace(id=rule),
        data=SimpleNamespace(command=command,target=target), occurred_at=when,
    )

with TemporaryDirectory() as tmp:
    cfg = Path(tmp) / 'session.json'
    data = {
        'version': 1, 'lab_only': True, 'operator_authorized': True,
        'operator': 'soc-lab-owner', 'authorization_ref': 'LAB-TRAINING-001',
        'agent_id': '006', 'rules': ['100103','100104'],
        'start_utc': (now-timedelta(minutes=1)).isoformat(),
        'end_utc': (now+timedelta(minutes=2)).isoformat(),
    }
    cfg.write_text(json.dumps(data),encoding='utf-8')
    cfg.chmod(0o644)
    # Both classes get trustworthy, time-limited context, not a forced FP.
    for rule,target in [('100103','ping -c 4 8.8.8.8'),('100103','ping -c 5 example.org'),('100104','example.com;'),('100104','example.org;')]:
        notes=mod.session_notes(alert(rule,target),path=cfg)
        assert len(notes)==3 and 'NOT AUTOMATIC FP APPROVAL' in notes[0]
        assert 'MAY suggest false_positive' in notes[2]
    assert not mod.session_notes(alert('100101','8.8.8.8; id'), path=cfg)
    assert not mod.session_notes(alert('100106','x; y'), path=cfg)
    assert not mod.session_notes(alert('100103','ping -c 4 8.8.8.8',agent='007'),path=cfg)
    assert not mod.session_notes(alert('100103','ping -c 4 8.8.8.8',command='sh'),path=cfg)
    assert not mod.session_notes(alert('100103','ping -c 4 8.8.8.8',when=now+timedelta(hours=1)),path=cfg)
    cfg.chmod(0o666)
    assert not mod.session_notes(alert('100103','ping -c 4 8.8.8.8'), path=cfg)
    cfg.chmod(0o644)
    data['operator_authorized']=False
    cfg.write_text(json.dumps(data),encoding='utf-8')
    assert not mod.session_notes(alert('100104','example.com;'),path=cfg)
    data['operator_authorized']=True
    cfg.write_text(json.dumps(data),encoding='utf-8')
    data['end_utc']=(now+timedelta(days=1)).isoformat()
    cfg.write_text(json.dumps(data),encoding='utf-8')
    assert not mod.session_notes(alert('100104','example.com;'),path=cfg)
print('PASS: 12 scoped lab-context safety cases; no forced verdict or TP downgrade')
