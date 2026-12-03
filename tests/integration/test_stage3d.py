"""Safety and idempotency tests, no network or TheHive changes."""
from __future__ import annotations
import importlib.util
import json
import tempfile
from pathlib import Path
from types import SimpleNamespace as NS

path = Path(__file__).with_name("thehive_publisher.py")
spec = importlib.util.spec_from_file_location("thehive_publisher", path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def alert():
    from datetime import datetime, timezone
    return NS(id="1794640983.64865", rule=NS(id="100103"), agent=NS(id="006", name="kali"),
              data=NS(target="ping -c 4 example.com", command="ping", srcip="172.25.0.1"),
              occurred_at=datetime.now(timezone.utc), timestamp="2026-11-14T07:23:03.371+0000",
              full_log='{"event_type":"soc_cmdi_request"}')


def verdict(ai, final, wvsc):
    return NS(ai_proposal=NS(value=ai), risk_level=NS(value=final), wvsc_status=wvsc,
              confidence=0.9, summary="lab test", applied_policies=[])


assert mod.make_job(alert(), verdict('false_positive', 'medium', 'REVIEW'))['alert']['tags'][2] == 'AI_SUGGESTED_FP'
assert mod.make_job(alert(), verdict('false_positive', 'high', 'GUARDED'))['alert']['tags'][2] == 'AI_SUGGESTED_TP'
assert mod.make_job(alert(), verdict('false_positive', 'medium', 'GUARDED'))['alert']['tags'][2] == 'AI_REVIEW'
assert mod.make_job(alert(), verdict('medium', 'medium', 'NO_FP_PROPOSAL'))['alert']['tags'][2] == 'AI_REVIEW'
assert mod.make_job(NS(**{**alert().__dict__, 'agent':NS(id='007',name='x')}), verdict('medium','medium','NO_FP_PROPOSAL')) is None

with tempfile.TemporaryDirectory() as directory:
    root=Path(directory)
    key=root/'key'
    key.write_text('test-only', encoding='utf-8')
    key.chmod(0o600)
    pub=mod.TheHivePublisher('http://127.0.0.1:1/thehive',key,root/'outbox')
    state={'alert': None, 'case': None, 'posts': 0, 'cases': 0}
    def fake_request(method, path, body=None):
        if method=='GET':
            return state['alert']
        if method=='POST' and path=='/alert':
            state['posts']+=1
            state['alert']={'_id':'~101', 'caseId':None}
            return state['alert']
        if method=='POST' and path=='/alert/~101/case':
            state['cases']+=1
            state['case']={'_id':'~202'}
            state['alert']={'_id':'~101', 'caseId':'~202'}
            return state['case']
        raise AssertionError((method,path))
    pub._request = fake_request
    assert pub.stage(alert(), verdict('false_positive','medium','REVIEW'))
    assert len(list(pub.outbox.glob('*.json')))==1
    assert pub.send_pending()==0
    assert (state['posts'],state['cases'])==(1,1)
    assert pub.stage(alert(), verdict('false_positive','medium','REVIEW'))
    assert pub.send_pending()==0
    assert (state['posts'],state['cases'])==(1,1)
    # Partial failure after alert creation: retry must not duplicate alert.
    state['alert']={'_id':'~101', 'caseId':None}
    state['cases']=0
    assert pub.stage(alert(), verdict('medium','medium','REVIEW'))
    assert pub.send_pending()==0
    assert state['posts']==1 and state['cases']==1
print('STAGE 3D tests PASS: FP/TP/REVIEW routing, scope, durable spool, idempotent retry')
