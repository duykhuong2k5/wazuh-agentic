from __future__ import annotations
import hashlib
import json
import tempfile
from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import cmdi_fp_verification as fp


def _alert():
    stamp = '2026-11-14T05:56:00.426+00:00'
    return SimpleNamespace(
        id='1794635760.56959', timestamp=stamp,
        full_log='RAW CMDI REQUEST example.com;',
        agent=SimpleNamespace(id='006'),
        rule=SimpleNamespace(id='100104'),
        data=SimpleNamespace(target='example.com;'),
        occurred_at=datetime.fromisoformat(stamp),
    )


def _audit(alert, *, partial=False, event=None):
    t = alert.occurred_at
    events = [] if event is None else [event]
    return [{'tool': 'query_audit_events',
             'query': {'agent_id': '006', 'euid': 33, 'key': 'cmdi_lab_exec',
                       'time_from': (t - timedelta(seconds=10)).isoformat(),
                       'time_to': (t + timedelta(seconds=8)).isoformat()},
             'status': 'partial' if partial else ('found' if events else 'empty'),
             'events': events, 'reported_total': len(events)}]


def main():
    alert = _alert()
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        edir = folder / 'evidence'
        edir.mkdir()
        store_path = folder/'approvals.json'
        proof = {
            'alert_id': alert.id, 'agent_id': '006', 'rule_id': '100104',
            'alert_timestamp': alert.timestamp,
            'request_target': alert.data.target,
            'full_log_sha256': hashlib.sha256(alert.full_log.encode()).hexdigest(),
            'http_request_observation': 'Reviewed independently from Kali app request trace',
            'http_response_observation': 'Reviewed corresponding HTTP response trace',
            'evidence_source': 'CMDI lab validated request-response record',
            'reviewed_benign_explanation': 'Authorized negative control with no actionable attack',
        }
        raw = json.dumps(proof, ensure_ascii=False).encode()
        eid = hashlib.sha256(raw).hexdigest()
        (edir/(eid+'.json')).write_bytes(raw)
        approval = {
            'alert_id': alert.id, 'agent_id': '006', 'rule_id': '100104',
            'alert_timestamp': alert.timestamp, 'request_target': alert.data.target,
            'full_log_sha256': proof['full_log_sha256'],
            'approved_by': 'security_reviewer', 'authorization_ref': 'LAB-CASE-2026',
            'approved_activity_description': 'Known test session, scoped to the original alert',
            'rule_objective_not_met_reason': 'Reviewer confirmed no actionable attacker execution and a permitted test',
            'authorized_activity': True, 'rule_objective_not_met': True,
            'evidence_id': eid, 'evidence_sha256': eid,
        }
        store_path.write_text(json.dumps({'version':1, 'approvals':[approval]}))
        store_path.chmod(0o644)
        (edir/(eid+'.json')).chmod(0o644)
        with patch.object(fp, 'APPROVAL_PATH', store_path), patch.object(fp, 'EVIDENCE_DIR', edir):
            assert fp.trusted_fp_notes(alert)
            assert fp.verify_approved_fp(alert, _audit(alert)) == (True, 'audit_checked')
            assert fp.verify_approved_fp(alert, []) == (False, 'audit_not_queried')
            assert fp.verify_approved_fp(alert, _audit(alert, partial=True))[0] is False
            unexpected = {'timestamp':alert.timestamp, 'agent_id':'006', 'euid':33,
                          'key':'cmdi_lab_exec', 'source_index':'wazuh-archives-2026.11.14',
                          'document_id':'doc01', 'audit_event_id':'test01',
                          'command':'ls', 'success':'yes'}
            assert fp.verify_approved_fp(alert, _audit(alert, event=unexpected)) == (False, 'unresolved_extra_command')
            alert.full_log += 'edited'
            assert fp.verify_approved_fp(alert, _audit(alert)) == (False, 'approval_alert_mismatch')
            alert.full_log = 'RAW CMDI REQUEST example.com;'
            store_path.chmod(0o666)
            assert fp.verify_approved_fp(alert, _audit(alert))[0] is False
    print('STAGE 3C.2 verifier tests: ALL PASS (7 safety checks)')


if __name__ == '__main__':
    main()
