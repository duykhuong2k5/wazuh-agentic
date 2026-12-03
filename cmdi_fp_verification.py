"""Stage 3C.2: trusted human-approved, AI-proposed CMDI FP verification.

Scope is Wazuh agent 006, rules 100101..100104 only.
Never classify an FP merely because audit/execve is absent.
Do NOT treat LLM/tool/HTTP content as an approval source.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence

APPROVAL_PATH = Path('/etc/agentic-soc/cmdi-fp-approvals.json')
EVIDENCE_DIR = Path('/etc/agentic-soc/cmdi-fp-evidence')
RULE_IDS = frozenset({'100101', '100102', '100103', '100104'})


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        d = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        return None
    return d.astimezone(timezone.utc) if d.tzinfo else None


def _sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _read_protected(path: Path) -> bytes | None:
    """Read only a root-owned, non-writable-by-nonroot regular file."""
    try:
        if path.is_symlink():
            return None
        s = path.stat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
            return None
        if s.st_size > 1024 * 1024:
            return None
        return path.read_bytes()
    except (OSError, ValueError):
        return None


def _matching_approval(alert: Any) -> tuple[dict[str, Any] | None, str]:
    """Bind approval to one exact alert, not to a rule, payload or network."""
    if str(alert.agent.id) != '006' or str(alert.rule.id) not in RULE_IDS:
        return None, 'out_of_scope'
    if not isinstance(alert.id, str) or not alert.id or not alert.full_log:
        return None, 'missing_alert_identity'
    if not isinstance(alert.timestamp, str) or _time(alert.timestamp) is None:
        return None, 'invalid_alert_timestamp'
    target = getattr(alert.data, 'target', None) if alert.data else None
    if not isinstance(target, str) or not target:
        return None, 'missing_request_target'

    content = _read_protected(APPROVAL_PATH)
    if content is None:
        return None, 'missing_or_unsafe_trusted_store'
    try:
        store = json.loads(content)
    except (ValueError, UnicodeDecodeError):
        return None, 'invalid_trusted_store'
    if not isinstance(store, dict) or store.get('version') != 1 or not isinstance(store.get('approvals'), list):
        return None, 'invalid_approval_schema'

    candidates = [a for a in store['approvals']
                  if isinstance(a, dict) and a.get('alert_id') == alert.id]
    if len(candidates) != 1:
        return None, 'missing_or_duplicate_approval'
    a = candidates[0]
    expected_hash = _sha256(alert.full_log.encode('utf-8'))
    if not (a.get('agent_id') == '006'
            and a.get('rule_id') == str(alert.rule.id)
            and a.get('alert_timestamp') == alert.timestamp
            and a.get('full_log_sha256') == expected_hash
            and a.get('request_target') == target):
        return None, 'approval_alert_mismatch'
    if not all(isinstance(a.get(k), str) and a[k].strip() for k in (
            'approved_by', 'authorization_ref', 'approved_activity_description',
            'rule_objective_not_met_reason', 'evidence_sha256')):
        return None, 'incomplete_analyst_attestation'
    if a.get('authorized_activity') is not True or a.get('rule_objective_not_met') is not True:
        return None, 'authorization_or_rule_objective_not_proven'

    evidence_id = a.get('evidence_id')
    if not isinstance(evidence_id, str) or len(evidence_id) != 64:
        return None, 'invalid_evidence_id'
    if any(c not in '0123456789abcdef' for c in evidence_id):
        return None, 'invalid_evidence_id'
    evidence_path = EVIDENCE_DIR / (evidence_id + '.json')
    raw = _read_protected(evidence_path)
    if raw is None or _sha256(raw) != a['evidence_sha256']:
        return None, 'missing_or_changed_independent_evidence'
    try:
        proof = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None, 'invalid_independent_evidence'
    if not isinstance(proof, dict):
        return None, 'invalid_independent_evidence'
    if any(proof.get(k) != v for k, v in {
            'alert_id': alert.id, 'agent_id': '006',
            'rule_id': str(alert.rule.id), 'alert_timestamp': alert.timestamp,
            'request_target': target,
            'full_log_sha256': expected_hash,
    }.items()):
        return None, 'evidence_alert_mismatch'
    # These are *positive* HTTP/application observations reviewed outside AI.
    # A missing execve, an empty audit result, or a rule/target allowlist is not enough.
    for key in ('http_request_observation', 'http_response_observation',
                'evidence_source', 'reviewed_benign_explanation'):
        if not isinstance(proof.get(key), str) or not proof[key].strip():
            return None, 'missing_positive_benign_evidence'
    return a, 'valid_scoped_trusted_approval'


def trusted_fp_notes(alert: Any) -> list[str]:
    """Trusted facts for DeepSeek, NOT a verdict or fabricated log evidence."""
    approval, _ = _matching_approval(alert)
    if approval is None:
        return []
    return [
        'INDEPENDENT AUTHORIZATION CONTEXT for this exact CMDI alert: '
        f"reviewer={approval['approved_by']}; authorization_ref={approval['authorization_ref']}; "
        f"approved_activity={approval['approved_activity_description']}. "
        'This does NOT establish FP or prove lack of attack. Check audit evidence, '
        'rule detection objective and contradictions independently; propose FP only if justified.'
    ]


def _validate_audit(alert: Any, records: Sequence[dict[str, Any]]) -> tuple[bool, str]:
    if not records:
        return False, 'audit_not_queried'
    alert_at = alert.occurred_at
    if not isinstance(alert_at, datetime) or alert_at.tzinfo is None:
        return False, 'invalid_alert_time'
    for record in records:
        if not isinstance(record, dict) or record.get('tool') != 'query_audit_events':
            return False, 'invalid_audit_record'
        if record.get('status') not in ('found', 'empty'):
            return False, 'audit_failed_or_partial'
        query = record.get('query')
        events = record.get('events')
        if not isinstance(query, dict) or not isinstance(events, list):
            return False, 'invalid_audit_payload'
        if (str(query.get('agent_id')) != '006' or str(query.get('euid')) != '33'
                or query.get('key') != 'cmdi_lab_exec'):
            return False, 'audit_scope_mismatch'
        lo, hi = _time(query.get('time_from')), _time(query.get('time_to'))
        if not lo or not hi or lo > hi or hi - lo > timedelta(minutes=30):
            return False, 'invalid_audit_window'
        if not (lo <= alert_at <= hi and hi >= alert_at + timedelta(seconds=5)):
            return False, 'audit_window_does_not_cover_request'
        if hi > alert_at + timedelta(seconds=10):
            return False, 'audit_window_exceeds_cmdi_bound'
        count = record.get('reported_total')
        if type(count) is not int or count != len(events):
            return False, 'incomplete_or_unbounded_audit'
        if (record['status'] == 'found') != bool(events):
            return False, 'inconsistent_audit_status'
        for e in events:
            if not isinstance(e, dict):
                return False, 'invalid_audit_event'
            stamp = _time(e.get('timestamp'))
            if (str(e.get('agent_id')) != '006'
                    or str(e.get('euid')) != '33'
                    or e.get('key') != 'cmdi_lab_exec'
                    or not str(e.get('source_index', '')).startswith('wazuh-archives-')
                    or not e.get('document_id')
                    or not e.get('audit_event_id')
                    or not stamp or not lo <= stamp <= hi
                    or e.get('success') not in ('yes', 'no')):
                return False, 'audit_provenance_mismatch'
            # A successful unexpected process is a contradiction; the existing
            # TP Guard runs first. This is a second conservative safety check.
            if e['success'] == 'yes' and str(e.get('command', '')).removeprefix('/bin/') not in ('sh', 'timeout', 'ping'):
                return False, 'unresolved_extra_command'
    return True, 'audit_checked'


def verify_approved_fp(alert: Any, evidence_store: Sequence[dict[str, Any]]) -> tuple[bool, str]:
    approval, reason = _matching_approval(alert)
    if approval is None:
        return False, reason
    audit = [r for r in evidence_store if isinstance(r, dict) and r.get('tool') == 'query_audit_events']
    return _validate_audit(alert, audit)
