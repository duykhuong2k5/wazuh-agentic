"""Scoped FP-03 triage adapter: text-only lab search is NOT the ping shell.

It permits an AI-suggested FP for an independently identified text-search endpoint,
but cannot certify FP_VERIFIED, absence of execution, or live deployment integrity.
"""
from __future__ import annotations

import json
import logging
import re
from typing import Any

from agentic_soc.models import RiskLevel

LOG = logging.getLogger(__name__)
AGENT_ID = '006'
RULE_ID = '100106'
EVENT_TYPE = 'soc_cmdi_text_search'
APPROVED_ROUTE = '/soc_text_search.php'
_SHELL_LIKE = re.compile(r';|&&|\|\||\||`|\$\(')


def inspect_text_search(alert: Any) -> dict[str, Any]:
    """Assess alert structure; recorded fields are untrusted evidence, not proof."""
    result: dict[str, Any] = {
        'tool': 'inspect_text_search',
        'alert_id': str(getattr(alert, 'id', '')),
        'scope_valid': False,
        'recognized_text_route': False,
        'execution_confirmed': False,
        'no_execution_independently_verified': False,
        'request': {},
        'limitations': [
            'Log fields are not attestation of runtime behavior.',
            'Static review of supplied PHP sample is not verification of live deployed code.',
            'No automatic FP_VERIFIED or alert suppression.',
        ],
    }
    if (str(getattr(getattr(alert, 'agent', None), 'id', '')) != AGENT_ID or
            str(getattr(getattr(alert, 'rule', None), 'id', '')) != RULE_ID):
        result['reason'] = 'out_of_scope'
        return result
    result['scope_valid'] = True
    try:
        event = json.loads(getattr(alert, 'full_log', '') or '')
    except (ValueError, TypeError):
        result['reason'] = 'invalid_json_log'
        return result
    if not isinstance(event, dict):
        result['reason'] = 'invalid_event_shape'
        return result
    query = event.get('search_query')
    route = event.get('route')
    kind = event.get('event_type')
    if (kind != EVENT_TYPE or route != APPROVED_ROUTE or not isinstance(query, str)
            or not query or len(query.encode('utf-8')) > 1024):
        result['reason'] = 'text_search_fields_mismatch'
        return result
    if any(key in event for key in ('command', 'target', 'shell_command')):
        result['reason'] = 'unexpected_shell_fields'
        return result
    result['recognized_text_route'] = True
    result['request'] = {
        'route': route,
        'event_type': kind,
        'search_query': query[:1024],
        'has_shell_like_text': bool(_SHELL_LIKE.search(query)),
        'event_time': str(event.get('event_time', ''))[:80],
    }
    result['reason'] = 'text_search_log_matches_reviewed_lab_route'
    return result


def trusted_text_search_notes(alert: Any) -> list[str]:
    """Defender-side inventory context; never derived from user-entered query."""
    finding = inspect_text_search(alert)
    if not finding['recognized_text_route']:
        return [
            'Lab FP-03: recorded event does not match expected text-only route; '
            'treat any FP proposal as unverified and request analyst review.'
        ]
    return [
        'Defender-reviewed lab source inventory: /soc_text_search.php is a '
        'text-search logging endpoint, not the vulnerable ping command endpoint. '
        'In the submitted PHP source it reads POST query and writes JSON; it '
        'does not invoke shell_exec, exec or system.',
        'This inventory describes reviewed source, NOT a live signed binary or '
        'runtime audit proof. Evaluate whether the observed log corresponds to '
        'the reviewed endpoint; do not invent proof of absence of execution.',
        'A regex may match shell-like tokens embedded in legitimate documentation '
        'search text. False_positive may be PROPOSED if the surrounding evidence '
        'is consistent with text-only handling; otherwise use medium for review.',
        'No automatic suppression or verified FP. Keep unknowns explicit.',
    ]


def route_text_search(alert: Any, verdict: Any, *, ai_proposal: Any = None) -> Any:
    """Preserve the model's proposal, withhold unverified operational FP.

    A valid event can prioritize REVIEW_LOW, but it is never verified FP here.
    Rule 100101/100102 and all non-text-search alerts are untouched.
    """
    if (str(getattr(getattr(alert, 'agent', None), 'id', '')) != AGENT_ID or
            str(getattr(getattr(alert, 'rule', None), 'id', '')) != RULE_ID):
        return verdict
    finding = inspect_text_search(alert)
    risk = verdict.risk_level  # after other environment risk floors
    proposal = ai_proposal if ai_proposal is not None else risk
    recognized = finding['recognized_text_route']
    if risk in (RiskLevel.HIGH, RiskLevel.CRITICAL):
        safety = 'HIGH_PRIORITY_REVIEW'
        severity = 4 if risk == RiskLevel.CRITICAL else 3
        wvsc = 'NO_FP_PROPOSAL'
        final = risk
    elif not recognized:
        safety, severity, wvsc, final = 'REVIEW', 2, 'GUARDED', RiskLevel.MEDIUM
    elif proposal == RiskLevel.FALSE_POSITIVE:
        safety, severity, wvsc, final = 'REVIEW_LOW', 1, 'REVIEW', RiskLevel.MEDIUM
    elif risk == RiskLevel.LOW:
        safety, severity, wvsc, final = 'REVIEW_LOW', 1, 'NO_FP_PROPOSAL', risk
    else:
        safety, severity, wvsc, final = 'REVIEW', 2, 'NO_FP_PROPOSAL', risk

    LOG.info('CMDI_TEXT_SEARCH_POLICY alert_id=%s rule=%s ai=%s final=%s safety=%s severity=%s reason=%s',
             alert.id, alert.rule.id, getattr(proposal, 'value', proposal), getattr(final, 'value', final),
             safety, severity, finding['reason'])
    return verdict.model_copy(update={
        'ai_proposal': proposal,
        'risk_level': final,
        'wvsc_status': wvsc,
        'safety_decision': safety,
        'operational_severity': severity,
        'cmdi_evidence_status': 'text_only_route_candidate' if recognized else 'untrusted_event',
        'cmdi_indicators': ['shell_like_search_text'] if finding['request'].get('has_shell_like_text') else [],
        'applied_policies': [*verdict.applied_policies, 'cmdi_text_search_review_only_v1'],
    })
