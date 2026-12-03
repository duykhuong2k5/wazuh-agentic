#!/usr/bin/env python3
"""Install an opt-in generic TheHive publisher + fail-closed FP review guard."""
GENERIC_MODULE = '"""Opt-in generic alert publishing and fail-closed FP routing.\n\nEligibility is controlled by defender-owned GENERIC_TRIAGE_EVENT_TYPES, not rule IDs\nor payload examples. An AI proposal is not verified TP/FP evidence.\n"""\nfrom __future__ import annotations\n\nimport json\nimport os\nimport re\nfrom datetime import datetime\nfrom collections.abc import Mapping\n\nfrom agentic_soc.models import RiskLevel\n\n\ndef _value(value):\n    return getattr(value, "value", value)\n\n\ndef event_data(alert) -> dict:\n    raw = getattr(alert, "full_log", "")\n    result = {}\n    if isinstance(raw, str):\n        try:\n            parsed = json.loads(raw)\n            if isinstance(parsed, dict):\n                result.update(parsed)\n        except (TypeError, ValueError):\n            pass\n    data = getattr(alert, "data", None)\n    for key in ("event_type", "payload", "route", "srcip", "event_time", "input_field"):\n        field = data.get(key) if isinstance(data, Mapping) else getattr(data, key, None)\n        if field is not None:\n            result[key] = field\n    return result\n\n\ndef enabled(alert) -> bool:\n    configured = {s.strip() for s in os.getenv("GENERIC_TRIAGE_EVENT_TYPES", "").split(",") if s.strip()}\n    event_type = event_data(alert).get("event_type")\n    return isinstance(event_type, str) and bool(configured) and event_type in configured\n\n\ndef guard_unverified_fp(alert, verdict):\n    """Preserve the AI proposal but never operationally approve an unverified FP."""\n    if not enabled(alert):\n        return verdict\n    proposed = _value(getattr(verdict, "ai_proposal", None)) or _value(verdict.risk_level)\n    changes = {"ai_proposal": RiskLevel(proposed)}\n    if proposed == RiskLevel.FALSE_POSITIVE.value:\n        changes.update({\n            "wvsc_status": "REVIEW",\n            "safety_decision": "REVIEW",\n            "applied_policies": [*verdict.applied_policies, "generic_fp_requires_independent_evidence"],\n            "recommended_actions": [\n                "Analyst review: correlate request, response and trusted execution evidence; do not auto-close.",\n                *verdict.recommended_actions,\n            ],\n        })\n        if verdict.risk_level == RiskLevel.FALSE_POSITIVE:\n            changes["risk_level"] = RiskLevel.MEDIUM\n            changes["confidence"] = min(verdict.confidence, 0.49)\n    else:\n        changes["wvsc_status"] = getattr(verdict, "wvsc_status", None) or "NO_FP_PROPOSAL"\n    return verdict.model_copy(update=changes)\n\n\ndef _category(event_type: str) -> str:\n    name = event_type.lower()\n    if name.startswith("soc_"):\n        name = name[4:]\n    for suffix in ("_request", "_event", "_alert"):\n        if name.endswith(suffix):\n            name = name[: -len(suffix)]\n            break\n    name = re.sub(r"[^a-z0-9_-]", "_", name)[:60]\n    return name or "security"\n\n\ndef _severity(alert, verdict, *, unverified_fp: bool) -> int:\n    try:\n        score = int(getattr(alert.rule, "level", 0) or 0)\n    except (TypeError, ValueError):\n        score = 0\n    wazuh = 4 if score >= 15 else 3 if score >= 8 else 2 if score >= 4 else 1\n    ai_risk = _value(verdict.risk_level)\n    proposed = {"critical": 4, "high": 3, "medium": 2, "low": 1,\n                "false_positive": 1}.get(ai_risk, 2)\n    evaluated = getattr(verdict, "operational_severity", None)\n    if type(evaluated) is int and 1 <= evaluated <= 4:\n        proposed = max(proposed, evaluated)\n    return max(wazuh, proposed, 2 if unverified_fp else 1)\n\n\ndef make_generic_job(alert, verdict):\n    if not enabled(alert):\n        return None\n    fields = event_data(alert)\n    event_type = fields["event_type"]\n    category = _category(event_type)\n    rule_id = str(alert.rule.id)\n    agent_id = str(alert.agent.id)\n    agent_name = str(getattr(alert.agent, "name", "unknown"))\n    ai = _value(getattr(verdict, "ai_proposal", None)) or _value(verdict.risk_level)\n    final = _value(verdict.risk_level)\n    fp_pending = ai == "false_positive" and getattr(verdict, "wvsc_status", None) != "FP_VERIFIED"\n    label = ("AI_SUGGESTED_FP" if ai == "false_positive" else\n             "AI_SUGGESTED_TP" if ai in ("critical", "high") else "AI_REVIEW")\n    severity = _severity(alert, verdict, unverified_fp=fp_pending)\n    safety = getattr(verdict, "safety_decision", None) or "REVIEW"\n    tags = ["ai-triage", category, label, f"rule-{rule_id}", "SAFETY_" + str(safety)]\n    if fp_pending:\n        tags += ["FP_NOT_VERIFIED", "ANALYST_REVIEW_REQUIRED"]\n    description = (\n        "AI-ASSISTED SOC TRIAGE -- AWAITING HUMAN ANALYST REVIEW\\n"\n        f"Wazuh alert ID: {alert.id}\\nRule: {rule_id}\\n"\n        f"Agent: {agent_id} / {agent_name}\\nEvent time: {alert.timestamp}\\n"\n        f"Event type: {event_type}\\nAttack category (metadata): {category}\\n"\n        f"AI proposal: {ai}\\nOperational risk: {final}\\n"\n        f"WVSC status: {getattr(verdict, \'wvsc_status\', None) or \'NOT_REPORTED\'}\\n"\n        f"Safety decision: {safety}\\nConfidence: {verdict.confidence}\\n"\n        f"AI summary: {str(verdict.summary)[:3000]}\\n"\n        f"Applied policies: {json.dumps(verdict.applied_policies, default=str)}\\n"\n        f"Event fields (untrusted input): {json.dumps(fields, ensure_ascii=False, default=str)[:6000]}\\n"\n        "No automatic suppression, closure, or confirmed FP/TP classification."\n    )\n    title = f"[{label}] {category.upper()} Rule {rule_id} - {agent_name}"\n    payload = {\n        "type": category, "source": "Agentic-SOC", "sourceRef": str(alert.id),\n        "title": title, "description": description, "severity": severity, "tags": tags,\n    }\n    occurred = getattr(alert, "occurred_at", None)\n    if isinstance(occurred, datetime) and occurred.tzinfo is not None:\n        payload["date"] = int(occurred.timestamp() * 1000)\n    return {\n        "version": 1, "wazuh_alert_id": str(alert.id), "alert": payload,\n        "case": {"title": "[SOC REVIEW] " + title, "description": description,\n                 "severity": severity, "tags": tags},\n    }\n'


from pathlib import Path
from datetime import datetime, timezone
import shutil
import sys

base = Path.cwd() / 'src' / 'agentic_soc' / 'agent'
publisher = base / 'thehive_publisher.py'
loop = base / 'loop.py'
module = base / 'generic_triage.py'
source = None
for path in (publisher, loop):
    if not path.is_file():
        sys.exit(f'STOP: missing {path}')
if module.exists():
    sys.exit(f'STOP: {module} already exists; inspect existing changes first')

ps = publisher.read_text()
ls = loop.read_text()
old_pub = '    if rule_id not in RULES or agent_id != "006":\n        return None\n'
new_pub = ('    if rule_id not in RULES or agent_id != "006":\n'
           '        from agentic_soc.agent.generic_triage import make_generic_job\n'
           '        return make_generic_job(alert, verdict)\n')
old_loop = ('    if is_lab_text_search:\n'
            '        verdict = route_text_search(\n'
            '            alert, verdict, ai_proposal=text_search_proposal\n'
            '        )\n'
            '    return verdict\n')
new_loop = ('    if is_lab_text_search:\n'
            '        verdict = route_text_search(\n'
            '            alert, verdict, ai_proposal=text_search_proposal\n'
            '        )\n'
            '    # Opt-in non-CMDI alerts: never approve an AI-only FP.\n'
            '    from agentic_soc.agent.generic_triage import guard_unverified_fp\n'
            '    verdict = guard_unverified_fp(alert, verdict)\n'
            '    return verdict\n')
if ps.count(old_pub) != 1 or ls.count(old_loop) != 1:
    sys.exit('STOP: source layout differs; no files changed')
now = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
for path in (publisher, loop):
    shutil.copy2(path, path.with_name(path.name + '.before_generic_' + now))
module.write_text(GENERIC_MODULE)
publisher.write_text(ps.replace(old_pub, new_pub, 1))
loop.write_text(ls.replace(old_loop, new_loop, 1))
print('PATCHED:', publisher, loop, module, sep='\n')
print('BACKUP TAG:', now)
