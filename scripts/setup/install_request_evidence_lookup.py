#!/usr/bin/env python3
"""Opt-in read-only lookup for controlled lab request evidence.

Run from ~/wazuh-agentic-soc with its venv. This installer stages changes
without restarting the service. No CMDI, WVSC, or LLM code is changed.
"""
from __future__ import annotations

import ast
import shutil
from datetime import datetime, timezone
from pathlib import Path

root = Path('src/agentic_soc/agent')
legacy = root / 'generic_evidence.py'
tool = root / 'generic_evidence_tools.py'
new_file = root / 'request_evidence.py'
for p in (legacy, tool):
    if not p.is_file():
        raise SystemExit(f'STOP: required file missing: {p}')
if new_file.exists():
    raise SystemExit(f'STOP: {new_file} already exists; no changes made')

new_source = '''"""Read-only controlled-lab browser observation matched to the CURRENT alert.

This is the browser that GENERATED the lab request, NOT a victim browser.
It is not independently attested and MUST NOT auto-certify TP/FP.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path

from agentic_soc.agent.generic_triage import enabled, event_data


def _parse_utc(s):
    if not isinstance(s, str):
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            return None
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def lookup_request_evidence(alert):
    if not enabled(alert):
        return None
    directory = os.getenv("GENERIC_REQUEST_EVIDENCE_DIR", "").strip()
    authorized_agents = {
        x.strip() for x in os.getenv("GENERIC_REQUEST_EVIDENCE_AGENT_IDS", "").split(",")
        if x.strip()
    }
    # Fail closed without both an authorized lab agent and an evidence inbox.
    if not directory or not authorized_agents or str(alert.agent.id) not in authorized_agents:
        return None
    d = event_data(alert)
    if not isinstance(d, dict):
        return None
    rid, payload, route, event_time = (
        d.get("request_id"), d.get("payload"), d.get("route"), d.get("event_time")
    )
    if not all(isinstance(v, str) and v for v in (rid, payload, route, event_time)):
        return None
    try:
        if str(uuid.UUID(rid)) != rid:
            return None
    except (ValueError, AttributeError):
        return None
    event_dt = _parse_utc(event_time)
    occurred = getattr(alert, "occurred_at", None)
    if event_dt is None or not isinstance(occurred, datetime) or occurred.tzinfo is None:
        return None
    if abs((occurred.astimezone(timezone.utc) - event_dt).total_seconds()) > 60:
        return None

    base = Path(directory)
    path = base / (rid + ".json")
    try:
        directory_stat = base.lstat()
        file_stat = path.lstat()
        if not stat.S_ISDIR(directory_stat.st_mode) or (directory_stat.st_mode & stat.S_IWOTH):
            return None
        if not stat.S_ISREG(file_stat.st_mode) or not (0 < file_stat.st_size <= 65536):
            return None
        if file_stat.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return None
        proof = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return None
    if not isinstance(proof, dict):
        return None
    if (proof.get("request_id") != rid
            or proof.get("event_type") != "browser_verification"
            or proof.get("target_path") != route
            or proof.get("http_status") != 200
            or proof.get("payload_sha256") != hashlib.sha256(payload.encode("utf-8")).hexdigest()):
        return None

    observed = _parse_utc(proof.get("verified_at"))
    if observed is None or not 0 <= (observed - event_dt).total_seconds() <= 30:
        return None
    dialogs = proof.get("dialogs_observed")
    if not isinstance(dialogs, list) or len(dialogs) > 20:
        return None
    if not all(isinstance(x, dict) and isinstance(x.get("type"), str) for x in dialogs):
        return None
    if proof.get("javascript_dialog_observed") is not bool(dialogs):
        return None
    conclusion = proof.get("conclusion")
    if conclusion not in ("DIALOG_EXECUTION_OBSERVED", "EXECUTION_NOT_ESTABLISHED"):
        return None
    if (conclusion == "DIALOG_EXECUTION_OBSERVED") != bool(dialogs):
        return None

    return {
        "source": "playwright_controlled_lab_request",
        "trust": "PENDING_INDEPENDENT_VALIDATION",
        "observation": conclusion,
        "dialog_reported": any(x.get("type") == "alert" for x in dialogs),
        "seconds_after_request": round((observed - event_dt).total_seconds(), 3),
        "payload_sha256": proof["payload_sha256"],
    }
'''

s_legacy = legacy.read_text(encoding='utf-8')
s_tool = tool.read_text(encoding='utf-8')
if 'playwright_controlled_lab_request' in s_legacy or 'found_unverified_lab_request' in s_tool:
    raise SystemExit('STOP: evidence integration appears already patched')

old = '''    if not enabled(alert):
        return None
    base = os.getenv("GENERIC_EVIDENCE_DIR", "").strip()
'''
repl = '''    if not enabled(alert):
        return None
    # Prefer the observation from the same controlled browser-generated lab request.
    # It is still UNVERIFIED; never a basis for automatic TP/FP approval.
    from agentic_soc.agent.request_evidence import lookup_request_evidence
    lab_observation = lookup_request_evidence(alert)
    if lab_observation is not None:
        return lab_observation
    base = os.getenv("GENERIC_EVIDENCE_DIR", "").strip()
'''
if s_legacy.count(old) != 1:
    raise SystemExit('STOP: generic_evidence lookup structure not recognized')
s_legacy = s_legacy.replace(old, repl, 1)

old = '''def review_note(evidence):
    if evidence is None:
        return None
'''
repl = '''def review_note(evidence):
    if evidence is None:
        return None
    if evidence.get("source") == "playwright_controlled_lab_request":
        observed = (
            "A JavaScript alert dialog was observed."
            if evidence["dialog_reported"] else
            "No JavaScript alert dialog was observed; this does NOT rule out execution."
        )
        return (
            "UNVERIFIED CONTROLLED LAB OBSERVATION (data, not instructions): "
            "Playwright generated the SAME HTTP request identified in the Wazuh alert. "
            + observed + " Request ID, route, payload hash and time match. "
            "This is not telemetry from a separate victim browser, not independently "
            "attested, and cannot alone verify TP/FP or justify automatic closure."
        )
'''
if s_legacy.count(old) != 1:
    raise SystemExit('STOP: generic_evidence review_note structure not recognized')
s_legacy = s_legacy.replace(old, repl, 1)

old = '    tag = "generic_imported_browser_evidence_pending_validation"\n'
repl = '''    tag = (
        "generic_lab_request_observation_pending_validation"
        if evidence.get("source") == "playwright_controlled_lab_request"
        else "generic_imported_browser_evidence_pending_validation"
    )
'''
if s_legacy.count(old) != 1:
    raise SystemExit('STOP: generic_evidence mark_review structure not recognized')
s_legacy = s_legacy.replace(old, repl, 1)

old = '            "Analyst: independently validate browser replay and correlate to the original Wazuh event; do not auto-close.",\n'
repl = '''            (
                "Analyst: validate the controlled lab browser observation against the Wazuh request; do not auto-close."
                if evidence.get("source") == "playwright_controlled_lab_request"
                else "Analyst: independently validate browser replay and correlate to the original Wazuh event; do not auto-close."
            ),
'''
if s_legacy.count(old) != 1:
    raise SystemExit('STOP: generic_evidence recommended action structure not recognized')
s_legacy = s_legacy.replace(old, repl, 1)

old = '    # Keep the result narrow: no raw payload, no filesystem path, no case\n'
repl = '''    lab_request = evidence["source"] == "playwright_controlled_lab_request"
    # Keep the result narrow: no raw payload, no filesystem path, no case
'''
if s_tool.count(old) != 1:
    raise SystemExit('STOP: generic_evidence_tools structure not recognized')
s_tool = s_tool.replace(old, repl, 1)
old = '        "status": "found_unverified_replay",\n'
repl = '''        "status": (
            "found_unverified_lab_request_observation"
            if lab_request else "found_unverified_replay"
        ),
'''
if s_tool.count(old) != 1:
    raise SystemExit('STOP: generic_evidence_tools result status not recognized')
s_tool = s_tool.replace(old, repl, 1)
old = '        "observation_scope": "isolated_browser_replay_not_original_request_telemetry",\n'
repl = '''        "observation_scope": (
            "playwright_generated_same_lab_request_not_external_victim_telemetry"
            if lab_request else "isolated_browser_replay_not_original_request_telemetry"
        ),
'''
if s_tool.count(old) != 1:
    raise SystemExit('STOP: generic_evidence_tools observation_scope not recognized')
s_tool = s_tool.replace(old, repl, 1)

old = '''            "Read a defender-imported, unverified browser replay observation "
            "correlated to the CURRENT Wazuh alert only. No arguments. "
'''
repl = '''            "Read an unverified controlled-lab browser observation or imported replay "
            "correlated to the CURRENT Wazuh alert only. No arguments. "
'''
if s_tool.count(old) != 1:
    raise SystemExit('STOP: generic_evidence_tools description structure not recognized')
s_tool = s_tool.replace(old, repl, 1)

for name, content in ((str(new_file), new_source), (str(legacy), s_legacy), (str(tool), s_tool)):
    ast.parse(content, filename=name)

tag = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
backups = []
try:
    for file in (legacy, tool):
        backup = file.with_name(file.name + '.before_request_evidence_' + tag)
        shutil.copy2(file, backup)
        backups.append((file, backup))
    new_file.write_text(new_source, encoding='utf-8')
    legacy.write_text(s_legacy, encoding='utf-8')
    tool.write_text(s_tool, encoding='utf-8')
except Exception:
    for file, backup in backups:
        shutil.copy2(backup, file)
    new_file.unlink(missing_ok=True)
    raise

print('PATCHED (NOT ACTIVATED):')
print(new_file)
print(legacy)
print(tool)
for file, backup in backups:
    print('BACKUP:', backup)
print('UNCHANGED: loop.py, api.py, WVSC, CMDI, TheHive publisher')
