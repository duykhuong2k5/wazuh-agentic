#!/usr/bin/env python3
"""Register a read-only evidence lookup agent tool without modifying CMDI/WVSC.

Run from the wazuh-agentic-soc repository root, after installing generic_evidence.
Creates backups, validates unique patch anchors and compiles before writing.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import shutil
import sys

ROOT = Path.cwd()
AGENT_DIR = ROOT / 'src' / 'agentic_soc' / 'agent'
API = ROOT / 'src' / 'agentic_soc' / 'api.py'
TOOL = AGENT_DIR / 'generic_evidence_tools.py'

MODULE = '''"""Read-only, opt-in imported-evidence lookup for the existing Agentic SOC tool loop.

The model cannot select an arbitrary alert: the dispatcher supplies the current
validated Wazuh alert. This tool does not run browser JavaScript, make network
requests, verify truth, classify incidents or perform response actions.
"""
from __future__ import annotations

import json
from typing import Any

from agentic_soc.agent.generic_evidence import lookup_evidence
from agentic_soc.agent.generic_triage import enabled
from agentic_soc.agent.tools import Tool


def _handler(arguments: dict[str, Any], alert) -> str:
    if not isinstance(arguments, dict) or arguments:
        return json.dumps({
            "tool_error": "no_arguments_allowed",
            "status": "invalid_request"
        })
    if not enabled(alert):
        return json.dumps({
            "status": "not_applicable",
            "basis": "event_type_not_enabled",
        })
    evidence = lookup_evidence(alert)
    if evidence is None:
        return json.dumps({
            "status": "not_found_or_invalid",
            "alert_id": str(alert.id),
            "interpretation": "Missing evidence is not evidence of safety or non-execution",
            "automatic_fp_approval": False,
        })
    # Keep the result narrow: no raw payload, no filesystem path, no case
    # descriptions or instructions from imported files are shown to the LLM.
    return json.dumps({
        "status": "found_unverified_replay",
        "alert_id": str(alert.id),
        "agent_id": str(alert.agent.id),
        "observation": evidence["observation"],
        "browser_dialog_reported": evidence["dialog_reported"],
        "seconds_after_request": evidence["seconds_after_request"],
        "payload_sha256": evidence["payload_sha256"],
        "provenance": evidence["source"],
        "trust": evidence["trust"],
        "observation_scope": "isolated_browser_replay_not_original_request_telemetry",
        "automatic_fp_approval": False,
        "independent_tp_confirmation": False,
        "interpretation": (
            "A reported dialog supports prioritizing an execution investigation, "
            "but is not independently verified. No reported dialog cannot prove no XSS."
        ),
    }, ensure_ascii=False)


def make_lookup_correlated_evidence_tool() -> Tool:
    return Tool(
        name="lookup_correlated_evidence",
        description=(
            "Read a defender-imported, unverified browser replay observation "
            "correlated to the CURRENT Wazuh alert only. No arguments. "
            "Do not infer a verified TP/FP, and do not suppress or close alerts. "
            "Use with other independently collected evidence."
        ),
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        handler=_handler,
    )
'''

if not API.is_file() or not (AGENT_DIR / 'generic_evidence.py').is_file():
    sys.exit('STOP: api.py or generic_evidence.py missing; use repository root')
if TOOL.exists():
    sys.exit('STOP: tool module already exists. Inspect before modifying.')

api = API.read_text(encoding='utf-8')
IMPORT_AT = 'from agentic_soc.agent.thehive_publisher import TheHivePublisher\n'
REGISTER_AT = '    if settings.indexer_url:\n'
IMPORT_NEW = 'from agentic_soc.agent.generic_evidence_tools import make_lookup_correlated_evidence_tool\n'
REGISTER_NEW = '    tools["lookup_correlated_evidence"] = make_lookup_correlated_evidence_tool()\n\n'

for name, anchor in [('import', IMPORT_AT), ('registry', REGISTER_AT)]:
    if api.count(anchor) != 1:
        sys.exit(f'STOP: {name} anchor not unique in api.py')
if ('make_lookup_correlated_evidence_tool' in api
        or 'lookup_correlated_evidence' in api):
    sys.exit('STOP: evidence tool registration already present')

new_api = api.replace(IMPORT_AT, IMPORT_AT + IMPORT_NEW, 1).replace(
    REGISTER_AT, REGISTER_NEW + REGISTER_AT, 1)

# Compile ALL patched outputs before making any changes.
compile(MODULE, str(TOOL), 'exec')
compile(new_api, str(API), 'exec')

stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
backup = API.with_name('api.py.before_evidence_tool_' + stamp)
shutil.copy2(API, backup)
try:
    TOOL.write_text(MODULE, encoding='utf-8')
    API.write_text(new_api, encoding='utf-8')
except Exception:
    shutil.copy2(backup, API)
    TOOL.unlink(missing_ok=True)
    raise
print('PATCHED (NOT ACTIVATED):')
print(TOOL)
print(API)
print('BACKUP:', backup)
print('NO CHANGES to CMDI, WVSC, loop.py or TheHive Publisher')
