#!/usr/bin/env python3
"""Narrow-scope CMDI WVSC v1 patch for Wazuh agentic SOC.

Targets ONLY Wazuh Agent 006 + rule IDs 100101..100104.
Preserves legacy audit MCP behaviour for other keys/agents and EXFIL rule 100201.

Usage from ~/wazuh-agentic-soc on Azure:
    python3 cmdi_wvsc_v1_safe_patch.py --check
    python3 cmdi_wvsc_v1_safe_patch.py --apply
    python3 cmdi_wvsc_v1_safe_patch.py --restore ~/cmdi_wvsc_backups/<dir>
No systemd restart is performed by this script.
"""

import argparse
import ast
from datetime import datetime, timezone
import difflib
import json
from pathlib import Path
import shutil
import sys

RULES = ('100101', '100102', '100103', '100104')


def one(s: str, old: str, new: str, label: str) -> str:
    count = s.count(old)
    if count != 1:
        raise ValueError(f'{label}: expected exactly one anchor, found {count}; NO files changed')
    return s.replace(old, new, 1)


def patch_mcp(s: str) -> str:
    s = one(s,
        'def search_indexer(body):\n',
        '''def search_indexer(body, index_pattern="wazuh-alerts-*"):
    # Fixed allowlist: do not accept user/LLM-provided index paths.
    if index_pattern not in ("wazuh-alerts-*", "wazuh-archives-*"):
        raise ValueError("Invalid Wazuh index pattern")
''', 'MCP index allowlist')
    s = one(s,
        'INDEXER_URL + "/wazuh-alerts-*/_search",',
        'INDEXER_URL + "/" + index_pattern + "/_search",',
        'MCP URL')
    s = one(s,
        '''    filters = [
        {"term": {"agent.id": agent_id}},
        {"term": {"rule.id": "80792"}},
        {"term": {"data.audit.euid": uid}},
''',
        '''    # CMDI Level 01 evidence lives in archives, not rule-80792 alerts.
    # Agent 006 is the Kali lab; all other agents retain legacy behaviour.
    is_lab_cmdi_evidence = agent_id == "006" and key == "cmdi_lab_exec"
    index_pattern = "wazuh-archives-*" if is_lab_cmdi_evidence else "wazuh-alerts-*"

    filters = [
        {"term": {"agent.id": agent_id}},
        {"term": {"data.audit.euid": uid}},
''', 'MCP select archives')
    s = one(s,
        '''    if key:
        filters.append({"term": {"data.audit.key": key}})
''',
        '''    if not is_lab_cmdi_evidence:
        filters.append({"term": {"rule.id": "80792"}})

    if key:
        if is_lab_cmdi_evidence:
            # This field/query combination was verified in Wazuh Dev Tools.
            filters.append({"match_phrase": {"data.audit.key": key}})
        else:
            filters.append({"term": {"data.audit.key": key}})
''', 'MCP legacy rule/key behaviour')
    s = one(s,
        '    response = search_indexer(body)\n',
        '    response = search_indexer(body, index_pattern=index_pattern)\n',
        'MCP search dispatch')
    s = one(s,
        '"index_pattern": "wazuh-alerts-*",',
        '"index_pattern": index_pattern,',
        'MCP provenance')
    s = one(s,
        '"Only events indexed as Wazuh alerts are searchable.",',
        '''("Only events indexed as Wazuh archives are searchable."
             if is_lab_cmdi_evidence else
             "Only events indexed as Wazuh alerts are searchable."),''',
        'MCP limitations')
    return s


def patch_audit_tool(s: str) -> str:
    s = one(s,
        '''    def handler(arguments, alert):
        try:
            # Use the alert timestamp, not the current time.
            end = alert.occurred_at.astimezone(timezone.utc)
''',
        '''    def handler(arguments, alert):
        try:
            # Only the four Kali CMDI lab rules use the new evidence source.
            is_lab_cmdi = (
                str(alert.agent.id) == "006"
                and str(alert.rule.id) in {"100101", "100102", "100103", "100104"}
            )
            end = alert.occurred_at.astimezone(timezone.utc)
            if is_lab_cmdi:
                # Execution can occur just after a Wazuh request alert.
                end += timedelta(seconds=10)
''', 'Agent CMDI scope/time')
    s = one(s,
        '''            user = arguments.get("user", "www-data")
            key = arguments.get("key", "audit-wazuh-c")
            command_filter = arguments.get(
                "command_filter", ""
            )
''',
        '''            # Prevent model-supplied parameters from silently excluding CMDI
            # evidence. Preserve every legacy default outside this lab scope.
            user = "www-data" if is_lab_cmdi else arguments.get("user", "www-data")
            key = "cmdi_lab_exec" if is_lab_cmdi else arguments.get("key", "audit-wazuh-c")
            command_filter = (
                "" if is_lab_cmdi else arguments.get("command_filter", "")
            )
''', 'Agent CMDI query parameters')
    return s


def patch_wvsc(s: str) -> str:
    s = one(s,
        '''        alert_time = alert.occurred_at.astimezone(timezone.utc)
        if not q_start or not q_end or q_start > q_end or q_end > alert_time:
            return seen, "invalid_or_future_query_window"
''',
        '''        alert_time = alert.occurred_at.astimezone(timezone.utc)
        is_lab_cmdi = (
            str(alert.agent.id) == "006"
            and str(alert.rule.id) in {"100101", "100102", "100103", "100104"}
        )
        # Preserve the original strict time bound for other workflows.
        maximum_end = alert_time + timedelta(seconds=10) if is_lab_cmdi else alert_time
        if not q_start or not q_end or q_start > q_end or q_end > maximum_end:
            return seen, "invalid_or_future_query_window"
        if is_lab_cmdi and (
            query.get("key") != "cmdi_lab_exec" or str(query.get("euid")) != "33"
        ):
            return seen, "cmdi_evidence_scope_mismatch"
''', 'WVSC scoped future bound')
    s = one(s,
        '''            if not event.get("document_id") or not event.get("source_index"):
                return seen, "missing_provenance"
            success = event.get("success")
''',
        '''            if not event.get("document_id") or not event.get("source_index"):
                return seen, "missing_provenance"
            if is_lab_cmdi and (
                not str(event.get("source_index", "")).startswith("wazuh-archives-")
                or str(event.get("euid")) != "33"
                or event.get("key") != "cmdi_lab_exec"
            ):
                return seen, "cmdi_event_provenance_mismatch"
            success = event.get("success")
''', 'WVSC provenance guard')
    return s


def patch_loop(s: str) -> str:
    s = one(s,
        'from dataclasses import dataclass\n',
        'from dataclasses import dataclass\nfrom typing import Any\n',
        'Loop typing')
    s = one(s,
        'from agentic_soc.agent.llm import LLMClient, Message, ToolCall\n',
        '''from agentic_soc.agent.evidence import capture_tool_result
from agentic_soc.agent.wvsc import verify_verdict
from agentic_soc.agent.llm import LLMClient, Message, ToolCall
''', 'Loop evidence imports')
    s = one(s,
        '''    context_notes: Sequence[str] = (),
) -> Verdict:
''',
        '''    context_notes: Sequence[str] = (),
    evidence_store: list[dict[str, Any]] | None = None,
) -> Verdict:
''', 'Loop optional evidence_store')
    s = one(s,
        '''            result = _dispatch(call, tools, alert)
            tool_calls_made += 1
''',
        '''            result = _dispatch(call, tools, alert)
            # Capture ONLY the actual registered tool result, never the LLM's
            # interpretation. Other rules do not allocate an evidence store.
            if evidence_store is not None:
                capture_tool_result(call.name, result, evidence_store)
            tool_calls_made += 1
''', 'Loop capture')
    s = one(s,
        '''    verdict = run_agent(alert, llm, tools, budget, context_notes=notes)
    if context is None:
        return verdict
    return context.apply_policies(alert, verdict)
''',
        '''    is_lab_cmdi = (
        str(alert.agent.id) == "006"
        and str(alert.rule.id) in {"100101", "100102", "100103", "100104"}
    )
    evidence_store: list[dict[str, Any]] | None = [] if is_lab_cmdi else None
    if is_lab_cmdi:
        verdict = run_agent(
            alert, llm, tools, budget,
            context_notes=notes, evidence_store=evidence_store,
        )
        # WVSC v1 is an FP guard, not a TP classifier.
        verdict = verify_verdict(alert, verdict, evidence_store)
    else:
        # Keep original call signature for EXFIL and all other scenarios.
        verdict = run_agent(alert, llm, tools, budget, context_notes=notes)
    if context is None:
        return verdict
    return context.apply_policies(alert, verdict)
''', 'Loop CMDI-only WVSC integration')
    return s


PATCHES = {
    'mcp_server': patch_mcp,
    'audit_tool': patch_audit_tool,
    'wvsc': patch_wvsc,
    'loop': patch_loop,
}


def target_paths(repo: Path, home: Path):
    return {
        'mcp_server': home / 'soc-audit-mcp/server.py',
        'audit_tool': repo / 'src/agentic_soc/agent/audit_mcp_tools.py',
        'wvsc': repo / 'src/agentic_soc/agent/wvsc.py',
        'loop': repo / 'src/agentic_soc/agent/loop.py',
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--check', action='store_true', help='Validate anchors and syntax, do not modify')
    group.add_argument('--apply', action='store_true', help='Backup and apply all four files')
    group.add_argument('--restore', metavar='BACKUP_DIR', help='Restore original four files')
    args = parser.parse_args()
    paths = target_paths(Path.cwd(), Path.home())

    if args.restore:
        backup = Path(args.restore).expanduser().resolve()
        manifest = json.loads((backup / 'manifest.json').read_text())
        for name, original in manifest.items():
            src = backup / f'{name}.py'
            dst = Path(original)
            if not src.is_file() or not dst.is_file():
                raise SystemExit(f'Restore failed: missing {src} or {dst}')
        for name, original in manifest.items():
            shutil.copy2(backup / f'{name}.py', Path(original))
            print('Restored:', original)
        return

    original = {}
    patched = {}
    for name, path in paths.items():
        if not path.is_file():
            raise SystemExit(f'Missing file: {path}')
        original[name] = path.read_text(encoding='utf-8')
        patched[name] = PATCHES[name](original[name])
        ast.parse(patched[name], filename=str(path))
    print('All 4 files: exact anchors found; new syntax validated.')
    for name in paths:
        diff = difflib.unified_diff(
            original[name].splitlines(), patched[name].splitlines(),
            fromfile=f'{name}/original', tofile=f'{name}/patched', lineterm=''
        )
        lines = list(diff)
        print(f'  {name}: {sum(1 for x in lines if x.startswith("+") and not x.startswith("+++"))} added, '
              f'{sum(1 for x in lines if x.startswith("-") and not x.startswith("---"))} removed')
    if args.check:
        print('DRY RUN OK - no files changed.')
        return

    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    backups_root = Path.home() / 'cmdi_wvsc_backups'
    backups_root.mkdir(parents=True, exist_ok=True)
    backup = backups_root / stamp
    backup.mkdir(mode=0o700)
    (backup / 'manifest.json').write_text(json.dumps({k: str(v) for k, v in paths.items()}, indent=2))
    for name, path in paths.items():
        shutil.copy2(path, backup / f'{name}.py')
    changed = []
    try:
        for name, path in paths.items():
            path.write_text(patched[name], encoding='utf-8')
            changed.append(name)
        for name, path in paths.items():
            ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
    except Exception:
        for name in changed:
            shutil.copy2(backup / f'{name}.py', paths[name])
        raise
    print('PATCH APPLIED. Backup directory:', backup)
    print('DO NOT restart service until offline tests pass.')


if __name__ == '__main__':
    main()
