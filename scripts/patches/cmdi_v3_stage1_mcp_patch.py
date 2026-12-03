#!/usr/bin/env python3
"""Narrow-scope V3 stage 1: preserve original Wazuh evidence and decode sh -c.

Run from ~/wazuh-agentic-soc after existing CMDI WVSC V1 patch:
  python3 cmdi_v3_stage1_mcp_patch.py --check
  python3 cmdi_v3_stage1_mcp_patch.py --apply
  python3 cmdi_v3_stage1_mcp_patch.py --restore BACKUP_PATH

Touches ONLY ~/soc-audit-mcp/server.py, no service restart, no classification.
"""
from __future__ import annotations
import argparse, ast, difflib, os, shutil, sys
from pathlib import Path
from datetime import datetime, timezone


def replace_once(src: str, old: str, new: str, what: str) -> str:
    found=src.count(old)
    if found!=1:
        raise ValueError(f'{what}: expected one exact anchor; got {found}. No changes made.')
    return src.replace(old,new,1)


HELPER = r'''
def _cmdi_shell_from_full_log(full_log: str) -> str | None:
    """Decode audit EXECVE a2 of `sh -c`; preserve data as untrusted evidence.

    Audit event rendering can omit execve.a2 from indexed structured data while
    retaining it as hexadecimal in full_log. NEVER infer a command from history.
    Does not classify maliciousness and returns None if the source is ambiguous.
    """
    if not isinstance(full_log, str) or len(full_log) > 100000:
        return None
    start = full_log.find("type=EXECVE msg=")
    if start < 0:
        return None
    section = full_log[start:]
    for delim in (" type=CWD ", " type=PATH ", " type=PROCTITLE ", "\x1d"):
        section = section.split(delim, 1)[0]
    if not re.search(r'(?:^|\s)a0="?sh"?(?=\s|$)', section):
        return None
    if not re.search(r'(?:^|\s)a1="?-c"?(?=\s|$)', section):
        return None
    match = re.search(r'(?:^|\s)a2=(?:"([^"\n]{0,4096})"|([0-9a-fA-F]{2,8192}))(?=\s|$)', section)
    if match is None:
        return None
    if match.group(1) is not None:
        return match.group(1)
    try:
        value = bytes.fromhex(match.group(2)).decode('utf-8', 'strict')
    except (ValueError, UnicodeDecodeError):
        return None
    return value if len(value) <= 4096 and '\x00' not in value else None

'''


def patch(src: str) -> str:
    # Existing CMDI WVSC V1 marker must be present. Do not run on unpatched MCP.
    if 'is_lab_cmdi_evidence = agent_id == "006" and key == "cmdi_lab_exec"' not in src:
        raise ValueError('Expected CMDI WVSC V1 routing not found; no changes')
    if 'def _cmdi_shell_from_full_log' in src or '"shell_command": shell_command' in src:
        raise ValueError('Stage 1 already applied; no changes')
    src=replace_once(src, '@mcp.tool()\ndef query_audit_events(', HELPER+'@mcp.tool()\ndef query_audit_events(', 'decode helper')
    src=replace_once(src,
        '''        "_source": [
            "timestamp",
            "agent",
            "rule.id",
            "data.audit",
        ],''',
        '''        "_source": [
            "timestamp",
            "agent",
            "rule.id",
            "data.audit",
        ] + (["full_log"] if is_lab_cmdi_evidence else []),''',
        'index source restriction')
    src=replace_once(src,
        '''        argv = [str(v) for v in argv if v is not None]

        searchable = ''',
        '''        argv = [str(v) for v in argv if v is not None]

        # CMDI lab ONLY: decode the actual `sh -c` argument from the SAME
        # archived document, never from previous alerts or a model response.
        shell_command = None
        if (
            is_lab_cmdi_evidence
            and audit.get("command") == "sh"
            and execve.get("a1") == "-c"
        ):
            shell_command = _cmdi_shell_from_full_log(src.get("full_log", ""))
            if shell_command is not None and len(argv) == 2:
                argv.append(shell_command)

        searchable = ''',
        'decode in event iterator')
    src=replace_once(src,
        '''            "argv": argv,
            "cwd": audit.get("cwd"),''',
        '''            "argv": argv,
            "shell_command": shell_command if is_lab_cmdi_evidence else None,
            "cwd": audit.get("cwd"),''',
        'evidence output')
    ast.parse(src)
    return src


def main() -> int:
    p=argparse.ArgumentParser()
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--check',action='store_true')
    g.add_argument('--apply',action='store_true')
    g.add_argument('--restore',metavar='BACKUP_FILE')
    p.add_argument('--server',type=Path, default=Path.home()/'soc-audit-mcp/server.py')
    a=p.parse_args()
    target=a.server.expanduser().resolve()
    if a.restore:
        origin=Path(a.restore).expanduser().resolve()
        if not target.exists() or not origin.is_file():
            raise SystemExit('Restore aborted: source or target missing')
        ast.parse(origin.read_text())
        shutil.copy2(origin,target)
        print(f'RESTORED: {target} from {origin}')
        return 0
    if not target.is_file():
        raise SystemExit(f'Missing server.py: {target}')
    before=target.read_text()
    after=patch(before)
    delta=list(difflib.unified_diff(before.splitlines(),after.splitlines()))
    print('MCP V3 STAGE 1: exact anchors and Python syntax OK')
    print('Changed lines: +%d / -%d' % (sum(line.startswith('+') and not line.startswith('+++') for line in delta), sum(line.startswith('-') and not line.startswith('---') for line in delta)))
    if a.check:
        print('DRY RUN OK - no files changed')
        return 0
    backupdir=Path.home()/'cmdi_v3_backups'/('stage1_mcp_'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ'))
    backupdir.mkdir(parents=True,exist_ok=False)
    saved=backupdir/'server.py'
    shutil.copy2(target,saved)
    tmp=target.with_name('server.py.v3_stage1.tmp')
    if tmp.exists():
        raise SystemExit('Temporary file already exists; manual inspection required')
    try:
        tmp.write_text(after)
        os.chmod(tmp,target.stat().st_mode)
        os.replace(tmp,target)
    finally:
        if tmp.exists(): tmp.unlink()
    print('PATCH APPLIED, BACKUP:',saved)
    print('NO service restart performed. Run stage1 regression before any live test.')
    return 0


if __name__=='__main__':
    try: sys.exit(main())
    except (ValueError,SyntaxError,OSError) as e:
        print('SAFE ABORT:',e,file=sys.stderr)
        sys.exit(1)
