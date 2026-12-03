#!/usr/bin/env python3
"""Offline source regression for scoped MCP V3 stage 1: no imports/network."""
import ast, re, argparse
from pathlib import Path

def check(server: Path):
    src=server.read_text()
    tree=ast.parse(src)
    helper=next((n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='_cmdi_shell_from_full_log'),None)
    assert helper is not None, 'Stage 1 decode helper missing'
    isolated=ast.Module(body=[helper],type_ignores=[])
    scope={'re':re}
    exec(compile(ast.fix_missing_locations(isolated),'<verified-helper>','exec'),scope)
    decode=scope['_cmdi_shell_from_full_log']
    def log(cmd):
        return ('type=SYSCALL misc type=EXECVE msg=audit(1794504391.043:654): '
            'argc=3 a0="sh" a1="-c" a2='+cmd.encode().hex()+' type=CWD msg=audit(1): cwd="/var/www/html"')
    samples=[
        'timeout 10 ping -c 4 example.com; 2>&1',
        'timeout 10 ping -c 4 ping -c 4 8.8.8.8 2>&1',
        'timeout 10 ping -c 4 127.0.0.1; /usr/bin/id 2>&1',
        'timeout 10 ping -c 4 127.0.0.1; cat /secret.txt 2>&1',
    ]
    for cmd in samples:
        assert decode(log(cmd))==cmd, f'Wrong shell decode: {cmd}'
    print('PASS: both FP + TP-like shell commands decoded without classification')
    assert decode('type=EXECVE msg=audit(1): argc=3 a0="sh" a1="-c" a2=zzzz type=CWD') is None
    assert decode('type=EXECVE msg=audit(1): argc=3 a0="id" a1="-c" a2=74657374 type=CWD') is None
    print('PASS: ambiguous/non-sh command fails closed')
    assert '"full_log"] if is_lab_cmdi_evidence else []' in src
    assert '"shell_command": shell_command if is_lab_cmdi_evidence else None' in src
    assert 'is_lab_cmdi_evidence = agent_id == "006" and key == "cmdi_lab_exec"' in src
    assert '"wazuh-alerts-*", "wazuh-archives-*"' in src
    print('PASS: archives-only payload expansion; legacy EXFIL index path kept')
    print('ALL STAGE-1 OFFLINE CHECKS PASSED')

if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--server',type=Path,default=Path.home()/'soc-audit-mcp/server.py')
    args=p.parse_args()
    check(args.server.expanduser())
