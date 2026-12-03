#!/usr/bin/env python3
"""Create short-lived, operator-declared CMDI test context on the AI VM.

Run as root; never automatically approves FP or changes verdicts.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import sys

p = argparse.ArgumentParser()
p.add_argument('--operator', required=True, help='Operator identifier, e.g. soc-lab-owner')
p.add_argument('--authorization-ref', required=True, help='Tracking reference for this exercise')
p.add_argument('--minutes', type=int, default=5)
p.add_argument('--output', type=Path, default=Path('/etc/agentic-soc/cmdi-fp-lab-session.json'))
a = p.parse_args()
valid = re.compile(r'^[A-Za-z0-9_.:/ -]{3,120}$')
if os.geteuid() != 0:
    sys.exit('BLOCKED: run as root using sudo')
if not valid.fullmatch(a.operator) or not valid.fullmatch(a.authorization_ref):
    sys.exit('BLOCKED: operator and reference must be 3-120 simple characters')
if not 1 <= a.minutes <= 10:
    sys.exit('BLOCKED: time window must be 1-10 minutes')
if a.output.is_symlink() or (a.output.exists() and not a.output.is_file()):
    sys.exit('BLOCKED: output must be a regular file')
a.output.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
now = datetime.now(timezone.utc)
payload = {
    'version': 1, 'lab_only': True, 'operator_authorized': True,
    'operator': a.operator, 'authorization_ref': a.authorization_ref,
    'agent_id': '006', 'rules': ['100103', '100104'],
    'start_utc': now.isoformat(),
    'end_utc': (now + timedelta(minutes=a.minutes)).isoformat(),
    'notes': 'Operator declaration is not independent FP verification and is not trusted HTTP-to-process attribution.'
}
tmp = a.output.with_name(a.output.name + f'.{os.getpid()}.tmp')
fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o644)
try:
    with os.fdopen(fd, 'w', encoding='utf-8') as stream:
        json.dump(payload, stream, ensure_ascii=False, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, a.output)
except Exception:
    tmp.unlink(missing_ok=True)
    raise
print('AUTHORIZED LAB CONTEXT CREATED:', a.output)
print('UTC window:', payload['start_utc'], 'to', payload['end_utc'])
print('Scope: Agent 006 / Rule 100103,100104. No FP verified or suppression enabled.')
