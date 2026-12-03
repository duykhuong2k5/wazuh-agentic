#!/usr/bin/env python3
"""Apply/inspect/restore the stage-2 observational CMDI correlation patch.

No network operations; does not restart services. Exact-anchor check prevents
patching an unrecognized loop.py. Backups preserve original source bytes.
"""
from __future__ import annotations

import argparse
import ast
import os
from pathlib import Path
import shutil
import tempfile
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parent
LOOP = ROOT / "src/agentic_soc/agent/loop.py"
CORR = ROOT / "src/agentic_soc/agent/cmdi_evidence_correlator.py"
SOURCE = ROOT / "cmdi_evidence_correlator.py"
BACKUP_ROOT = Path.home() / "cmdi_v3_backups"

IMPORT_ANCHOR = "from agentic_soc.agent.evidence import capture_tool_result\n"
IMPORT_ADD = "from agentic_soc.agent.cmdi_evidence_correlator import annotate_cmdi_tool_message\n"
BODY_ANCHOR = '            messages.append(Message(role="tool", content=result, tool_call_id=call.id))\n'
BODY_REPLACEMENT = '''            # Stage-2 changes ONLY the LLM-facing tool message. Evidence Store
            # above has already captured the unmodified registered MCP result.
            tool_message = result
            if evidence_store is not None:
                tool_message = annotate_cmdi_tool_message(alert, call.name, result)
            messages.append(Message(role="tool", content=tool_message, tool_call_id=call.id))
'''


def _prepare() -> tuple[str, str]:
    if not LOOP.is_file() or not SOURCE.is_file():
        raise RuntimeError("Missing loop.py or bundled cmdi_evidence_correlator.py")
    original = LOOP.read_text()
    if CORR.exists():
        raise RuntimeError("cmdi_evidence_correlator.py already exists; refusing overwrite")
    if original.count(IMPORT_ANCHOR) != 1 or IMPORT_ADD in original:
        raise RuntimeError("Import anchor mismatch or stage-2 already applied")
    if original.count(BODY_ANCHOR) != 1:
        raise RuntimeError("Tool-message anchor mismatch or stage-2 already applied")
    patched = original.replace(IMPORT_ANCHOR, IMPORT_ANCHOR + IMPORT_ADD, 1)
    patched = patched.replace(BODY_ANCHOR, BODY_REPLACEMENT, 1)
    module = SOURCE.read_text()
    ast.parse(patched, filename=str(LOOP))
    ast.parse(module, filename=str(CORR))
    # Guard critical code paths and input scope from accidental replacement.
    for marker in ('"100201"', 'verify_verdict(alert, verdict, evidence_store)',
                   'capture_tool_result(call.name, result, evidence_store)',
                   '"100101", "100102", "100103", "100104"',
                   'CMDI_FP_EMPTY_FINAL_RETRY'):
        if marker not in patched:
            raise RuntimeError(f"Required legacy marker missing: {marker}")
    return original, patched


def _atomic(path: Path, contents: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".stage2_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf8") as out:
            out.write(contents)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main() -> None:
    p = argparse.ArgumentParser()
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--check", action="store_true")
    g.add_argument("--apply", action="store_true")
    g.add_argument("--restore", metavar="BACKUP_DIR")
    args = p.parse_args()
    if args.restore:
        back = Path(args.restore).expanduser().resolve()
        original = back / "loop.py"
        if not original.is_file() or not back.name.startswith("stage2_corr_"):
            raise SystemExit("Invalid stage-2 backup directory")
        # Restore only if the scoped version is still installed; avoid overwriting later user changes.
        if not LOOP.exists() or IMPORT_ADD not in LOOP.read_text():
            raise SystemExit("Stage-2 import absent: refusing unsafe restore")
        if LOOP.read_bytes() != (back / "loop_patched.py").read_bytes():
            raise SystemExit("loop.py changed since apply: refusing unsafe restore")
        if not CORR.exists() or CORR.read_bytes() != (back / "correlator_installed.py").read_bytes():
            raise SystemExit("Correlator changed or missing: refusing unsafe restore")
        shutil.copy2(original, LOOP)
        CORR.unlink(missing_ok=True)
        print("RESTORED original loop.py and removed stage-2 correlator. No restart.")
        return
    original, patched = _prepare()
    print("STAGE2: exact anchors found; both Python modules AST-valid")
    print("Legacy EXFIL budget, FP retry and WVSC invocation retained")
    if args.check:
        print("DRY RUN OK - no files changed")
        return
    back = BACKUP_ROOT / ("stage2_corr_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    back.mkdir(parents=True, exist_ok=False)
    (back / "loop.py").write_text(original)
    (back / "loop_patched.py").write_text(patched)
    shutil.copy2(SOURCE, back / "correlator_installed.py")
    try:
        _atomic(CORR, SOURCE.read_text())
        _atomic(LOOP, patched)
    except Exception:
        shutil.copy2(back / "loop.py", LOOP)
        CORR.unlink(missing_ok=True)
        raise
    print("PATCH APPLIED. BACKUP:", back)
    print("No service restarted; run offline regression before restarting.")


if __name__ == "__main__":
    main()
