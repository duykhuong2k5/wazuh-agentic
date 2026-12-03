#!/usr/bin/env python3
"""Install an opt-in TP evidence safety floor for CMDI Agent 006.

--check = exact-anchor dry run, --apply = backup and atomic install.
--restore = guarded rollback to a backup created by this script.
No restart or environment-variable change is performed.
"""
from __future__ import annotations

import argparse
import ast
from datetime import datetime, timezone
import os
from pathlib import Path
import shutil
import tempfile

ROOT = Path(__file__).resolve().parent
WVSC = ROOT / "src/agentic_soc/agent/wvsc.py"
GUARD = ROOT / "src/agentic_soc/agent/cmdi_tp_guard.py"
SOURCE = ROOT / "cmdi_tp_guard.py"
BACKUPS = Path.home() / "cmdi_v3_backups"
IMPORT_ANCHOR = "from agentic_soc.models import Alert, RiskLevel, Verdict\n"
NEW_IMPORT = "from agentic_soc.agent.cmdi_tp_guard import guard_tp_verdict\n"
BODY_ANCHOR = (
    "    if proposed.risk_level != RiskLevel.FALSE_POSITIVE:\n"
    "        return proposed\n"
)
BODY_NEW = (
    "    # V3 Stage 3B: off by default. DeepSeek still proposes risk; this only\n"
    "    # blocks lower risk when trusted CMDI audit shows an extra execve.\n"
    "    tp_guarded = guard_tp_verdict(alert, proposed, evidence_store)\n"
    "    if tp_guarded is not proposed:\n"
    "        return tp_guarded\n\n"
    + BODY_ANCHOR
)


def prepare() -> tuple[str, str, str]:
    if not (WVSC.is_file() and SOURCE.is_file()):
        raise RuntimeError("Missing WVSC source or bundled TP guard module")
    original = WVSC.read_text(encoding="utf-8")
    if GUARD.exists():
        raise RuntimeError("A TP guard module is already installed; no overwrite")
    if original.count(IMPORT_ANCHOR) != 1 or NEW_IMPORT in original:
        raise RuntimeError("WVSC import anchor mismatch or TP guard installed")
    if original.count(BODY_ANCHOR) != 1:
        raise RuntimeError("WVSC guard anchor changed; refusing unsafe patch")
    if ("def verify_verdict(" not in original
        or "analyst_attestation: AnalystAttestation | None = None" not in original
        or "wvsc_fp_guard:" not in original):
        raise RuntimeError("WVSC V1 protections missing; refusing to patch")
    if "CMDI_V3_LAB_AUTO_FP" in original or "lab_approval=" in original:
        raise RuntimeError("Unexpected existing FP automation; review manually")
    patched = original.replace(IMPORT_ANCHOR, IMPORT_ANCHOR + NEW_IMPORT, 1)
    patched = patched.replace(BODY_ANCHOR, BODY_NEW, 1)
    module = SOURCE.read_text(encoding="utf-8")
    ast.parse(patched, filename=str(WVSC))
    ast.parse(module, filename=str(GUARD))
    return original, patched, module


def _write_atomic(path: Path, value: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".stage3b_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(value)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def main() -> None:
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--check", action="store_true")
    group.add_argument("--apply", action="store_true")
    group.add_argument("--restore", metavar="BACKUP_DIR")
    args = parser.parse_args()

    if args.restore:
        backup = Path(args.restore).expanduser().resolve()
        if not backup.name.startswith("stage3b_tp_guard_"):
            raise SystemExit("Not a Stage 3B backup")
        for name in ("wvsc.py", "wvsc_patched.py", "guard_installed.py"):
            if not (backup / name).is_file():
                raise SystemExit("Incomplete backup")
        if (WVSC.read_bytes() != (backup / "wvsc_patched.py").read_bytes()
            or not GUARD.exists()
            or GUARD.read_bytes() != (backup / "guard_installed.py").read_bytes()):
            raise SystemExit("Current files differ; refusing to overwrite later changes")
        shutil.copy2(backup / "wvsc.py", WVSC)
        GUARD.unlink()
        print("STAGE3B RESTORED: original WVSC and removed guard. No restart.")
        return

    original, patched, module = prepare()
    print("PASS: WVSC V1 exact anchors verified; new guard and WVSC syntax valid")
    print("Scope: CMDI Agent 006; OFF by default; EXFIL, MCP, loop and prompt unchanged")
    if args.check:
        print("DRY RUN OK - no files changed")
        return

    backup = BACKUPS / ("stage3b_tp_guard_" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    backup.mkdir(parents=True, exist_ok=False)
    (backup / "wvsc.py").write_text(original, encoding="utf-8")
    (backup / "wvsc_patched.py").write_text(patched, encoding="utf-8")
    (backup / "guard_installed.py").write_text(module, encoding="utf-8")
    try:
        _write_atomic(GUARD, module)
        _write_atomic(WVSC, patched)
    except Exception:
        shutil.copy2(backup / "wvsc.py", WVSC)
        GUARD.unlink(missing_ok=True)
        raise
    print("PATCH APPLIED. BACKUP:", backup)
    print("TP guard is OFF until CMDI_V3_TP_GUARD_MODE is configured")
    print("No service restart performed; run regression first")


if __name__ == "__main__":
    main()
