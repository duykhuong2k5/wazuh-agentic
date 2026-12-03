"""Read-only controlled-lab browser observation matched to the CURRENT alert.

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
