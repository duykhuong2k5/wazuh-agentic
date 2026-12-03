"""Human-declared, time-bounded CMDI LAB context for AI proposals only.

Never an independent FP approval. Never weakens WVSC/TP Guard or auto-suppresses.
The alert and user input cannot create a session; only the defender-owned local
configuration may do so. Designed for the existing Kali ping-wrapper LAB.
"""
from __future__ import annotations

import json
import logging
import os
import re
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)
SESSION_PATH = Path(os.getenv("CMDI_LAB_SESSION_FILE", "/etc/agentic-soc/cmdi-fp-lab-session.json"))
SCOPED = frozenset({"100103", "100104"})
_VALID_TEXT = re.compile(r"^[A-Za-z0-9_.:/ -]{3,120}$")


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d.astimezone(timezone.utc) if d.tzinfo else None


def _read_config(path: Path) -> dict[str, Any] | None:
    try:
        if path.is_symlink():
            return None
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or info.st_size > 8192:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, UnicodeError, ValueError):
        return None


def session_notes(alert: Any, *, path: Path | None = None) -> list[str]:
    """Return trusted declared authorization context for a narrow lab time window.

    The signed-off session does not establish which human sent an individual
    request, nor certify that the monitored process was harmless. Evidence and
    the rule detection objective must still be evaluated by AI and WVSC.
    """
    try:
        if str(alert.agent.id) != "006" or str(alert.rule.id) not in SCOPED:
            return []
        if str(getattr(alert.data, "command", "")) != "ping":
            return []
        target = getattr(alert.data, "target", None)
        if not isinstance(target, str) or not target or len(target) > 1024:
            return []
        when = alert.occurred_at
        if not isinstance(when, datetime) or when.tzinfo is None:
            return []
        data = _read_config(path or SESSION_PATH)
        if not data or data.get("version") != 1 or data.get("lab_only") is not True:
            return []
        if data.get("operator_authorized") is not True or data.get("agent_id") != "006":
            return []
        start, end = _parse_time(data.get("start_utc")), _parse_time(data.get("end_utc"))
        if not start or not end or end <= start or end - start > timedelta(minutes=10):
            return []
        if not start <= when.astimezone(timezone.utc) <= end:
            return []
        operator = data.get("operator")
        ticket = data.get("authorization_ref")
        if not all(isinstance(v, str) and _VALID_TEXT.fullmatch(v) for v in (operator, ticket)):
            return []
        rules = data.get("rules")
        if not isinstance(rules, list) or not rules or set(rules) != SCOPED:
            return []
        # Do not trust request fields as authorization evidence; rule scope is a
        # restriction on an operator-owned declaration, not attribution.
        rule = str(alert.rule.id)
        scenario = (
            "target-only ping field accidentally receives full ping syntax"
            if rule == "100103" else
            "a terminal semicolon in a hostname input during a sanctioned test"
        )
        logger.info("CMDI_LAB_SESSION_CONTEXT alert_id=%s rule=%s ref=%s",
                    alert.id, rule, ticket)
        return [
            "LAB OPERATOR DECLARATION (NOT AUTOMATIC FP APPROVAL): "
            f"operator={operator}; authorization_ref={ticket}; "
            f"authorized_window={start.isoformat()}..{end.isoformat()}; "
            "this is an isolated, time-limited benign-intent teaching exercise "
            f"of the scenario class: {scenario}. This does NOT authenticate the "
            "individual request, nor prove lack of attempted injection or successful execution.",
            "SOC policy for this exercise distinguishes 'regex matched' from "
            "'actionable unauthorized incident'; a correct shell-syntax regex "
            "may correspond to an operationally non-actionable training event. "
            "The shell separator may still represent an injection ATTEMPT. "
            "If the rule's objective is detecting attempts, classify a real "
            "attempt as TP even when the activity is authorized or failed.",
            "If corroborating current HTTP/audit evidence supports the declared "
            "benign scenario and no contradictory threat evidence exists, the "
            "model MAY suggest false_positive at the SOC incident triage level; "
            "otherwise choose medium/high and review. No auto-close, no suppress, "
            "no claim of independently verified FP."
        ]
    except (AttributeError, TypeError, ValueError):
        return []
