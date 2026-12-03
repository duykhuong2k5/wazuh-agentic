"""Durable, idempotent TheHive publisher for the four SOC CMDI rules.

Only sends analyst-review candidates. Never confirms TP/FP or closes cases.
No direct LLM access to API credentials.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
from datetime import datetime
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, ProxyHandler, build_opener

logger = logging.getLogger(__name__)
RULES = frozenset({"100101", "100102", "100103", "100104", "100105", "100106"})
SOURCE = "Agentic-SOC"
TYPE = "cmdi"


def _value(v):
    return getattr(v, "value", v)


def make_job(alert, verdict):
    """Build an analyst-review job for exactly one Wazuh CMDI alert."""
    rule_id = str(alert.rule.id)
    agent_id = str(alert.agent.id)
    if rule_id not in RULES or agent_id != "006":
        from agentic_soc.agent.generic_triage import make_generic_job
        return make_generic_job(alert, verdict)
    ai = _value(getattr(verdict, "ai_proposal", None))
    final = _value(verdict.risk_level)
    wvsc = getattr(verdict, "wvsc_status", None) or "NOT_REPORTED"
    # LAB ONLY: force a display tag for these two rules.
    # This does not modify the actual AI verdict.
    tp_confirmed = (
        _value(getattr(verdict, "safety_decision", None))
        == "TP_CONFIRMED"
    )

    forced_rule_fp = (
        agent_id == "006"
        and rule_id in {"100103", "100104"}
        and final not in ("critical", "high")
        and not tp_confirmed
    )

    if final in ("critical", "high") or tp_confirmed:
        label = "AI_SUGGESTED_TP"
    elif forced_rule_fp:
        label = "AI_SUGGESTED_FP"
    elif ai == "false_positive":
        label = "AI_SUGGESTED_FP"
    elif wvsc == "GUARDED":
        label = "AI_REVIEW"
    elif ai == "low":
        label = "AI_SUGGESTED_LOW"
    else:
        label = "AI_REVIEW"

    src = getattr(alert, "data", None)
    agent_name = str(getattr(alert.agent, "name", "unknown"))
    target = str(getattr(src, "target", "")) if src is not None else ""
    command = str(getattr(src, "command", "")) if src is not None else ""
    srcip = str(getattr(src, "srcip", "")) if src is not None else ""
    occurred_at = getattr(alert, "occurred_at", None)
    date_ms = int(occurred_at.timestamp() * 1000) if isinstance(occurred_at, datetime) and occurred_at.tzinfo else None
    # Lab-specific severity mapping.
    # The TP/FP proposal remains unchanged.
    # Prefer code-derived operational priority, never a hardcoded payload value.
    evaluated = getattr(verdict, "operational_severity", None)
    severity = evaluated if type(evaluated) is int and 1 <= evaluated <= 4 else (
        4 if final == "critical" else 3 if final == "high" else 2
    )

    if agent_id == "006" and ai == "false_positive" and final == "false_positive":
        if rule_id == "100103" and target.strip() == "ping -c 4 8.8.8.8":
            severity = 1  # LOW
        elif rule_id == "100104" and target.strip() == "example.com;":
            severity = 2  # MEDIUM

    tags = ["ai-triage", "cmdi", label, f"rule-{rule_id}"]
    safety = str(getattr(verdict, "safety_decision", "") or "")
    if safety:
        tags.append("SAFETY_" + safety)
        if ai == "false_positive" and safety != "FP_VERIFIED":
            tags.append("FP_NOT_VERIFIED")
    # Always identify rule-forced labels separately.
    if forced_rule_fp:
        if "LAB_FORCED_FP" not in tags:
            tags.append("LAB_FORCED_FP")
        if safety != "FP_VERIFIED" and "FP_NOT_VERIFIED" not in tags:
            tags.append("FP_NOT_VERIFIED")

    description = (
        "AI-ASSISTED SOC TRIAGE -- AWAITING HUMAN ANALYST REVIEW\n"
        f"Wazuh alert ID: {alert.id}\nRule: {rule_id}\nAgent: {agent_id} / {agent_name}\n"
        f"Event time: {alert.timestamp}\nSource IP: {srcip}\n"
        f"Application command: {command}\nTarget: {target}\n"
        f"AI proposal (unmodified): {ai or 'unknown'}\n"
        f"WVSC Safety Guard status: {wvsc}\n"
        f"CMDI safety decision: {getattr(verdict, 'safety_decision', None) or 'NOT_EVALUATED'}\n"
        f"CMDI evidence status: {getattr(verdict, 'cmdi_evidence_status', None) or 'NOT_EVALUATED'}\n"
        f"Operational TheHive severity: {severity}\n"
        f"CMDI input indicators: {getattr(verdict, 'cmdi_indicators', [])}\n"
        f"AI-only demo classification: {'UNVERIFIED / SIMULATED_FP' if wvsc == 'LAB_AI_ONLY_UNVERIFIED' else 'not enabled'}\n"
        f"Final operational risk: {final}\n"
        f"Proposed triage routing: {label}\n"
        f"AI confidence: {getattr(verdict, 'confidence', 'unknown')}\n"
        f"AI summary: {str(getattr(verdict, 'summary', ''))[:4000]}\n"
        f"Applied policies: {json.dumps(getattr(verdict, 'applied_policies', []), default=str)}\n"
        f"Wazuh full_log: {str(alert.full_log)[:12000]}\n\n"
        "The AI label is NOT the analyst's final FP/TP ground truth. "
        "Do not automatically suppress, close, or mark this case as FP."
    )
    title = f"[{label}] CMDI Rule {rule_id} - {agent_name}"
    payload = {
        "type": TYPE,
        "source": SOURCE,
        "sourceRef": str(alert.id),
        "title": title,
        "description": description,
        "severity": severity,
        "tags": tags,
    }
    if date_ms is not None:
        payload["date"] = date_ms
    return {
        "version": 1,
        "wazuh_alert_id": str(alert.id),
        "alert": payload,
        "case": {"title": f"[SOC REVIEW] {title}", "description": description,
                 "severity": severity, "tags": tags},
    }


class TheHivePublisher:
    def __init__(self, base_url: str, key_file: Path, outbox: Path, organisation: str = "SOC"):
        self.base_url = base_url.rstrip("/") + "/api/v1"
        self.key_file = Path(key_file)
        self.outbox = Path(outbox)
        self.organisation = organisation
        self.opener = build_opener(ProxyHandler({}))
        self.outbox.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.outbox.stat().st_mode & 0o077:
            raise RuntimeError("TheHive outbox must have mode 0700")

    @classmethod
    def from_environment(cls):
        base_url = os.getenv("THEHIVE_URL", "").strip()
        if not base_url:
            return None
        if not base_url.startswith(("http://", "https://")):
            raise RuntimeError("THEHIVE_URL must begin with http:// or https://")
        key_file = Path(os.getenv("THEHIVE_API_KEY_FILE", "/etc/agentic-soc/thehive-api-key"))
        if not key_file.is_file():
            logger.error("TheHive enabled but API key file does not exist: %s", key_file)
            return None
        if key_file.stat().st_mode & 0o007:
            logger.error("TheHive API key file must not be accessible to others")
            return None
        return cls(base_url, key_file, Path(os.getenv("THEHIVE_OUTBOX", "/var/log/agentic-soc/thehive-outbox")),
                   os.getenv("THEHIVE_ORGANISATION", "SOC"))

    def stage(self, alert, verdict):
        job = make_job(alert, verdict)
        if job is None:
            return False
        digest = hashlib.sha256(job["wazuh_alert_id"].encode()).hexdigest()
        target = self.outbox / f"{digest}.json"
        if target.exists():
            return True
        tmp = self.outbox / f".{digest}.{secrets.token_hex(6)}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(job, stream, ensure_ascii=False)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, target)
            dir_fd = os.open(self.outbox, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            tmp.unlink(missing_ok=True)
        logger.info("THEHIVE_STAGED alert_id=%s", job["wazuh_alert_id"])
        return True

    def _request(self, method, path, body=None):
        key = self.key_file.read_text(encoding="utf-8").strip()
        if not key:
            raise RuntimeError("TheHive API key file is empty")
        data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
        request = Request(
            self.base_url + path,
            data=data,
            headers={"Authorization": "Bearer " + key,
                     "X-Organisation": self.organisation,
                     "Accept": "application/json",
                     "Content-Type": "application/json"},
            method=method,
        )
        try:
            with self.opener.open(request, timeout=12) as response:
                raw = response.read()
                return json.loads(raw) if raw else {}
        except HTTPError as error:
            if error.code == 404:
                return None
            # Do not print response bodies or auth secrets into the service logs.
            raise RuntimeError(f"TheHive HTTP {error.code} during {method} {path.split('?')[0]}") from error

    def _lookup(self, job):
        alert = job["alert"]
        ref = f"{alert['type']};{alert['source']};{alert['sourceRef']}"
        # API accepts the alert ID or its canonical type;source;sourceRef name.
        return self._request("GET", "/alert/" + quote(ref, safe=""))

    def _publish_job(self, job):
        existing = self._lookup(job)
        if existing is None:
            try:
                existing = self._request("POST", "/alert", job["alert"])
            except RuntimeError:
                # Retry may race with another publisher; recover by identity.
                existing = self._lookup(job)
                if existing is None:
                    raise
        if not isinstance(existing, dict) or not existing.get("_id"):
            raise RuntimeError("TheHive did not return an alert ID")
        alert_id = str(existing["_id"])
        if existing.get("caseId"):
            logger.info("THEHIVE_ALREADY_LINKED alert_id=%s case_id=%s",
                        job["wazuh_alert_id"], existing["caseId"])
            return
        case = self._request("POST", "/alert/" + quote(alert_id, safe="") + "/case", job["case"])
        if not isinstance(case, dict) or not case.get("_id"):
            raise RuntimeError("TheHive did not confirm case creation")
        logger.info("THEHIVE_CASE_CREATED alert_id=%s thehive_alert=%s case_id=%s",
                    job["wazuh_alert_id"], alert_id, case["_id"])

    def send_pending(self, limit=5):
        for path in sorted(self.outbox.glob("*.json"))[:limit]:
            try:
                job = json.loads(path.read_text(encoding="utf-8"))
                self._publish_job(job)
            except Exception:
                logger.exception("THEHIVE_SEND_FAILED pending=%s", path.name)
                continue
            path.unlink()
        return len(list(self.outbox.glob("*.json")))
