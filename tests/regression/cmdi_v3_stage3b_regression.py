#!/usr/bin/env python3
"""Offline tests for CMDI TP guard and WVSC integration; no network/services."""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from agentic_soc.models import Alert, RiskLevel, Verdict
from agentic_soc.agent.cmdi_tp_guard import inspect_extra_exec, guard_tp_verdict
from agentic_soc.agent.wvsc import verify_verdict

T0 = datetime(2026, 11, 13, 20, 49, 26, 980000, tzinfo=timezone.utc)


def alert(target, rid="100101", agent_id="006"):
    return Alert.model_validate({
        "id": "regression_alert",
        "timestamp": T0.isoformat(),
        "rule": {"id":rid, "level":10, "description":"CMDI lab regression"},
        "agent": {"id":agent_id, "name":"kali"},
        "data": {"command":"ping", "target":target, "srcip":"172.25.0.1"},
    })


def ev(cmd,pid,ppid,ms,audit_id,argv,success="yes"):
    return {
        "agent_id":"006", "timestamp":(T0+timedelta(milliseconds=ms)).isoformat(),
        "source_index":"wazuh-archives-4.x-2026.11.13",
        "document_id":"testdoc-"+str(audit_id), "audit_event_id":str(audit_id),
        "euid":"33", "key":"cmdi_lab_exec", "command":cmd,
        "pid":str(pid),"ppid":str(ppid), "success":success, "argv":argv,
        "shell_command":argv[2] if cmd=="sh" and len(argv)>2 else None,
    }


def rec(target, extra=None):
    shell = f"timeout 10 ping -c 4 {target} 2>&1"
    events = [
        ev("sh", 25222, 3365, 6, 539, ["sh","-c",shell]),
        ev("timeout", 25223, 25222, 7, 540,
           ["timeout","10","ping","-c","4", "8.8.8.8"]),
    ]
    if extra:
        events.append(ev(extra,25262,25222,4036,546,[extra, "-lia", "/"] if extra=="ls" else [extra]))
    return [{
        "tool":"query_audit_events", "status":"found",
        "query":{
            "agent_id":"006", "euid":"33", "key":"cmdi_lab_exec",
            "command_filter":"", "time_from":(T0-timedelta(minutes=2)).isoformat(),
            "time_to":(T0+timedelta(seconds=10)).isoformat(),
        },
        "reported_total":len(events),"events":events,
    }]


def verdict(risk):
    return Verdict(
        risk_level=risk,confidence=0.6,summary="Model proposed risk",
        root_cause="Model assessed available evidence",
        recommended_actions=["Review incident"],
    )


def check(condition, reason):
    if not condition:
        raise AssertionError(reason)


orig = os.environ.get("CMDI_V3_TP_GUARD_MODE")
try:
    tp = alert("8.8.8.8; ls -lia /")
    tp_records = rec("8.8.8.8; ls -lia /", "ls")
    # Multiple identical MCP calls should not fabricate multiple shells.
    duplicate = deepcopy(tp_records) + deepcopy(tp_records)
    finding = inspect_extra_exec(tp, duplicate)
    check(finding.status=="confirmed_extra_exec" and finding.unexpected_event_ids==("546",), finding)

    os.environ["CMDI_V3_TP_GUARD_MODE"]="shadow"
    result=verify_verdict(tp,verdict(RiskLevel.MEDIUM),duplicate)
    check(result.risk_level == RiskLevel.MEDIUM and not result.applied_policies,
          "Shadow must not alter MEDIUM")

    os.environ["CMDI_V3_TP_GUARD_MODE"]="enforce"
    result=verify_verdict(tp,verdict(RiskLevel.MEDIUM),duplicate)
    check(result.risk_level==RiskLevel.HIGH
          and "wvsc_v3_extra_exec_tp_floor" in result.applied_policies,
          "Confirmed TP not protected")
    result=verify_verdict(tp,verdict(RiskLevel.CRITICAL),duplicate)
    check(result.risk_level==RiskLevel.CRITICAL, "Critical must be preserved")
    result=verify_verdict(tp,verdict(RiskLevel.FALSE_POSITIVE),duplicate)
    check(result.risk_level==RiskLevel.HIGH, "Verified extra exec must override FP proposal")
    print("PASS: verified extra exec is protected, duplicates deduplicated, shadow non-mutating")

    for target,rid in (("ping -c 4 8.8.8.8","100103"),("example.com;","100104"),
                       ("example.org;","100104")):
        fp=alert(target,rid)
        fp_rec=rec(target)
        check(inspect_extra_exec(fp,fp_rec).status=="no_confirmed_extra_exec", target)
        result=verify_verdict(fp,verdict(RiskLevel.LOW),fp_rec)
        check(result.risk_level==RiskLevel.LOW,"FP candidate must keep LLM LOW")
        # No trusted attestation: existing WVSC v1 blocks automatic FP.
        result=verify_verdict(fp,verdict(RiskLevel.FALSE_POSITIVE),fp_rec)
        check(result.risk_level==RiskLevel.MEDIUM, "Unverified FP incorrectly auto-approved")
    print("PASS: two known FP patterns and unseen candidate preserve AI judgement; no auto-FP")

    # A different command also works: not a hardcoded ls/cat whitelist.
    unknown = alert("8.8.8.8; id", "100103")
    check(inspect_extra_exec(unknown, rec("8.8.8.8; id", "id")).status=="confirmed_extra_exec",
          "Unexpected command program not recognized")
    # A historical ls from another shell's PPID is not attributable to request.
    wrong_parent=rec("example.com;", "ls")
    wrong_parent[0]["events"][-1]["ppid"]="99999"
    check(inspect_extra_exec(alert("example.com;","100104"),wrong_parent).status=="no_confirmed_extra_exec",
          "Unlinked historical command incorrectly promoted")
    print("PASS: generic extra process detection; unrelated historical execution excluded")

    variants=[]
    v=rec("8.8.8.8; ls -lia /", "ls");v[0]["status"]="partial";variants.append(v)
    v=rec("8.8.8.8; ls -lia /", "ls");v[0]["events"][-1]["source_index"]="wazuh-alerts-4.x";variants.append(v)
    v=rec("8.8.8.8; ls -lia /", "ls");v[0]["events"][0]["argv"][2]="different input";variants.append(v)
    v=rec("8.8.8.8; ls -lia /", "ls");v[0]["query"]["time_to"]=(T0+timedelta(seconds=2)).isoformat();variants.append(v)
    v=rec("8.8.8.8; ls -lia /", "ls");v[0]["reported_total"]=4;variants.append(v)
    v=rec("8.8.8.8; ls -lia /", "ls");v[0]["events"][0]["document_id"]="";variants.append(v)
    v=rec("8.8.8.8; ls -lia /", "ls");v[0]["events"][1]["ppid"]="88888";variants.append(v)
    v=rec("8.8.8.8; ls -lia /", "ls");v[0]["events"].append(deepcopy(v[0]["events"][0]));v[0]["events"][-1]["document_id"]="different-doc";v[0]["reported_total"]=4;variants.append(v)
    for i,v in enumerate(variants):
        finding=inspect_extra_exec(tp,v)
        check(finding.status!="confirmed_extra_exec",f"unsafe promotion variant {i}: {finding}")
        result=verify_verdict(tp,verdict(RiskLevel.MEDIUM),v)
        check(result.risk_level==RiskLevel.MEDIUM, f"unsafe elevation variant {i}")
    print("PASS: partial/foreign/ambiguous/stale/incomplete evidence never promotes")

    # Scope: Windows EXFIL or foreign agent cannot be touched.
    for rid,agent_id in (("100201","003"),("100101","007"),("100105","006")):
        a=alert("8.8.8.8; ls -lia /",rid,agent_id)
        result=verify_verdict(a,verdict(RiskLevel.LOW),tp_records)
        check(result.risk_level==RiskLevel.LOW, "Legacy/unrelated risk was changed")
    print("PASS: EXFIL and other agents/rules remain unaffected")

    os.environ.pop("CMDI_V3_TP_GUARD_MODE",None)
    result=verify_verdict(tp,verdict(RiskLevel.LOW),tp_records)
    check(result.risk_level==RiskLevel.LOW, "Guard not OFF by default")
    print("ALL STAGE-3B OFFLINE CHECKS PASSED. No network, no service restart.")
finally:
    if orig is None:
        os.environ.pop("CMDI_V3_TP_GUARD_MODE", None)
    else:
        os.environ["CMDI_V3_TP_GUARD_MODE"] = orig
