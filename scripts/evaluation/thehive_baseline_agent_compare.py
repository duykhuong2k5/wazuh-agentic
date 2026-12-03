#!/usr/bin/env python3
"""Compare TheHive Baseline (NO AI) vs Agent Cases for XSS and CMDI.

Read-only. Requires the already-deployed thehive_rule_fp_tp_metrics.py alongside
this script. Uses the same proven TheHive 5 listCase API pagination.

Cohorts are separated by tags, NOT creation chronology. Baseline Case creation
may occur after the Agent Case creation. A rule ID is only a ground-truth proxy
when the operator expressly supplies --allow-rule-truth and vetted rule lists.

Metrics:
  * AI FP identification on verified-FP cases (potential manual triage support).
  * TP not suggested FP, and TP mistakenly suggested FP.
  * All created Cases remain Cases: no actual FP Case reduction is inferred.

Usage:
 python3 thehive_baseline_agent_compare.py --self-test
 python3 thehive_baseline_agent_compare.py \
   --url https://127.0.0.1:18443/thehive --insecure-lab \
   --xss-fp-rules 100303 --xss-tp-rules 100301 \
   --cmdi-tp-rules 100101,100102 \
   --allow-rule-truth --output-prefix soc_compare

Use --truth-csv analyst_labels.csv when CMDI rules can contain both TP and FP.
CSV: case_number,case_id,wazuh_alert_id,truth,scenario
truth is FP/TP; scenario is XSS/CMDI (can be left blank when identified by tags).
"""
from __future__ import annotations

import argparse
import csv
import getpass
import html
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from thehive_rule_fp_tp_metrics import (  # existing, tested read-only client
    ai_of, created_dt, fetch_cases, parse_dt, rule_of, tagset, percent,
)

BASE_TAGS = {"baseline_no_ai", "baseline"}
AGENT_HINTS = {"ai-triage", "ai_triage", "ai_suggested_fp", "ai_suggested_tp", "ai_review"}
TRUTH_TAGS = {"ground_truth_fp": "FP", "ground_truth_tp": "TP"}
SCENARIOS = ("XSS", "CMDI")
EXPORT_FIELDS = (
    "phase", "scenario", "case_number", "case_id", "created_utc", "rule_id",
    "ground_truth", "truth_source", "ai_prediction", "wazuh_alert_id",
    "status", "fp_not_verified", "safety_review", "reason",
)


def split_rules(raw: str) -> set[str]:
    return {x.strip() for x in raw.split(",") if x.strip()}


def truth_override_csv(path: str | None) -> dict[str, dict]:
    if not path:
        return {}
    mapping = {}
    with open(path, newline="", encoding="utf-8-sig") as f:
        rd = csv.DictReader(f)
        if not rd.fieldnames or "truth" not in rd.fieldnames:
            raise ValueError("Ground Truth CSV needs column 'truth' (FP or TP)")
        for line, row in enumerate(rd, start=2):
            truth = (row.get("truth") or "").strip().upper()
            if not truth:
                continue
            if truth not in {"FP", "TP"}:
                raise ValueError(f"Ground Truth row {line}: truth must be FP/TP")
            scen = (row.get("scenario") or "").strip().upper()
            if scen and scen not in SCENARIOS:
                raise ValueError(f"Ground Truth row {line}: scenario must be XSS/CMDI")
            new = {"truth": truth, "scenario": scen}
            identifiers = [(key, (row.get(key) or "").strip()) for key in
                           ("case_id", "case_number", "wazuh_alert_id")]
            identifiers = [(key, val) for key, val in identifiers if val]
            if not identifiers:
                raise ValueError(f"Ground Truth row {line} missing identifying ID")
            for kind, value in identifiers:
                k = f"{kind}:{value}"
                if k in mapping and mapping[k] != new:
                    raise ValueError(f"Conflicting Ground Truth CSV for {k}")
                mapping[k] = new
    return mapping


def choose_phase(tags: set[str], title: str) -> str:
    norm = {x.strip().lower() for x in tags}
    baseline = bool(norm & BASE_TAGS) or "[baseline]" in title.lower()
    has_agent = bool(norm & AGENT_HINTS)
    if baseline and has_agent:
        return "CONFLICT"
    if baseline:
        return "BASELINE"
    if has_agent:
        return "AGENT"
    # Never assume that an untagged Case is baseline.
    return "UNKNOWN"


def choose_scenario(tags: set[str], title: str, rule: str | None,
                    defined: dict[str, dict]) -> str:
    if rule in defined:
        return defined[rule]["scenario"]
    words = {x.strip().lower() for x in tags}
    detected = set()
    if "xss" in words or re.search(r"\bXSS\b", title, flags=re.I):
        detected.add("XSS")
    if "cmdi" in words or re.search(r"\bCMDI\b|command injection", title, flags=re.I):
        detected.add("CMDI")
    return next(iter(detected)) if len(detected) == 1 else ("CONFLICT" if detected else "UNKNOWN")


def case_identifier_map(case: dict, wazuh_alert_id: str, truth_csv: dict):
    matches = []
    for kind, value in (
        ("case_id", str(case.get("_id") or case.get("id") or "")),
        ("case_number", str(case.get("number") or "")),
        ("wazuh_alert_id", str(wazuh_alert_id or "")),
    ):
        if value and f"{kind}:{value}" in truth_csv:
            matches.append(truth_csv[f"{kind}:{value}"])
    if not matches:
        return None
    if any(x != matches[0] for x in matches):
        return {"truth": "CONFLICT", "scenario": "CONFLICT"}
    return matches[0]


def resolve_truth(tags: set[str], rule: str | None, group: str,
                  defined: dict[str, dict], case: dict, wazuh_alert_id: str,
                  manual_truth: dict, allow_rule_truth: bool):
    lows = {x.lower() for x in tags}
    tag_values = {truth for tag, truth in TRUTH_TAGS.items() if tag in lows}
    if len(tag_values) > 1:
        return "CONFLICT", "CONFLICT"
    from_tag = next(iter(tag_values)) if tag_values else ""
    from_manual = case_identifier_map(case, wazuh_alert_id, manual_truth)
    from_file = from_manual["truth"] if from_manual else ""
    if from_manual and from_manual.get("scenario") and from_manual["scenario"] != group:
        return "CONFLICT", "CONFLICT"
    if from_tag and from_file and from_tag != from_file:
        return "CONFLICT", "CONFLICT"
    explicit = from_file or from_tag
    if explicit:
        return explicit, "ANALYST_CSV" if from_file else "GROUND_TRUTH_TAG"
    if allow_rule_truth and rule in defined and defined[rule]["scenario"] == group:
        return defined[rule]["truth"], "OPERATOR_APPROVED_RULE"
    return "UNKNOWN", "UNLABELED"


def create_rows(cases: list[dict], defined: dict[str, dict],
                manual_truth: dict | None = None, allow_rule_truth=False,
                windows=None):
    manual_truth = manual_truth or {}
    windows = windows or {}
    rows = []
    excluded = Counter()
    for c in cases:
        tags = tagset(c)
        title = str(c.get("title") or "")
        phase = choose_phase(tags, title)
        if phase not in {"BASELINE", "AGENT"}:
            excluded["PHASE_" + phase] += 1
            continue
        dt = created_dt(c)
        low, high = windows.get(phase, (None, None))
        if (low and (not dt or dt < low)) or (high and (not dt or dt >= high)):
            excluded["TIME_WINDOW"] += 1
            continue
        rule, rule_source = rule_of(c, tags)
        if rule_source == "RULE_CONFLICT":
            excluded[rule_source] += 1
            continue
        desc = str(c.get("description") or "")
        wazuhid = ""
        m = re.search(r"(?i)\bWazuh\s+Alert\s+ID\s*:\s*([0-9]+(?:\.[0-9]+)+)", desc)
        if m:
            wazuhid = m.group(1)
        group = choose_scenario(tags, title, rule, defined)
        if group not in SCENARIOS:
            excluded["SCENARIO_" + group] += 1
            continue
        truth, truth_source = resolve_truth(tags, rule, group, defined, c, wazuhid,
                                            manual_truth, allow_rule_truth)
        # Do not count ambiguous/conflicting cases as truth.
        ai = ai_of(tags) if phase == "AGENT" else "NO_AI_TAG"
        norm = {x.lower() for x in tags}
        rows.append({
            "phase": phase, "scenario": group,
            "case_number": str(c.get("number") or ""),
            "case_id": str(c.get("_id") or c.get("id") or ""),
            "created_utc": dt.isoformat() if dt else "",
            "rule_id": rule or "",
            "ground_truth": truth, "truth_source": truth_source,
            "ai_prediction": ai,
            "wazuh_alert_id": wazuhid,
            "status": str(c.get("status") or ""),
            "fp_not_verified": "FP_NOT_VERIFIED" in tags,
            "safety_review": any("safety_review" in x for x in norm),
            "reason": rule_source,
        })
    return rows, excluded


def stats(rows: list[dict]) -> dict:
    base = [r for r in rows if r["phase"] == "BASELINE"]
    agent = [r for r in rows if r["phase"] == "AGENT"]
    b_labeled = [r for r in base if r["ground_truth"] in {"FP", "TP"}]
    a_labeled = [r for r in agent if r["ground_truth"] in {"FP", "TP"}]
    b_fp = [r for r in b_labeled if r["ground_truth"] == "FP"]
    b_tp = [r for r in b_labeled if r["ground_truth"] == "TP"]
    a_fp = [r for r in a_labeled if r["ground_truth"] == "FP"]
    a_tp = [r for r in a_labeled if r["ground_truth"] == "TP"]
    ai_fp_found = sum(r["ai_prediction"] == "FP" for r in a_fp)
    ai_tp_wrong_fp = sum(r["ai_prediction"] == "FP" for r in a_tp)
    ai_tp_review = sum(r["ai_prediction"] == "REVIEW" for r in a_tp)
    return {
        "baseline_cases": len(base), "agent_cases": len(agent),
        "baseline_labeled": len(b_labeled), "agent_labeled": len(a_labeled),
        "baseline_fp": len(b_fp), "baseline_tp": len(b_tp),
        "agent_fp": len(a_fp), "agent_tp": len(a_tp),
        "agent_fp_correct": ai_fp_found,
        "agent_fp_review": sum(r["ai_prediction"] == "REVIEW" for r in a_fp),
        "agent_fp_unflagged": len(a_fp) - ai_fp_found,
        "agent_tp_proposed_fp": ai_tp_wrong_fp,
        "agent_tp_not_proposed_fp": sum(r["ai_prediction"] in ("TP", "REVIEW") for r in a_tp),
        "agent_tp_review": ai_tp_review,
        "agent_tp_proposed_tp": sum(r["ai_prediction"] == "TP" for r in a_tp),
        "agent_unknown_truth": len(agent) - len(a_labeled),
        "baseline_unknown_truth": len(base) - len(b_labeled),
        "agent_conflicting_ai": sum(r["ai_prediction"] == "CONFLICT" for r in agent),
        "agent_no_ai_tag": sum(r["ai_prediction"] == "NO_AI_TAG" for r in agent),
    }


def report(rows: list[dict], excluded: Counter):
    print("\n==== SOC BASELINE VS AI AGENT - THEHIVE CASES (READ ONLY) ====")
    print("Rule labels are only ground truth if independently vetted by operator.")
    print("Baseline and Agent are split by TAG, not by chronological order.")
    print("Excluded:", dict(excluded))
    results = {}
    for category in (*SCENARIOS, "ALL"):
        rr = [r for r in rows if r["scenario"] == category] if category != "ALL" else rows
        s = stats(rr)
        results[category] = s
        print("\n" + "=" * 72)
        print(category)
        print(f"  Case counts: BASELINE={s['baseline_cases']} / AGENT={s['agent_cases']}")
        print(f"  Ground truth FP: BASELINE={s['baseline_fp']} / AGENT={s['agent_fp']}")
        print(f"  Ground truth TP: BASELINE={s['baseline_tp']} / AGENT={s['agent_tp']}")
        print(f"  Unlabeled/conflicting truth: BASELINE={s['baseline_unknown_truth']} / AGENT={s['agent_unknown_truth']}")
        print(f"  FP recognized by AI: {s['agent_fp_correct']}/{s['agent_fp']} = {percent(s['agent_fp_correct'], s['agent_fp'])}")
        print(f"  FP still needs initial identification: {s['agent_fp_unflagged']}/{s['agent_fp']}")
        print(f"  TP not AI-suggested FP: {s['agent_tp_not_proposed_fp']}/{s['agent_tp']} = {percent(s['agent_tp_not_proposed_fp'], s['agent_tp'])}")
        print(f"  TP wrongly AI-suggested FP: {s['agent_tp_proposed_fp']}/{s['agent_tp']}")
        print(f"  AI_REVIEW among true TP: {s['agent_tp_review']}")
        print("  POTENTIAL reduction in FP manual-identification workload:",
              percent(s["agent_fp_correct"], s["agent_fp"]))
        if not s["agent_fp"]:
            print("  NOTE: FP rate cannot be measured without known-FP Agent Cases.")
        if not s["baseline_cases"] or not s["agent_cases"]:
            print("  NOTE: Before/After comparison incomplete (one cohort missing).")
        if s["baseline_unknown_truth"] or s["agent_unknown_truth"]:
            print("  NOTE: Unverified Case truth excluded from classification metrics.")
    print("\n==== IMPORTANT INTERPRETATION ====")
    print("Actual decrease in TheHive FP Case CREATION: NOT MEASURED / NOT PROVEN.")
    print("A Case carrying AI_SUGGESTED_FP is still a created Case, not a removed Case.")
    print("FP identification is assistance to analyst; actual manual time saved requires time measurements.")
    print("TP not AI-suggested FP is not end-to-end Wazuh->TheHive TP delivery.")
    return results


def write_csv(path: Path, fieldnames, rows):
    if path.exists():
        raise RuntimeError(f"Refusing to overwrite existing file: {path}")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8-sig", newline="") as f:
            out = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
            out.writeheader()
            for row in rows:
                cleaned = {}
                for k in fieldnames:
                    val = row.get(k, "")
                    v = str(val) if val is not None else ""
                    # Spreadsheet formula-injection defense when CSV is opened by analysts.
                    if v and v.lstrip().startswith(("=", "+", "-", "@")):
                        v = "'" + v
                    cleaned[k] = v
                out.writerow(cleaned)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def render_html(results: dict, rows: list[dict], destination: Path):
    if destination.exists():
        raise RuntimeError(f"Refusing to overwrite existing file: {destination}")
    e = html.escape
    boxes = []
    sections = []
    for category, s in results.items():
        recall = s["agent_fp_correct"] / s["agent_fp"] * 100 if s["agent_fp"] else None
        protect = s["agent_tp_not_proposed_fp"] / s["agent_tp"] * 100 if s["agent_tp"] else None
        def v(n): return f"{n:.2f}%" if n is not None else "N/A"
        rwidth = recall or 0
        pwidth = protect or 0
        if category == "ALL":
            boxes.append(f"<div class='kpi'><small>FP nhận diện đúng · AI</small><strong>{v(recall)}</strong><span>{s['agent_fp_correct']}/{s['agent_fp']} FP Case</span></div>")
            boxes.append(f"<div class='kpi'><small>TP không bị đề xuất FP</small><strong>{v(protect)}</strong><span>{s['agent_tp_not_proposed_fp']}/{s['agent_tp']} TP Case</span></div>")
            boxes.append(f"<div class='kpi'><small>Case Baseline / AI</small><strong>{s['baseline_cases']} / {s['agent_cases']}</strong><span>Phân nhóm theo tag</span></div>")
            boxes.append(f"<div class='kpi'><small>TP bị AI đề xuất FP</small><strong>{s['agent_tp_proposed_fp']}</strong><span>Phải kiểm tra riêng</span></div>")
        title = "Tổng hợp CMDI + XSS" if category == "ALL" else category
        sections.append(f"<section class='panel'><h2>{e(title)}</h2>"
                        f"<div class='comparison'><div><small>Baseline không AI</small><b>{s['baseline_cases']}</b><span>Case; FP: {s['baseline_fp']} · TP: {s['baseline_tp']}</span></div>"
                        f"<div><small>Sau khi qua AI</small><b>{s['agent_cases']}</b><span>Case; FP: {s['agent_fp']} · TP: {s['agent_tp']}</span></div></div>"
                        f"<div class='measure'><div class='measure-label'><span>FP Identification Rate</span><b>{v(recall)}</b></div><div class='bar'><i style='width:{rwidth:.2f}%'></i></div></div>"
                        f"<div class='measure'><div class='measure-label'><span>TP Not Suggested FP</span><b>{v(protect)}</b></div><div class='bar'><i class='alt' style='width:{pwidth:.2f}%'></i></div></div>"
                        f"<p class='muted'>FP được AI gợi ý đúng: {s['agent_fp_correct']}/{s['agent_fp']} · TP bị đề xuất FP: {s['agent_tp_proposed_fp']}/{s['agent_tp']} · Chưa có Ground Truth: {s['baseline_unknown_truth'] + s['agent_unknown_truth']}</p></section>")
    table_rows = []
    for r in sorted(rows, key=lambda v: (v["scenario"], v["phase"], v["case_number"])):
        columns = (r["case_number"], r["phase"], r["scenario"], r["rule_id"], r["ground_truth"], r["ai_prediction"], r["status"], r["wazuh_alert_id"])
        table_rows.append("<tr>" + "".join(f"<td>{e(str(x))}</td>" for x in columns) + "</tr>")
    document = """<!DOCTYPE html><html lang='vi'><head><meta charset='utf-8'/><meta name='viewport' content='width=device-width,initial-scale=1'/>
<title>SOC Triage | Baseline vs AI</title>
<style>
:root{font-family:Inter,ui-sans-serif,system-ui,-apple-system,'Segoe UI',sans-serif;color:#e9f1fb;background:#0e1524}*{box-sizing:border-box}
body{margin:0;min-height:100vh}.layout{max-width:1330px;margin:auto;padding:36px 28px 64px}
h1{font-size:30px;letter-spacing:-.7px;margin:6px 0 10px}h2{font-size:20px;margin:0 0 20px}
.eyebrow{font-size:12px;text-transform:uppercase;letter-spacing:2px;color:#7dcbcf;font-weight:700}
.sub{color:#9fadc5;line-height:1.7;font-size:14px}.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px;margin-top:25px}
.kpi,.panel,.notice{border:1px solid #2b3851;border-radius:16px;background:#151f32}.kpi{padding:22px;display:flex;flex-direction:column;gap:9px}
.kpi small,.comparison small{color:#a7b6cc;font-weight:600}.kpi strong{font-size:30px;letter-spacing:-1px;color:#f2fcff}.kpi span,.comparison span{font-size:12px;color:#96a9c3}
.panels{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;margin-top:17px}.panel{padding:24px}
.comparison{display:grid;grid-template-columns:1fr 1fr;gap:12px}.comparison>div{background:#1e2a40;border-radius:12px;padding:14px;display:flex;flex-direction:column;gap:7px}
.comparison b{font-size:26px}.measure{margin-top:20px}.measure-label{display:flex;justify-content:space-between;font-size:13px;padding-bottom:8px}.measure-label b{color:#cef1f1}
.bar{height:10px;border-radius:20px;background:#293a52;overflow:hidden}.bar i{display:block;height:100%;background:#45b8ac;border-radius:20px}.bar i.alt{background:#83a6eb}
.muted{font-size:12px;line-height:1.7;color:#a7b6cc;margin-bottom:0}.notice{padding:16px 19px;margin:24px 0;color:#c9d8ed;line-height:1.6;font-size:13px;border-left:3px solid #f5b75b}
.table-wrap{overflow:auto}.table-wrap table{width:100%;border-collapse:collapse;font-size:12px}.table-wrap th{text-align:left;background:#1f2a3f;color:#b9c9e1;white-space:nowrap}
.table-wrap td,.table-wrap th{padding:10px 12px;border-bottom:1px solid #2d3b55}.table-wrap td{color:#dce8f6}.table-wrap tbody tr:hover{background:#1c2a40}
@media(max-width:900px){.kpis{grid-template-columns:repeat(2,1fr)}.panels{grid-template-columns:1fr}}
@media(max-width:550px){.layout{padding:22px 12px}.kpis{grid-template-columns:1fr 1fr}.kpi{padding:15px}.kpi strong{font-size:23px}h1{font-size:24px}}
</style></head><body><main class='layout'><div class='eyebrow'>Agentic SOC · TheHive · Read-only evaluation</div>
<h1>Đánh giá Baseline và AI Agent</h1><p class='sub'>Phân nhóm bằng tag: Baseline không AI và Agent có AI. Ground Truth lấy từ nhãn analyst hoặc rule đã được người vận hành phê duyệt.</p>
<div class='kpis'>__BOXES__</div><div class='panels'>__SECTIONS__</div>
<div class='notice'><b>Lưu ý khoa học:</b> Tỷ lệ FP được AI gợi ý đúng phản ánh khả năng hỗ trợ giảm công việc phân loại thủ công, KHÔNG phải số Case đã bị xóa hoặc giảm trên TheHive. Nếu cả hai luồng đều tạo Case, chưa thể kết luận tỷ lệ giảm số Case. TP không bị đề xuất FP không chứng minh mọi TP nguồn đã đến TheHive. Mẫu giữa hai giai đoạn có thể không cân bằng.</div>
<section class='panel'><h2>Chi tiết Case trong hai nhóm</h2><div class='table-wrap'><table><thead><tr><th>#</th><th>Giai đoạn</th><th>Nhóm</th><th>Rule</th><th>Ground Truth</th><th>AI</th><th>Status</th><th>Wazuh ID</th></tr></thead><tbody>__ROWS__</tbody></table></div></section>
</main></body></html>"""
    document = document.replace("__BOXES__", "".join(boxes)).replace("__SECTIONS__", "".join(sections)).replace("__ROWS__", "".join(table_rows))
    fd = os.open(destination, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(document)


def self_test():
    def c(n, title, tags, desc=""):
        return {"_id": "~" + str(n), "number": n, "title": title,
                "description": desc, "status": "New", "tags": tags,
                "createdAt": 1795600000000}
    test = [
        c(1, "Wazuh XSS Alert - Rule 100303", ["baseline", "xss"]),
        c(2, "Wazuh XSS Alert - Rule 100301", ["BASELINE_NO_AI", "xss"]),
        c(3, "Wazuh CMDI Alert - Rule 100101", ["baseline", "cmdi"]),
        c(4, "XSS Rule 100303", ["AI_SUGGESTED_FP", "xss"]),
        c(5, "XSS Rule 100301", ["AI_SUGGESTED_TP", "xss"]),
        c(6, "XSS Rule 100301", ["AI_REVIEW", "xss"]),
        c(7, "CMDI Rule 100101", ["AI_SUGGESTED_FP", "cmdi"]),
        c(8, "CMDI Rule 100106", ["AI_SUGGESTED_FP", "cmdi", "GROUND_TRUTH_FP"]),
        c(9, "CMDI Rule 100106", ["BASELINE_NO_AI", "cmdi", "GROUND_TRUTH_FP"]),
        c(10, "XSS Rule 100303", ["AI_SUGGESTED_FP", "baseline", "xss"]),
        c(11, "No tags Rule 100303", []),
        c(12, "XSS Rule 100301", ["AI_SUGGESTED_FP", "GROUND_TRUTH_FP", "xss"]),
    ]
    defined = {
        "100303": {"scenario": "XSS", "truth": "FP"},
        "100301": {"scenario": "XSS", "truth": "TP"},
        "100101": {"scenario": "CMDI", "truth": "TP"},
    }
    rows, excluded = create_rows(test, defined, allow_rule_truth=True)
    assert len(rows) == 10, (len(rows), excluded)
    assert excluded["PHASE_CONFLICT"] == 1
    assert excluded["PHASE_UNKNOWN"] == 1
    xss = stats([r for r in rows if r["scenario"] == "XSS"])
    cmdi = stats([r for r in rows if r["scenario"] == "CMDI"])
    assert (xss["baseline_fp"], xss["baseline_tp"], xss["agent_fp_correct"], xss["agent_tp_not_proposed_fp"]) == (1, 1, 2, 2), xss
    assert (cmdi["baseline_fp"], cmdi["agent_fp_correct"], cmdi["agent_tp_proposed_fp"]) == (1, 1, 1), cmdi
    assert choose_phase(set(), "test") == "UNKNOWN"
    assert choose_phase({"AI_REVIEW", "BASELINE_NO_AI"}, "test") == "CONFLICT"
    assert resolve_truth({"GROUND_TRUTH_TP"}, "100301", "XSS", defined, {}, "", {}, True)[0] == "TP"
    assert resolve_truth({"GROUND_TRUTH_FP", "GROUND_TRUTH_TP"}, "100301", "XSS", defined, {}, "", {}, True)[0] == "CONFLICT"
    print("SELF TEST PASS - Baseline/Agent, XSS/CMDI, truth, mismatches and conflicts")
    print("These are synthetic data, NOT actual TheHive results.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--url", default=os.getenv("THEHIVE_URL", ""))
    ap.add_argument("--insecure-lab", action="store_true", help="lab only, through verified SSH tunnel")
    ap.add_argument("--ca-file")
    ap.add_argument("--xss-fp-rules", default="")
    ap.add_argument("--xss-tp-rules", default="")
    ap.add_argument("--cmdi-fp-rules", default="")
    ap.add_argument("--cmdi-tp-rules", default="")
    ap.add_argument("--allow-rule-truth", action="store_true", help="I independently validated each selected rule's cases share the specified ground truth")
    ap.add_argument("--truth-csv", help="independent case-level analyst labels: case_number,case_id,wazuh_alert_id,truth,scenario")
    ap.add_argument("--baseline-since", type=parse_dt)
    ap.add_argument("--baseline-until", type=parse_dt)
    ap.add_argument("--agent-since", type=parse_dt)
    ap.add_argument("--agent-until", type=parse_dt)
    ap.add_argument("--page-size", type=int, default=100)
    ap.add_argument("--max-pages", type=int, default=100)
    ap.add_argument("--output-prefix", default="soc_baseline_agent")
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return 0
    if not args.url.startswith("https://") and not args.url.startswith(("http://127.0.0.1", "http://localhost")):
        ap.error("Use HTTPS or HTTP loopback through SSH tunnel")
    if args.ca_file and args.insecure_lab:
        ap.error("Choose --ca-file OR --insecure-lab")
    rule_groups = (
        ("XSS", "FP", args.xss_fp_rules),
        ("XSS", "TP", args.xss_tp_rules),
        ("CMDI", "FP", args.cmdi_fp_rules),
        ("CMDI", "TP", args.cmdi_tp_rules),
    )
    defined = {}
    for scenario, truth, spec in rule_groups:
        for rule in split_rules(spec):
            if not re.fullmatch(r"\d{5,8}", rule):
                ap.error(f"Invalid Wazuh rule ID: {rule}")
            entry = {"scenario": scenario, "truth": truth}
            if rule in defined and defined[rule] != entry:
                ap.error(f"Rule {rule} appears in multiple incompatible cohorts")
            defined[rule] = entry
    if defined and not args.allow_rule_truth:
        ap.error("Rule-to-truth mapping requires --allow-rule-truth; otherwise use verified case tags / --truth-csv")
    for label, lo, hi in (
        ("Baseline", args.baseline_since, args.baseline_until),
        ("Agent", args.agent_since, args.agent_until),
    ):
        if lo and hi and lo >= hi:
            ap.error(f"{label}: since must be before until")
    if args.insecure_lab and not (args.url.startswith("https://127.0.0.1:") or args.url.startswith("https://localhost:")):
        ap.error("--insecure-lab allowed only via loopback SSH tunnel, never public host")
    if not (1 <= args.page_size <= 1000) or args.max_pages < 1:
        ap.error("Invalid paging")
    prefix = Path(args.output_prefix)
    destinations = {suffix: Path(str(prefix) + suffix) for suffix in ("_cases.csv", "_summary.json", "_dashboard.html", "_truth_template.csv")}
    if any(p.exists() for p in destinations.values()):
        ap.error("Output already exists; pick a new --output-prefix (no overwrite)")
    manual = truth_override_csv(args.truth_csv)
    token = os.getenv("THEHIVE_API_KEY") or getpass.getpass("TheHive read-only API token (hidden): ")
    if not token.strip():
        ap.error("Empty API token")
    cases = fetch_cases(args.url, token.strip(), args.page_size, args.max_pages, args.ca_file, args.insecure_lab)
    windows = {
        "BASELINE": (args.baseline_since, args.baseline_until),
        "AGENT": (args.agent_since, args.agent_until),
    }
    rows, excluded = create_rows(cases, defined, manual, args.allow_rule_truth, windows)
    print("TheHive Cases accessible:", len(cases))
    print("Cases recognized in CMDI/XSS Baseline/Agent:", len(rows))
    print("Rule ground-truth mapping:", {k: f"{v['scenario']}:{v['truth']}" for k,v in sorted(defined.items())})
    results = report(rows, excluded)
    audit_ids = defaultdict(list)
    for r in rows:
        if r["wazuh_alert_id"]:
            audit_ids[(r["phase"], r["wazuh_alert_id"])].append(r["case_number"])
    duplicates = {str(k): v for k,v in audit_ids.items() if len(v) > 1}
    if duplicates:
        print("WARNING: duplicated Wazuh Alert IDs in same cohort:", duplicates)
    write_csv(destinations["_cases.csv"], EXPORT_FIELDS, rows)
    # Blank, case-level truth template. Analysts fill only cases they have
    # independently verified; never fabricate FP/TP from AI predictions.
    truth_template = [
        {"case_number": r["case_number"], "case_id": r["case_id"],
         "wazuh_alert_id": r["wazuh_alert_id"], "scenario": r["scenario"],
         "truth": ""}
        for r in rows
    ]
    write_csv(destinations["_truth_template.csv"],
              ("case_number", "case_id", "wazuh_alert_id", "scenario", "truth"),
              truth_template)
    safe_summary = {
        "case_count_accessible": len(cases),
        "case_count_selected": len(rows),
        "excluded": dict(excluded),
        "by_scenario": results,
        "duplicate_alert_ids": duplicates,
        "disclaimer": "AI FP suggestion is NOT actual TheHive Case reduction; all cases retained for analysts.",
    }
    with os.fdopen(os.open(destinations["_summary.json"], os.O_WRONLY | os.O_EXCL | os.O_CREAT, 0o600), "w", encoding="utf-8") as f:
        json.dump(safe_summary, f, indent=2, ensure_ascii=False)
    render_html(results, rows, destinations["_dashboard.html"])
    print("\nOUTPUT FILES:")
    for path in destinations.values():
        print(" ", path)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, ValueError, OSError) as exc:
        print("ERROR:", exc, file=sys.stderr)
        raise SystemExit(1)
