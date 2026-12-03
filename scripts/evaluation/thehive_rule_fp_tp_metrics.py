#!/usr/bin/env python3
"""Read-only TheHive 5.x Case metrics, by *manually validated lab rule cohorts*.

Examples:
  python3 thehive_rule_fp_tp_metrics.py --self-test
  python3 thehive_rule_fp_tp_metrics.py \
      --url 'https://thehive.example/thehive' \
      --fp-rules 100303 --tp-rules 100301 \
      --since '2026-11-24T00:00:00+07:00' \
      --until '2026-11-25T00:00:00+07:00' \
      --csv fp_tp_audit.csv

Ground truth is NOT inferred by the AI or by the rule itself. The operator must
explicitly approve that every Case in each selected rule cohort shares the
specified outcome. Mixed-outcome rules MUST NOT be listed without per-case
independent ground-truth tagging. AI_REVIEW does NOT equal AI_SUGGESTED_TP.

Case counts are NOT Wazuh alert counts. End-to-end TP delivery cannot be
calculated with Case-only data, nor is 'FP suggestion' actual Case reduction.
"""
from __future__ import annotations

import argparse
import csv
import getpass
import json
import os
import re
import ssl
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

AI_TAGS = {
    "AI_SUGGESTED_FP": "FP",
    "AI_SUGGESTED_TP": "TP",
    "AI_REVIEW": "REVIEW",
}
RULE_TAG = re.compile(r"(?i)^rule[-_: ](\d{5,8})$")
RULE_TEXT = re.compile(r"(?i)\brule\s*[:#-]?\s*(\d{5,8})\b")
WAZUH_ID = re.compile(r"(?i)\bwazuh\s+alert\s+id\s*:\s*([0-9]+(?:\.[0-9]+)+)")


def percent(a: int, b: int) -> str:
    return f"{a / b * 100:.2f}%" if b else "N/A (0 denominator)"


def parse_dt(value: str | None):
    if value is None:
        return None
    try:
        if len(value) == 10:
            value += "T00:00:00+00:00"
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if result.tzinfo is None:
            raise ValueError("Specify an explicit timezone")
        return result.astimezone(timezone.utc)
    except ValueError as ex:
        raise argparse.ArgumentTypeError(f"Invalid datetime {value!r}: {ex}") from ex


def created_dt(case: dict):
    value = case.get("_createdAt", case.get("createdAt"))
    if isinstance(value, (float, int)):
        return datetime.fromtimestamp(value / 1000 if value > 1e11 else value, tz=timezone.utc)
    if isinstance(value, str):
        return parse_dt(value)
    return None


def tagset(case: dict) -> set[str]:
    values = set()
    for raw in case.get("tags") or []:
        if isinstance(raw, str):
            values.add(raw.strip())
        elif isinstance(raw, dict):
            label = raw.get("label", raw.get("name"))
            if isinstance(label, str):
                values.add(label.strip())
    return values


def rule_of(case: dict, tags: set[str]) -> tuple[str | None, str]:
    """Find a consistent rule in case tag, description, or title; never guess."""
    sources = {}
    tagged = {m.group(1) for tag in tags if (m := RULE_TAG.fullmatch(tag))}
    if tagged:
        sources["tag"] = tagged
    for field in ("description", "title"):
        val = case.get(field)
        if isinstance(val, str):
            found = set(RULE_TEXT.findall(val))
            if found:
                sources[field] = found
    all_ids = set().union(*sources.values()) if sources else set()
    if len(all_ids) > 1:
        return None, "RULE_CONFLICT"
    if not all_ids:
        return None, "RULE_NOT_FOUND"
    return next(iter(all_ids)), "+".join(sources)


def ai_of(tags: set[str]) -> str:
    found = {name for tag, name in AI_TAGS.items() if tag in tags}
    return next(iter(found)) if len(found) == 1 else ("CONFLICT" if found else "NO_AI_TAG")


def fetch_cases(url, token, page_size=100, max_pages=100, ca_file=None, insecure_lab=False):
    base = url.rstrip("/")
    if base.endswith("/api/v1/query"):
        endpoint = base
    else:
        endpoint = base + "/api/v1/query"
    ssl_context = ssl.create_default_context(cafile=ca_file)
    if insecure_lab:
        ssl_context = ssl._create_unverified_context()
        print("WARNING: INSECURE lab TLS. API token confidentiality cannot be assured.", file=sys.stderr)
    cases = {}
    for page_index in range(max_pages):
        offset = page_index * page_size
        body = json.dumps({
            "query": [{"_name": "listCase"}, {"_name": "page", "from": offset, "to": offset + page_size}],
            "excludeFields": ["customFields"],
        }).encode("utf-8")
        req = Request(endpoint, data=body, method="POST", headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "Accept": "application/json",
        })
        try:
            with urlopen(req, context=ssl_context, timeout=30) as reply:
                batch = json.load(reply)
        except HTTPError as ex:
            raise RuntimeError(f"TheHive HTTP {ex.code}: check URL prefix, API access and organization") from None
        except (URLError, TimeoutError) as ex:
            raise RuntimeError(f"Cannot reach TheHive: {ex}") from None
        if not isinstance(batch, list):
            raise RuntimeError("Unexpected query response: expected list of Cases")
        for case in batch:
            if isinstance(case, dict):
                identifier = case.get("_id") or case.get("id") or ("number:" + str(case.get("number")))
                cases[str(identifier)] = case
        if len(batch) < page_size:
            return list(cases.values())
    raise RuntimeError("Page limit reached: raise --max-pages; incomplete results NOT counted")


def build_rows(cases, fp_rules: set[str], tp_rules: set[str], since=None, until=None, status=None):
    rows = []
    excluded = Counter()
    for case in cases:
        created = created_dt(case)
        if since and (created is None or created < since):
            excluded["OUTSIDE_TIME_WINDOW"] += 1
            continue
        if until and (created is None or created >= until):
            excluded["OUTSIDE_TIME_WINDOW"] += 1
            continue
        if status and case.get("status", "").lower() != status.lower():
            excluded["STATUS_FILTER"] += 1
            continue
        tags = tagset(case)
        rule, rule_source = rule_of(case, tags)
        if rule is None:
            excluded[rule_source] += 1
            continue
        truth = "FP" if rule in fp_rules else ("TP" if rule in tp_rules else None)
        if truth is None:
            excluded["RULE_NOT_IN_SELECTED_COHORT"] += 1
            continue
        rows.append({
            "case_number": case.get("number", ""),
            "case_id": case.get("_id", case.get("id", "")),
            "created_utc": created.isoformat() if created else "",
            "rule_id": rule,
            "rule_source": rule_source,
            "wazuh_alert_id": (m.group(1) if isinstance(case.get("description"), str) and
                               (m := WAZUH_ID.search(case["description"])) else ""),
            "experiment_truth": truth,
            "ai_prediction": ai_of(tags),
            "status": case.get("status", ""),
            "has_fp_not_verified": "FP_NOT_VERIFIED" in tags,
            "has_safety_review": "SAFETY_REVIEW" in tags,
        })
    return rows, excluded


def evaluate(rows, fp_rules, tp_rules, expected_tp_ids=None):
    print("\n==== THEHIVE RULE-BASED LAB EVALUATION (READ ONLY) ====")
    print("WARNING: Counts = Cases, NOT raw Wazuh alerts.")
    print("WARNING: Rule-to-ground-truth mapping must be validated for EVERY Case in cohort.")
    print("Selected experimental FP rules:", ", ".join(sorted(fp_rules)) or "none")
    print("Selected experimental TP rules:", ", ".join(sorted(tp_rules)) or "none")
    print("Case count within selected cohort:", len(rows))
    print()
    print(f"{'Rule':<12}{'Truth':<8}{'Total':>7}{'AI_FP':>8}{'AI_TP':>8}{'REVIEW':>9}{'NO_AI':>9}{'CONFLICT':>11}{'Correct %':>12}")
    for rule in sorted(fp_rules | tp_rules):
        r = [x for x in rows if x["rule_id"] == rule]
        counts = Counter(x["ai_prediction"] for x in r)
        truth = "FP" if rule in fp_rules else "TP"
        correct = counts["FP"] if truth == "FP" else counts["TP"] + counts["REVIEW"]
        denominator = len(r) if truth == "FP" else sum(counts[x] for x in AI_TAGS.values())
        print(f"{rule:<12}{truth:<8}{len(r):>7}{counts['FP']:>8}{counts['TP']:>8}{counts['REVIEW']:>9}{counts['NO_AI_TAG']:>9}{counts['CONFLICT']:>11}{percent(correct,denominator):>12}")
    actual_fp = [x for x in rows if x["experiment_truth"] == "FP"]
    actual_tp = [x for x in rows if x["experiment_truth"] == "TP"]
    fp_ai = [x for x in actual_fp if x["ai_prediction"] in ("FP", "TP", "REVIEW")]
    tp_ai = [x for x in actual_tp if x["ai_prediction"] in ("FP", "TP", "REVIEW")]
    fpc = sum(x["ai_prediction"] == "FP" for x in actual_fp)
    tprisk = sum(x["ai_prediction"] == "FP" for x in tp_ai)
    fpmis = sum(x["ai_prediction"] == "TP" for x in fp_ai)
    fp_review = sum(x["ai_prediction"] == "REVIEW" for x in fp_ai)
    tp_review = sum(x["ai_prediction"] == "REVIEW" for x in tp_ai)
    ai_fp_total = sum(x["ai_prediction"] == "FP" for x in rows)
    print("\n==== PRIMARY METRICS ====")
    print(f"FP identification / ALL known-FP Cases:   {fpc}/{len(actual_fp)} = {percent(fpc,len(actual_fp))}")
    print(f"FP identification / AI-tagged FP Cases: {fpc}/{len(fp_ai)} = {percent(fpc,len(fp_ai))}")
    print(f"TP not suggested FP / AI-tagged TP Cases: {len(tp_ai)-tprisk}/{len(tp_ai)} = {percent(len(tp_ai)-tprisk,len(tp_ai))}")
    print(f"TP proposed FP (potential dangerous error): {tprisk}/{len(tp_ai)}")
    print(f"AI tag coverage on TP cohort:            {len(tp_ai)}/{len(actual_tp)} = {percent(len(tp_ai),len(actual_tp))}")
    print(f"AI FP suggestions / all selected Cases:  {ai_fp_total}/{len(rows)} = {percent(ai_fp_total,len(rows))}")
    print("\n==== CLASSIFICATION MATRIX (selected rule-labeled cohort) ====")
    print(f"{'Truth':<10}{'AI_FP':>8}{'AI_TP':>8}{'AI_REVIEW':>12}{'NO_AI_TAG':>13}{'CONFLICT':>11}")
    for truth, cases_ in (("FP", actual_fp), ("TP", actual_tp)):
        counts = Counter(x["ai_prediction"] for x in cases_)
        print(f"{truth:<10}{counts['FP']:>8}{counts['TP']:>8}{counts['REVIEW']:>12}{counts['NO_AI_TAG']:>13}{counts['CONFLICT']:>11}")
    print(f"\nAI_REVIEW cases: FP={fp_review}, TP={tp_review}; not a forced TP/FP verdict.")
    print(f"FP incorrectly suggested TP (AI-tagged FP cases): {fpmis}")
    print("Note: TP not suggested FP is a *classification safety* measure, NOT end-to-end delivery rate.")
    print("Note: Cases tagged FP are still kept for analyst review; no real Case reduction inferred.")
    print("\n==== END-TO-END TP DELIVERY (requires independent Wazuh alert ID list) ====")
    if expected_tp_ids is None:
        print("NOT MEASURED. Optionally supply --expected-tp-alerts with source Wazuh TP alert IDs.")
    else:
        observed = {x["wazuh_alert_id"]: x for x in actual_tp
                    if x["wazuh_alert_id"] and x["wazuh_alert_id"] in expected_tp_ids}
        delivered = len(observed)
        wrongly_fp = sum(x["ai_prediction"] == "FP" for x in observed.values())
        print(f"TP alerts in independent Wazuh source set: {len(expected_tp_ids)}")
        print(f"TP alerts matched to TheHive Case description: {delivered}/{len(expected_tp_ids)} = {percent(delivered,len(expected_tp_ids))}")
        print(f"Matched TP cases wrongly AI-suggested FP: {wrongly_fp}")
        print("Unmatched IDs may reflect delivery loss OR missing Case descriptions; investigate individually.")
    return {"fp_total": len(actual_fp), "fp_correct": fpc, "tp_total": len(actual_tp), "tp_ai": len(tp_ai), "tp_missed": tprisk}


def save_csv(path, rows):
    path = Path(path)
    if path.exists():
        raise RuntimeError(f"Refusing to overwrite existing file {path}")
    keys = ("case_number", "case_id", "created_utc", "rule_id", "rule_source", "wazuh_alert_id", "experiment_truth", "ai_prediction", "status", "has_fp_not_verified", "has_safety_review")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=keys)
            writer.writeheader()
            writer.writerows(rows)
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    print(f"Case audit CSV: {path} (permissions 0600)")


def self_test():
    test_cases = [
        {"_id":"~1", "number":1, "title":"XSS Rule 100303", "tags":["AI_SUGGESTED_FP"], "status":"New"},
        {"_id":"~2", "number":2, "description":"Rule: 100303", "tags":["AI_REVIEW"], "status":"New"},
        {"_id":"~3", "number":3, "tags":["rule-100303"], "status":"New"},
        {"_id":"~4", "number":4, "tags":["rule-100301", "AI_SUGGESTED_TP"], "status":"New"},
        {"_id":"~5", "number":5, "title":"XSS Rule 100301", "tags":["AI_REVIEW"], "status":"New"},
        {"_id":"~6", "number":6, "title":"XSS Rule 100301", "tags":["AI_SUGGESTED_FP"], "status":"New"},
        {"_id":"~7", "number":7, "title":"XSS Rule 100301", "tags":["rule-100303", "AI_SUGGESTED_TP"], "status":"New"},
    ]
    rows, excluded = build_rows(test_cases, {"100303"}, {"100301"})
    assert len(rows) == 6 and excluded["RULE_CONFLICT"] == 1
    result = evaluate(rows, {"100303"}, {"100301"})
    assert result == {"fp_total":3, "fp_correct":1, "tp_total":3, "tp_ai":3, "tp_missed":1}
    print("\nSELF TEST PASS (synthetic cases, not your TheHive results)")


def rule_list(s: str):
    return {x.strip() for x in s.split(",") if x.strip()}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default=os.getenv("THEHIVE_URL", ""), help="HTTPS URL including /thehive if proxy requires")
    p.add_argument("--fp-rules", default="", help="Comma-separated rule IDs known to be FP for every included test Case")
    p.add_argument("--tp-rules", default="", help="Comma-separated rule IDs known to be TP for every included test Case")
    p.add_argument("--since", type=parse_dt, help="Inclusive timezone-aware ISO 8601 timestamp")
    p.add_argument("--until", type=parse_dt, help="Exclusive timezone-aware ISO 8601 timestamp")
    p.add_argument("--status", help="Optional Case status filter; omit for all statuses")
    p.add_argument("--csv", help="Export included Cases as a CSV file without overwrite")
    p.add_argument("--ca-file", help="CA certificate PEM for TheHive TLS")
    p.add_argument("--insecure-lab", action="store_true", help="UNSAFE lab-only: disable certificate verification")
    p.add_argument("--page-size", type=int, default=100)
    p.add_argument("--max-pages", type=int, default=100)
    p.add_argument("--expected-tp-alerts", help="Optional independent Wazuh TP alert IDs, one per line; for TP delivery verification")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        self_test()
        return 0
    fp, tp = rule_list(args.fp_rules), rule_list(args.tp_rules)
    if not (fp or tp) or (fp & tp):
        p.error("Specify disjoint --fp-rules and/or --tp-rules; ground-truth mapping must be validated")
    if any(not re.fullmatch(r"\d{5,8}", v) for v in fp | tp):
        p.error("Rule IDs must be 5-8 digits")
    if not args.url.startswith("https://") and not args.url.startswith(("http://localhost", "http://127.0.0.1")):
        p.error("Use HTTPS, or HTTP loopback on an SSH tunnel")
    if args.ca_file and args.insecure_lab:
        p.error("Specify --ca-file or --insecure-lab, not both")
    if args.since and args.until and args.since >= args.until:
        p.error("--since must precede --until")
    if not 1 <= args.page_size <= 1000 or args.max_pages < 1:
        p.error("Page size must be 1..1000; max pages >= 1")
    key = os.getenv("THEHIVE_API_KEY") or getpass.getpass("TheHive read-only API token (hidden): ")
    if not key.strip():
        p.error("No TheHive API token")
    cases = fetch_cases(args.url, key.strip(), args.page_size, args.max_pages, args.ca_file, args.insecure_lab)
    rows, excluded = build_rows(cases, fp, tp, args.since, args.until, args.status)
    print(f"TheHive accessible Case count: {len(cases)}")
    print("Excluded cases:", dict(excluded))
    print("Unknown/conflicting rule IDs are excluded, not guessed.")
    expected_tp = None
    if args.expected_tp_alerts:
        expected_tp = {
            line.strip() for line in Path(args.expected_tp_alerts).read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        if not expected_tp:
            p.error("Expected TP alert ID file is empty")
    evaluate(rows, fp, tp, expected_tp)
    if args.csv:
        save_csv(args.csv, rows)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, OSError, ValueError) as ex:
        print(f"ERROR: {ex}", file=sys.stderr)
        raise SystemExit(1)
