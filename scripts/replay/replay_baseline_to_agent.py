#!/usr/bin/env python3
"""
Gửi lại (replay) các Wazuh alert của các case BASELINE vào Webhook Shuffle
của workflow AI Agent, để so sánh trước/sau trên CÙNG dữ liệu đầu vào.

- Không sửa/xoá gì trên TheHive và Wazuh (chỉ đọc alert, rồi POST vào webhook).
- Alert gửi lại giữ nguyên Wazuh Alert ID gốc -> ghép cặp case cũ/mới theo Alert ID.
- Payload mặc định giống hệt định dạng mà integration shuffle.py của Wazuh gửi.

Chỉ dùng thư viện chuẩn của Python 3.
"""
import argparse
import base64
import csv
import getpass
import glob
import gzip
import json
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

ID_SPLIT = re.compile(r"[;,|\s]+")


# ---------------------------------------------------------------- CSV / IDs
def pick_column(header, wanted, keywords_all, label):
    if wanted:
        if wanted not in header:
            sys.exit(f"[!] Không thấy cột '{wanted}' trong CSV. Các cột có: {header}")
        return wanted
    for col in header:
        low = col.lower()
        if all(k in low for k in keywords_all):
            return col
    return None


def load_baseline_ids(path, id_col, cohort_col, cohort, scen_col, scenarios):
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        id_col = pick_column(header, id_col, ["alert", "id"], "alert id")
        if not id_col:
            sys.exit(f"[!] Không tự nhận ra cột Alert ID. Các cột có: {header}\n"
                     f"    Hãy chỉ rõ bằng --alert-id-column <tên cột>")
        cohort_col = cohort_col or next(
            (c for c in header if c.lower() in ("cohort", "group", "mode", "phase", "arm")
             or "cohort" in c.lower()), None)
        if not cohort_col:
            sys.exit(f"[!] Không tự nhận ra cột cohort (BASELINE/AGENT). Các cột có: {header}\n"
                     f"    Hãy chỉ rõ bằng --cohort-column <tên cột>")
        scen_col = scen_col or next(
            (c for c in header if c.lower() in ("scenario", "attack", "attack_type", "type", "category")
             or "scenario" in c.lower()), None)
        case_col = next((c for c in header if c.lower() in
                         ("case_number", "case_id", "case", "number", "casenumber", "case_no")), None)

        print(f"[i] Cột Alert ID = '{id_col}' | cột cohort = '{cohort_col}' | "
              f"cột kịch bản = '{scen_col}' | cột case = '{case_col}'")

        rows, seen, dups = [], {}, {}
        for r in reader:
            if (r.get(cohort_col) or "").strip().upper() != cohort.upper():
                continue
            scen = (r.get(scen_col) or "").strip().upper() if scen_col else ""
            if scenarios and scen not in scenarios:
                continue
            case_ref = (r.get(case_col) or "").strip() if case_col else ""
            for aid in ID_SPLIT.split((r.get(id_col) or "").strip()):
                if not aid:
                    continue
                if aid in seen:
                    dups.setdefault(aid, [seen[aid]]).append(case_ref)
                    continue
                seen[aid] = case_ref
                rows.append({"alert_id": aid, "case": case_ref, "scenario": scen})
        if dups:
            print(f"[!] Alert ID trùng giữa các case (chỉ gửi 1 lần): {dups}")
        return rows


# ---------------------------------------------------------------- Lấy alert
def ssl_ctx(insecure):
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def fetch_from_indexer(url, user, password, index, ids, ctx):
    found = {}
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    for i in range(0, len(ids), 200):
        chunk = ids[i:i + 200]
        body = json.dumps({"size": len(chunk) * 3,
                           "query": {"terms": {"id": chunk}}}).encode()
        req = urllib.request.Request(
            f"{url.rstrip('/')}/{index}/_search", data=body, method="POST",
            headers={"Content-Type": "application/json", "Authorization": f"Basic {auth}"})
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=60) as resp:
                data = json.load(resp)
        except urllib.error.HTTPError as e:
            sys.exit(f"[!] Indexer trả lỗi {e.code}: {e.read()[:300]!r}")
        except urllib.error.URLError as e:
            sys.exit(f"[!] Không kết nối được Indexer {url}: {e.reason}")
        for hit in data.get("hits", {}).get("hits", []):
            src = hit.get("_source", {})
            aid = str(src.get("id", ""))
            if aid in chunk and aid not in found:
                found[aid] = src
    return found


def open_any(path):
    return gzip.open(path, "rt", encoding="utf-8", errors="replace") if path.endswith(".gz") \
        else open(path, encoding="utf-8", errors="replace")


def fetch_from_files(patterns, ids):
    wanted, found = set(ids), {}
    paths = []
    for p in patterns:
        paths.extend(sorted(glob.glob(p, recursive=True)) or [p])
    for path in paths:
        if not os.path.isfile(path):
            print(f"[!] Bỏ qua, không thấy file: {path}")
            continue
        try:
            with open_any(path) as f:
                for line in f:
                    if '"id"' not in line:
                        continue
                    try:
                        alert = json.loads(line)
                    except ValueError:
                        continue
                    aid = str(alert.get("id", ""))
                    if aid in wanted and aid not in found:
                        found[aid] = alert
        except PermissionError:
            sys.exit(f"[!] Không có quyền đọc {path}. Chạy lại bằng sudo.")
        if len(found) == len(wanted):
            break
    return found


# ---------------------------------------------------------------- Payload / gửi
def wazuh_shuffle_payload(alert):
    """Giống generate_msg() trong /var/ossec/integrations/shuffle.py."""
    rule = alert.get("rule", {})
    level = int(rule.get("level", 0) or 0)
    severity = 1 if level <= 4 else (2 if level <= 7 else 3)
    return {
        "severity": severity,
        "pretext": "WAZUH Alert",
        "title": rule.get("description", "N/A"),
        "text": alert.get("full_log"),
        "rule_id": rule.get("id"),
        "timestamp": alert.get("timestamp"),
        "id": alert.get("id"),
        "all_fields": alert,
    }


def read_hook_url(ossec_conf):
    try:
        text = open(ossec_conf, encoding="utf-8", errors="replace").read()
    except PermissionError:
        sys.exit(f"[!] Không có quyền đọc {ossec_conf}. Chạy bằng sudo hoặc truyền --webhook-url.")
    except FileNotFoundError:
        sys.exit(f"[!] Không thấy {ossec_conf}. Hãy truyền --webhook-url.")
    hooks = []
    for block in re.findall(r"<integration>(.*?)</integration>", text, re.S):
        name = re.search(r"<name>\s*(.*?)\s*</name>", block, re.S)
        hook = re.search(r"<hook_url>\s*(.*?)\s*</hook_url>", block, re.S)
        if name and hook and "shuffle" in name.group(1).lower():
            hooks.append(hook.group(1))
    if len(hooks) != 1:
        sys.exit(f"[!] Tìm thấy {len(hooks)} hook Shuffle trong {ossec_conf}: {hooks}\n"
                 f"    Hãy chỉ rõ bằng --webhook-url")
    return hooks[0]


def post_json(url, payload, ctx, timeout):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return resp.status, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except urllib.error.URLError as e:
        return 0, str(e.reason)


# ---------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cases-csv", required=True, help="File *_cases.csv của script so sánh")
    ap.add_argument("--cohort", default="BASELINE")
    ap.add_argument("--scenarios", default="", help="VD: XSS,CMDI (để trống = tất cả)")
    ap.add_argument("--alert-id-column")
    ap.add_argument("--cohort-column")
    ap.add_argument("--scenario-column")

    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--indexer-url", help="VD: https://127.0.0.1:9200")
    src.add_argument("--alerts-json", nargs="+",
                     help="alerts.json và/hoặc file đã xoay vòng (.json.gz), hỗ trợ glob")
    ap.add_argument("--indexer-user", default="admin")
    ap.add_argument("--indexer-index", default="wazuh-alerts-*")

    ap.add_argument("--webhook-url", help="Bỏ trống = tự đọc hook_url Shuffle trong ossec.conf")
    ap.add_argument("--ossec-conf", default="/var/ossec/etc/ossec.conf")
    ap.add_argument("--format", choices=["wazuh-shuffle", "raw"], default="wazuh-shuffle",
                    help="wazuh-shuffle = giống Wazuh gửi; raw = chỉ alert JSON")
    ap.add_argument("--delay", type=float, default=5.0, help="Giây nghỉ giữa 2 lần gửi")
    ap.add_argument("--limit", type=int, default=0, help="Chỉ gửi N alert đầu (để thử)")
    ap.add_argument("--timeout", type=float, default=30.0)
    ap.add_argument("--insecure-lab", action="store_true", help="Bỏ kiểm tra TLS (chỉ lab)")
    ap.add_argument("--dry-run", action="store_true", help="Không gửi, chỉ in payload mẫu và ghi file")
    ap.add_argument("--yes", action="store_true", help="Không hỏi xác nhận")
    ap.add_argument("--output-prefix", default="replay_rerun")
    a = ap.parse_args()

    ctx = ssl_ctx(a.insecure_lab)
    if a.insecure_lab:
        print("WARNING: INSECURE lab TLS.")

    scenarios = {s.strip().upper() for s in a.scenarios.split(",") if s.strip()}
    rows = load_baseline_ids(a.cases_csv, a.alert_id_column, a.cohort_column, a.cohort,
                             a.scenario_column, scenarios)
    if not rows:
        sys.exit(f"[!] Không có alert nào thuộc cohort {a.cohort} trong {a.cases_csv}")
    print(f"[i] Số Alert ID {a.cohort} cần gửi lại: {len(rows)}")

    ids = [r["alert_id"] for r in rows]
    if a.indexer_url:
        pw = os.environ.get("WAZUH_INDEXER_PASSWORD") or getpass.getpass(
            f"Mật khẩu Wazuh Indexer cho '{a.indexer_user}' (ẩn): ")
        alerts = fetch_from_indexer(a.indexer_url, a.indexer_user, pw, a.indexer_index, ids, ctx)
    else:
        alerts = fetch_from_files(a.alerts_json, ids)

    missing = [r for r in rows if r["alert_id"] not in alerts]
    rows = [r for r in rows if r["alert_id"] in alerts]
    print(f"[i] Tìm thấy alert gốc: {len(rows)} | Không thấy: {len(missing)}")
    if missing:
        miss_path = f"{a.output_prefix}_missing_alerts.csv"
        with open(miss_path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["alert_id", "case", "scenario"])
            w.writeheader()
            w.writerows(missing)
        print(f"[!] Danh sách không tìm thấy: {miss_path}")
    if not rows:
        sys.exit("[!] Không có alert nào để gửi.")

    rows.sort(key=lambda r: str(alerts[r["alert_id"]].get("timestamp", "")))
    if a.limit:
        rows = rows[:a.limit]

    build = wazuh_shuffle_payload if a.format == "wazuh-shuffle" else (lambda x: x)
    payload_path = f"{a.output_prefix}_payloads.jsonl"
    with open(payload_path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(build(alerts[r["alert_id"]]), ensure_ascii=False) + "\n")

    print("\n==== PAYLOAD MẪU (alert đầu tiên) - so với execution argument của Webhook 1 ====")
    print(json.dumps(build(alerts[rows[0]["alert_id"]]), ensure_ascii=False, indent=2)[:3000])
    print(f"\n[i] Đã ghi toàn bộ payload: {payload_path}")

    if a.dry_run:
        print("[i] DRY-RUN: không gửi gì.")
        return

    hook = a.webhook_url or read_hook_url(a.ossec_conf)
    print(f"\n[i] Webhook: {hook}")
    print(f"[i] Sẽ gửi {len(rows)} alert, nghỉ {a.delay}s giữa mỗi lần "
          f"(~{int(len(rows) * a.delay / 60) + 1} phút).")
    if not a.yes and input("Gõ YES để bắt đầu gửi: ").strip() != "YES":
        sys.exit("Đã huỷ.")

    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    log_path = f"{a.output_prefix}_log.csv"
    ok = fail = 0
    with open(log_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["sent_at_utc", "wazuh_alert_id", "baseline_case", "scenario", "rule_id",
                    "http_status", "shuffle_execution_id", "response"])
        for i, r in enumerate(rows, 1):
            alert = alerts[r["alert_id"]]
            status, body = post_json(hook, build(alert), ctx, a.timeout)
            exec_id = ""
            try:
                exec_id = json.loads(body).get("execution_id", "")
            except (ValueError, AttributeError):
                pass
            good = 200 <= status < 300
            ok, fail = ok + good, fail + (not good)
            w.writerow([datetime.now(timezone.utc).isoformat(timespec="seconds"), r["alert_id"],
                        r["case"], r["scenario"], alert.get("rule", {}).get("id", ""),
                        status, exec_id, body[:300]])
            f.flush()
            print(f"[{i}/{len(rows)}] {r['alert_id']} case={r['case']} {r['scenario']} "
                  f"-> HTTP {status} {'OK' if good else 'LỖI: ' + body[:120]}")
            if i < len(rows):
                time.sleep(a.delay)

    print(f"\n==== XONG ====\nBắt đầu gửi lúc (UTC): {started}\nThành công: {ok} | Lỗi: {fail}")
    print(f"Nhật ký: {log_path}")
    print("Ghép case cũ/mới theo wazuh_alert_id; case AGENT tạo sau mốc thời gian trên là case chạy lại.")


if __name__ == "__main__":
    main()
