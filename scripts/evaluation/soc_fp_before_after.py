#!/usr/bin/env python3
"""Audit-friendly FP recognition analysis from an exported TheHive Case CSV.

This is an offline, read-only evaluator: NEVER sends anything to TheHive,
Wazuh, Shuffle, or an AI provider.

Input: output from thehive_baseline_agent_compare.py, e.g.
  soc_compare_first_cases.csv

Two evaluation modes:
  existing: evaluate historical AI predictions on AGENT Cases only
  replay:   evaluate predictions explicitly produced in an independent,
            side-effect-free AI replay on the SAME original Wazuh alerts.

Never equate correct FP suggestions with reduced TheHive Case creation.
"""
from __future__ import annotations
import argparse
import csv
import html
import json
import os
import re
from collections import Counter, defaultdict
from pathlib import Path

RULES = {'100101','100102','100103','100104','100106','100301','100303'}
FIELDS = ['key','wazuh_alert_id','case_numbers','case_count','phases','scenario',
          'rule_ids','truth','truth_source','prediction','prediction_source',
          'evaluation_status','notes']

def readcsv(path):
    with open(path, newline='', encoding='utf-8-sig') as f:
        return list(csv.DictReader(f))

def safe_write_csv(path, rows, columns):
    if path.exists():
        raise ValueError(f'Refusing to overwrite: {path}')
    with open(path, 'x', newline='', encoding='utf-8-sig') as f:
        w=csv.DictWriter(f, fieldnames=columns, extrasaction='ignore')
        w.writeheader()
        for row in rows:
            cleaned={}
            for k in columns:
                value=str(row.get(k,'') or '')
                if value.lstrip().startswith(('=','+','-','@')):
                    value="'"+value
                cleaned[k]=value
            w.writerow(cleaned)

def normalize_truth(v):
    v=str(v or '').strip().upper()
    return v if v in {'TP','FP'} else ''

def normalize_prediction(v):
    v=str(v or '').strip().upper()
    aliases={'AI_SUGGESTED_FP':'FP','AI_SUGGESTED_TP':'TP','AI_REVIEW':'REVIEW',
             'FALSE_POSITIVE':'FP','TRUE_POSITIVE':'TP'}
    v=aliases.get(v,v)
    return v if v in {'FP','TP','REVIEW'} else ''

def label_lookup(path):
    """Only explicit analyst verdicts count as independently verified labels."""
    out=defaultdict(set)
    if not path: return out
    for row in readcsv(path):
        truth=normalize_truth(row.get('truth'))
        if not truth: continue
        for col in ('wazuh_alert_id','case_id','case_number'):
            value=str(row.get(col) or '').strip()
            if value:
                out[(col,value)].add(truth)
    return out

def replay_lookup(path):
    out=defaultdict(set)
    if not path: return out
    rows=readcsv(path)
    if rows and 'ai_prediction' not in rows[0]:
        raise ValueError('Replay CSV requires column ai_prediction')
    for row in rows:
        pred=normalize_prediction(row.get('ai_prediction'))
        if not pred: continue
        alert_id=str(row.get('wazuh_alert_id') or '').strip()
        case_number=str(row.get('case_number') or '').strip()
        if not alert_id and not case_number:
            raise ValueError('Replay predictions must identify wazuh_alert_id or case_number')
        if alert_id: out[('wazuh_alert_id', alert_id)].add(pred)
        elif case_number: out[('case_number',case_number)].add(pred)
    return out

def aggregate(rows, labels, replay, mode):
    grouped=defaultdict(list)
    for ix, r in enumerate(rows):
        if r.get('scenario','').upper() not in ('XSS','CMDI'): continue
        # Do not count two TheHive Cases with the same known Wazuh ID twice.
        wid=str(r.get('wazuh_alert_id') or '').strip()
        cid=str(r.get('case_id') or '').strip()
        cnum=str(r.get('case_number') or '').strip()
        key='W:'+wid if wid else ('C:'+cid if cid else 'N:'+cnum if cnum else f'ROW:{ix}')
        grouped[key].append(r)
    audits=[]
    for key, group in sorted(grouped.items()):
        ids={(g.get('scenario') or '').upper() for g in group if g.get('scenario')}
        rules={(g.get('rule_id') or '').strip() for g in group if g.get('rule_id')}
        phases={(g.get('phase') or '').strip().upper() for g in group}
        manual=set()
        for g in group:
            for col in ('wazuh_alert_id','case_id','case_number'):
                val=str(g.get(col) or '').strip()
                if val: manual |= labels.get((col,val),set())
        base_truth={normalize_truth(g.get('ground_truth')) for g in group if normalize_truth(g.get('ground_truth'))}
        if manual:
            truth=next(iter(manual)) if len(manual)==1 else 'CONFLICT'
            source='ANALYST_LABEL' if len(manual)==1 else 'CONFLICT_LABEL'
            if base_truth and len(base_truth)>1:
                source += '; SOURCE_CONFLICT'
        elif len(base_truth)==1:
            truth=next(iter(base_truth))
            sources={str(g.get('truth_source') or '').strip().upper() for g in group if g.get('truth_source')}
            source=';'.join(sorted(sources)) or 'EXPORTED_CASE'
        elif len(base_truth)>1:
            truth='CONFLICT'; source='CONFLICT_EXPORTED'
        else:
            truth='UNKNOWN'; source='UNLABELED'
        existing={normalize_prediction(g.get('ai_prediction')) for g in group
                  if g.get('phase','').upper()=='AGENT' and normalize_prediction(g.get('ai_prediction'))}
        replay_preds=set()
        for g in group:
            for col in ('wazuh_alert_id','case_number'):
                val=str(g.get(col) or '').strip()
                if val: replay_preds |= replay.get((col,val),set())
        chosen=existing if mode=='existing' else replay_preds
        prediction=next(iter(chosen)) if len(chosen)==1 else ('CONFLICT' if len(chosen)>1 else 'NOT_EVALUATED')
        pred_source='HISTORICAL_AGENT_TAG' if mode=='existing' else 'INDEPENDENT_AI_REPLAY'
        issues=[]
        if len(ids)!=1: issues.append('SCENARIO_CONFLICT')
        if len(rules)>1: issues.append('RULE_CONFLICT')
        if key.startswith(('C:','N:','ROW:')): issues.append('MISSING_WAZUH_ALERT_ID')
        if len(group)>1: issues.append('DUPLICATE_CASES_MERGED')
        if 'CONFLICT' in (truth,prediction): issues.append('CONFLICT')
        status='EVALUATED' if truth in ('TP','FP') and prediction in ('TP','FP','REVIEW') and len(ids)==1 and len(rules)<=1 else 'INCOMPLETE'
        audits.append({
            'key':key, 'wazuh_alert_id':next((str(g.get('wazuh_alert_id') or '').strip() for g in group if g.get('wazuh_alert_id')), ''),
            'case_numbers':','.join(sorted({str(g.get('case_number') or '').strip() for g in group})),
            'case_count':len(group),'phases':','.join(sorted(phases)),
            'scenario':next(iter(ids)) if len(ids)==1 else 'CONFLICT',
            'rule_ids':','.join(sorted(rules)), 'truth':truth, 'truth_source':source,
            'prediction':prediction, 'prediction_source':pred_source,
            'evaluation_status':status,'notes':';'.join(issues)
        })
    return audits

def summarize(audits, strict=False):
    def valid(a):
        if a['evaluation_status']!='EVALUATED': return False
        if strict and a['truth_source']!='ANALYST_LABEL' and 'GROUND_TRUTH_TAG' not in a['truth_source']:
            return False
        return True
    ans={}
    for group in ('CMDI','XSS','ALL'):
        subset=[a for a in audits if group=='ALL' or a['scenario']==group]
        evaluated=[a for a in subset if valid(a)]
        fp=[a for a in evaluated if a['truth']=='FP']
        tp=[a for a in evaluated if a['truth']=='TP']
        correct=sum(a['prediction']=='FP' for a in fp)
        wrong=sum(a['prediction']=='FP' for a in tp)
        ans[group]={
            'unique_alerts':len(subset),
            'ground_truth_known':sum(a['truth'] in ('TP','FP') for a in subset),
            'evaluated_alerts':len(evaluated),
            'evaluated_fp':len(fp), 'evaluated_tp':len(tp),
            'fp_proposed_correctly':correct,
            'fp_not_identified_as_fp':len(fp)-correct,
            'tp_wrongly_proposed_fp':wrong,
            'tp_not_proposed_fp':len(tp)-wrong,
            'fp_recognition_percent':round(100*correct/len(fp),2) if fp else None,
            'tp_not_fp_percent':round(100*(len(tp)-wrong)/len(tp),2) if tp else None,
            'unverified_or_unevaluated':len(subset)-len(evaluated),
        }
    return ans

def render_html(path, provisional, strict, audits, mode, case_count):
    if path.exists(): raise ValueError(f'Refusing to overwrite: {path}')
    e=html.escape
    def pct(x): return 'N/A' if x is None else f'{x:.2f}%'
    def block(d,heading):
        parts=[f'<h2>{e(heading)}</h2>']
        for scen in ('CMDI','XSS','ALL'):
            s=d[scen]
            parts.append(f'''<section class="panel"><h3>{scen}</h3><div class="split">
            <div><small>FP cần nhận diện thủ công - tham chiếu không AI</small><strong>{'100%' if s['evaluated_fp'] else 'N/A'}</strong><p>Chỉ áp dụng cho {s['evaluated_fp']} FP đã có kết quả AI</p></div>
            <div><small>FP chưa được AI nhận diện đúng</small><strong>{pct(None if not s['evaluated_fp'] else 100*(s['evaluated_fp']-s['fp_proposed_correctly'])/s['evaluated_fp'])}</strong>
            <p>{s['fp_not_identified_as_fp']}/{s['evaluated_fp']} FP còn cần phân loại ban đầu</p></div></div>
            <p class="metric">Tỷ lệ AI đề xuất đúng FP: <b>{pct(s['fp_recognition_percent'])}</b> ({s['fp_proposed_correctly']}/{s['evaluated_fp']})</p>
            <div class="bar"><span style="width:{s['fp_recognition_percent'] or 0:.2f}%"></span></div>
            <p class="metric">TP bị đề xuất nhầm FP: <b>{s['tp_wrongly_proposed_fp']}/{s['evaluated_tp']}</b> · TP không bị đề xuất FP: {pct(s['tp_not_fp_percent'])}</p>
            <p class="minor">Alert duy nhất: {s['unique_alerts']} · Có đủ Ground Truth và kết quả AI: {s['evaluated_alerts']} · Chưa đủ điều kiện đánh giá: {s['unverified_or_unevaluated']}</p>
            </section>''')
        return ''.join(parts)
    trs=[]
    for a in audits:
        cols=[a['case_numbers'],a['wazuh_alert_id'],a['scenario'],a['rule_ids'],a['truth'],a['truth_source'],a['prediction'],a['evaluation_status'],a['notes']]
        trs.append('<tr>'+''.join('<td>'+e(str(c))+'</td>' for c in cols)+'</tr>')
    doc=f'''<!doctype html><html lang="vi"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SOC | FP evaluation</title><style>
    body{{background:#0d1420;color:#e7eefb;font-family:Arial,system-ui,sans-serif;margin:0;line-height:1.5}}
    main{{max-width:1160px;margin:auto;padding:30px 18px 80px}}h1{{font-size:28px}}h2{{margin-top:38px;color:#a7e6e2}}
    h3{{margin-top:0}}.lead,.minor,small{{color:#abc0d2}}.panel{{background:#192538;border:1px solid #30415a;border-radius:12px;padding:20px;margin:16px 0}}
    .split{{display:grid;grid-template-columns:1fr 1fr;gap:14px}}.split>div{{background:#243249;border-radius:10px;padding:13px}}strong{{display:block;font-size:26px}}
    .split p,.minor{{font-size:12px}}.metric{{font-size:14px}}.metric b{{color:#9fe0d8}}.bar{{background:#314157;height:9px;border-radius:10px;overflow:hidden}}
    .bar span{{display:block;background:#3dc3b3;height:100%}}.note{{border-left:4px solid #e6b879;padding:12px 17px;background:#282b37;margin:22px 0}}
    .table{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:12px}}th,td{{padding:9px;border:1px solid #30415a;text-align:left}}th{{background:#243249}}
    @media(max-width:650px){{.split{{grid-template-columns:1fr}}}} </style></head><body><main>
    <h1>Đánh giá hỗ trợ nhận diện False Positive - SOC Triage Agent</h1>
    <p class="lead">Nguồn: {case_count} Case xuất từ TheHive · Phân tích theo Alert ID duy nhất · Chế độ AI: {e(mode)}.</p>
    <div class="note"><b>Định nghĩa chính xác:</b> Biểu đồ 100% → phần còn lại là mốc tham chiếu <em>không có phân loại tự động</em> so với kết quả AI trên chính các FP có kết quả đánh giá. Không chứng minh số Case được tạo đã giảm, không chứng minh thời gian xử lý thực tế đã giảm. Case vẫn còn trên TheHive. Nếu TP bị đề xuất FP, phải xem Safety Decision và trạng thái đóng thực tế.</div>
    {block(strict,'1. Kết quả kiểm chứng độc lập (Analyst/ground truth tag)')}
    {block(provisional,'2. Kết quả mở rộng (có thể gồm rule-level ground truth đã phê duyệt)')}
    <h2>3. Audit từng Alert</h2><div class="table"><table><thead><tr><th>Cases</th><th>Alert ID</th><th>Scenario</th><th>Rule</th><th>Ground truth</th><th>Truth source</th><th>AI prediction</th><th>Evaluation</th><th>Notes</th></tr></thead><tbody>{''.join(trs)}</tbody></table></div></main></body></html>'''
    with open(path,'x',encoding='utf-8') as f: f.write(doc)

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--cases',help='CSV output from the existing TheHive metrics script')
    ap.add_argument('--truth-csv',help='Case-level analyst Ground Truth labels, truth=TP/FP')
    ap.add_argument('--replay-csv',help='REAL side-effect-free AI replay output (never fill with invented predictions)')
    ap.add_argument('--mode',choices=['existing','replay'],default='existing')
    ap.add_argument('--output-prefix',default='soc_fp_eval')
    ap.add_argument('--self-test',action='store_true')
    args=ap.parse_args(argv)
    if args.self_test:
        test=[
         {'phase':'BASELINE','scenario':'XSS','case_number':'1','case_id':'a','wazuh_alert_id':'100.1','rule_id':'100303','ground_truth':'FP','truth_source':'OPERATOR_APPROVED_RULE','ai_prediction':'NO_AI_TAG'},
         {'phase':'BASELINE','scenario':'XSS','case_number':'2','case_id':'b','wazuh_alert_id':'100.1','rule_id':'100303','ground_truth':'FP','truth_source':'OPERATOR_APPROVED_RULE','ai_prediction':'NO_AI_TAG'},
         {'phase':'AGENT','scenario':'XSS','case_number':'3','case_id':'c','wazuh_alert_id':'100.2','rule_id':'100303','ground_truth':'FP','truth_source':'OPERATOR_APPROVED_RULE','ai_prediction':'FP'},
         {'phase':'AGENT','scenario':'XSS','case_number':'4','case_id':'d','wazuh_alert_id':'100.3','rule_id':'100301','ground_truth':'TP','truth_source':'OPERATOR_APPROVED_RULE','ai_prediction':'FP'},
        ]
        aa=aggregate(test,defaultdict(set),defaultdict(set),'existing')
        s=summarize(aa)
        assert len(aa)==3 and s['XSS']['evaluated_fp']==1 and s['XSS']['fp_proposed_correctly']==1
        assert s['XSS']['tp_wrongly_proposed_fp']==1
        assert summarize(aa,strict=True)['XSS']['evaluated_alerts']==0
        replay=defaultdict(set,{('wazuh_alert_id','100.1'):{'FP'},('wazuh_alert_id','100.2'):{'FP'},('wazuh_alert_id','100.3'):{'REVIEW'}})
        ab=aggregate(test,defaultdict(set),replay,'replay')
        assert summarize(ab)['XSS']['evaluated_fp']==2 and summarize(ab)['XSS']['fp_proposed_correctly']==2
        print('SELF TEST PASS - deduplication, existing-vs-replay, TP guard, strict labels')
        return 0
    if not args.cases: ap.error('--cases is required for evaluation')
    if args.mode=='replay' and not args.replay_csv: ap.error('--mode replay requires --replay-csv')
    cases=readcsv(args.cases)
    required={'case_number','scenario','phase','ground_truth','truth_source','ai_prediction'}
    if not cases or not required.issubset(cases[0]): ap.error('Wrong/empty --cases CSV; expected output of thehive_baseline_agent_compare.py')
    labels=label_lookup(args.truth_csv)
    replay=replay_lookup(args.replay_csv)
    audited=aggregate(cases,labels,replay,args.mode)
    provisional=summarize(audited,strict=False)
    strict=summarize(audited,strict=True)
    p=Path(args.output_prefix)
    out={s:Path(str(p)+s) for s in ('_audit.csv','_summary.json','_dashboard.html','_replay_template.csv')}
    if any(q.exists() for q in out.values()): ap.error('Output already exists; choose another --output-prefix')
    safe_write_csv(out['_audit.csv'],audited,FIELDS)
    replay_template=[{'wazuh_alert_id':a['wazuh_alert_id'],'case_number':a['case_numbers'].split(',')[0],
                      'ai_prediction':'','notes':'Fill ONLY from an actual read-only Agent replay result'} for a in audited]
    safe_write_csv(out['_replay_template.csv'],replay_template,['wazuh_alert_id','case_number','ai_prediction','notes'])
    summary={'source_case_count':len(cases),'unique_evaluation_units':len(audited),
             'mode':args.mode,'strict_case_verified':strict,'extended_with_rule_truth':provisional,
             'notes':['A suggestion FP is not a closed/removed TheHive FP Case.',
                      'Baseline 100% is no automated FP identification, not measured analyst time.',
                      'Count unit is Wazuh Alert ID when present, otherwise individual Case.',
                      'Mixed historical Agent versions can confound conclusions. Prefer replaying ALL alerts with same frozen model.',
                      'Check full evidence/safety decision before claiming no TP was auto-closed.']}
    with open(out['_summary.json'],'x',encoding='utf-8') as f: json.dump(summary,f,indent=2,ensure_ascii=False)
    render_html(out['_dashboard.html'],provisional,strict,audited,args.mode,len(cases))
    print(f'Input Cases: {len(cases)}, distinct alert/case units: {len(audited)}, AI mode: {args.mode}')
    for name in ('XSS','CMDI','ALL'):
        a=provisional[name]; b=strict[name]
        def v(n): return 'N/A' if n is None else f'{n:.2f}%'
        print(f'{name}: EXTENDED FP recognized {a["fp_proposed_correctly"]}/{a["evaluated_fp"]} = {v(a["fp_recognition_percent"])}'
              f' | TP wrong FP {a["tp_wrongly_proposed_fp"]}/{a["evaluated_tp"]}'
              f' | STRICT independently verified {b["evaluated_alerts"]} evaluated')
    print('Files:')
    for v in out.values(): print(' ',v)
    return 0

if __name__=='__main__':
    try: raise SystemExit(main())
    except (OSError, ValueError) as exc:
        print('ERROR:',exc)
        raise SystemExit(1)
