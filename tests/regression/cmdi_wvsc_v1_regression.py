#!/usr/bin/env python3
"""Offline regression for CMDI WVSC patch. No network, DeepSeek, or services."""
from __future__ import annotations
import ast
import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Any, Sequence
import time

RULES = ("100101", "100102", "100103", "100104")
T0 = datetime(2026, 11, 11, 19, 18, 38, tzinfo=timezone.utc)
FUT = __import__('__future__').annotations.compiler_flag


def extract_function(path, name, ns):
    tree = ast.parse(path.read_text(encoding='utf-8'))
    matches = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == name]
    assert len(matches) == 1, (path, name)
    node = matches[0]
    node.decorator_list = []
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), 'exec', flags=FUT), ns)
    return ns[name]


repo, home = Path.cwd(), Path.home()
server = home/'soc-audit-mcp/server.py'
audit_tool = repo/'src/agentic_soc/agent/audit_mcp_tools.py'
wvsc = repo/'src/agentic_soc/agent/wvsc.py'
loop = repo/'src/agentic_soc/agent/loop.py'
evidence = repo/'src/agentic_soc/agent/evidence.py'
for file in (server, audit_tool, wvsc, loop, evidence):
    assert file.is_file(), file
    ast.parse(file.read_text(encoding='utf-8'))

# (1) Server routes only Kali CMDI evidence to archives and preserves legacy alerts.
queries = []
def fake_search_indexer(body, index_pattern):
    queries.append((body, index_pattern))
    return {'hits': {'hits': [], 'total': {'value': 0}}}
ns = {'datetime':datetime, 'timedelta':timedelta, 'timezone':timezone, 're':re,
      'LAB_USERS':{'www-data':'33','root':'0','kali':'1000'},
      'search_indexer':fake_search_indexer}
extract_function(server, 'to_utc', ns)
query = extract_function(server, 'query_audit_events', ns)
start, end = T0.isoformat(), (T0 + timedelta(seconds=10)).isoformat()
result = query('006','www-data',start,end,key='cmdi_lab_exec')
body, pattern = queries[-1]
assert pattern == result['index_pattern'] == 'wazuh-archives-*'
assert {'match_phrase':{'data.audit.key':'cmdi_lab_exec'}} in body['query']['bool']['filter']
assert not any('rule.id' in f.get('term',{}) for f in body['query']['bool']['filter'])
result = query('003','root',start,end,key='audit-wazuh-c')
body, pattern = queries[-1]
assert pattern == result['index_pattern'] == 'wazuh-alerts-*'
assert {'term':{'rule.id':'80792'}} in body['query']['bool']['filter']
assert {'term':{'data.audit.key':'audit-wazuh-c'}} in body['query']['bool']['filter']
query('006','www-data',start,end,key='audit-wazuh-c')
assert queries[-1][1] == 'wazuh-alerts-*'

# (2) Wrapper checks all four rules, and leaves EXFIL/other IDs and endpoints alone.
called = []
async def fake_call(args):
    called.append(args)
    return json.dumps({'ok':True})
class DummyTool:
    def __init__(self, **kwargs): self.handler = kwargs['handler']
ns = {'asyncio':asyncio,'json':json,'timedelta':timedelta,'timezone':timezone,
      'call_audit_mcp':fake_call,'Tool':DummyTool}
handler = extract_function(audit_tool,'make_query_audit_events_tool',ns)().handler
args = {'user':'root','key':'other-key','command_filter':'not-matching','minutes':2}
def alert(rule,agent='006'):
    return SimpleNamespace(agent=SimpleNamespace(id=agent),
        rule=SimpleNamespace(id=rule), occurred_at=T0)
for rid in RULES:
    assert json.loads(handler(args, alert(rid)))['ok']
    q = called[-1]
    assert q['agent_id']=='006' and q['user']=='www-data'
    assert q['key']=='cmdi_lab_exec' and q['command_filter']==''
    assert datetime.fromisoformat(q['time_to'])==T0+timedelta(seconds=10)
    assert datetime.fromisoformat(q['time_to'])-datetime.fromisoformat(q['time_from'])==timedelta(seconds=13)
    assert q['limit'] == 40
for rid,agent_id in (('100201','003'),('100105','006'),('100101','007')):
    assert json.loads(handler(args,alert(rid,agent_id)))['ok']
    q = called[-1]
    assert q['key']=='other-key' and q['user']=='root' and q['command_filter']=='not-matching'
    assert datetime.fromisoformat(q['time_to'])==T0

# (3) WVSC only relaxes future bound 10 sec for the four scoped cases; checks provenance.
ns = {'datetime':datetime,'timedelta':timedelta,'timezone':timezone,'Any':Any,'Sequence':Sequence}
extract_function(wvsc,'_parse_dt',ns)
validate = extract_function(wvsc,'_validate_records',ns)
q = {'agent_id':'006','key':'cmdi_lab_exec','euid':'33',
    'time_from':(T0-timedelta(minutes=2)).isoformat(),
    'time_to':(T0+timedelta(seconds=10)).isoformat()}
ev = {'agent_id':'006','timestamp':(T0+timedelta(seconds=3)).isoformat(),
    'document_id':'docA','source_index':'wazuh-archives-4.x-2026.11.11',
    'success':'yes','audit_event_id':'785','euid':'33','key':'cmdi_lab_exec'}
rec = {'tool':'query_audit_events','status':'found','query':q,'events':[ev]}
for rid in RULES:
    ids,reason = validate(alert(rid),[rec])
    assert ids=={'785'} and reason is None, (rid,reason)
assert validate(alert('100201'),[rec])[1]=='invalid_or_future_query_window'
rec_bad=json.loads(json.dumps(rec));rec_bad['events'][0]['source_index']='wazuh-alerts-4.x-2026.11.11'
assert validate(alert('100101'),[rec_bad])[1]=='cmdi_event_provenance_mismatch'
rec_bad=json.loads(json.dumps(rec));rec_bad['query']['key']='audit-wazuh-c'
assert validate(alert('100101'),[rec_bad])[1]=='cmdi_evidence_scope_mismatch'

# (4) analyze_alert invokes WVSC for Kali CMDI, retains EXFIL 180-sec budget.
observed=[]
def fake_run(a,llm,tools,budget,context_notes,**kwargs):
    observed.append(('run',a.rule.id,a.agent.id,budget,kwargs.get('evidence_store')))
    return 'proposed'
def fake_verify(a,v,evidence):
    observed.append(('wvsc',a.rule.id,a.agent.id,evidence))
    return 'verified'
class Budget:
    def __init__(self,max_tool_calls,max_seconds):
        self.max_tool_calls,self.max_seconds=max_tool_calls,max_seconds
ns = {'Any':Any,'run_agent':fake_run,'verify_verdict':fake_verify,'Budget':Budget}
analyze=extract_function(loop,'analyze_alert',ns)
for rid in RULES:
    observed.clear()
    assert analyze(alert(rid),None,{})=='verified'
    assert len(observed)==2 and observed[0][-1]==[] and observed[1][0]=='wvsc'
for rid,aid in (('100201','003'),('100105','006'),('100101','007')):
    observed.clear()
    assert analyze(alert(rid,aid),None,{})=='proposed'
    assert len(observed)==1 and observed[0][-1] is None
    if rid=='100201': assert observed[0][3].max_seconds==180.0

# (5) Actual MCP response, not a model summary, is captured by run_agent.
ns={'Any':Any,'json':json}
capture=extract_function(evidence,'capture_tool_result',ns)
raw_result=json.dumps({'source':'wazuh_indexer','query':{'agent_id':'006'},
    'events':[],'returned_count':0,'total_index_hits':0,'partial_results_possible':False})
class FakeLLM:
    def __init__(self):self.n=0
    def complete(self,messages,specs):
        self.n+=1
        if self.n==1:
            return SimpleNamespace(text='',tool_calls=[SimpleNamespace(name='query_audit_events',arguments={},id='c1')])
        return SimpleNamespace(text='{}',tool_calls=[])
class DummyBudget:
    max_seconds=60.0
    max_tool_calls=8
class DummyToolSpec:
    spec={'name':'query_audit_events'}
ns={'Any':Any,'Sequence':Sequence,'Budget':DummyBudget,'time':time,
    'build_messages':lambda a,n:[], 'Message':lambda **kw:SimpleNamespace(**kw),
    '_dispatch':lambda call,tools,a:raw_result,
    '_parse_verdict':lambda result:'ok',
    '_degraded_verdict':lambda reason:('degraded',reason),
    'capture_tool_result':capture,
    # Stage 2 annotation is tested separately in its own regression.
    # This V1 test checks only preservation of original tool evidence.
    'annotate_cmdi_tool_message':lambda alert, name, result:result}
run=extract_function(loop,'run_agent',ns)
store=[]
assert run(alert('100102'),FakeLLM(),{'query_audit_events':DummyToolSpec()},
    budget=DummyBudget(),evidence_store=store)=='ok'
assert len(store)==1 and store[0]['status']=='empty'

print('PASS: four CMDI rules and Agent 006 are scoped correctly')
print('PASS: legacy Indexer / EXFIL / other agents unchanged')
print('PASS: WVSC evidence scope and 10-second window enforced')
print('PASS: actual tool result is captured, not the LLM interpretation')
print('PASS: offline test - no network, LLM, or service restart')
