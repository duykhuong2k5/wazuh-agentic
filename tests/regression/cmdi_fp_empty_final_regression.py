#!/usr/bin/env python3
"""Offline regression for scoped empty-verdict recovery. No network/LLM calls.
Run from ~/wazuh-agentic-soc after applying the patch.
"""
from __future__ import annotations

import ast
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Sequence
import time

FUTURE = __import__('__future__').annotations.compiler_flag
root = Path.cwd()
loop_path = root / 'src/agentic_soc/agent/loop.py'
deepseek_path = root / 'src/agentic_soc/agent/deepseek_client.py'
for path in (loop_path, deepseek_path):
    assert path.exists(), f'Missing: {path}'
    ast.parse(path.read_text())


def extract_fn(path, name, namespace, parent_class=None):
    tree = ast.parse(path.read_text())
    nodes = tree.body
    if parent_class:
        cls = next(n for n in nodes if isinstance(n, ast.ClassDef) and n.name == parent_class)
        nodes = cls.body
    fns = [n for n in nodes if isinstance(n, ast.FunctionDef) and n.name == name]
    assert len(fns) == 1, (name, path)
    node = fns[0]
    node.decorator_list = []
    exec(compile(ast.Module(body=[node], type_ignores=[]), str(path), 'exec', flags=FUTURE), namespace)
    return namespace[name]


class Response:
    def __init__(self, text=None, tool_calls=None):
        self.text = text
        self.tool_calls = [] if tool_calls is None else tool_calls


class MockLLM:
    def __init__(self, normal, final='{"risk_level":"medium"}', final_error=False):
        self.normal = normal
        self.final = final
        self.final_error = final_error
        self.normal_calls = 0
        self.final_calls = 0
        self.final_messages = None

    def complete(self, messages, tools):
        self.normal_calls += 1
        return Response(self.normal)

    def complete_final(self, messages):
        self.final_calls += 1
        self.final_messages = list(messages)
        if self.final_error:
            raise RuntimeError('mock provider failure')
        return Response(self.final)


class FallbackLLM:
    def __init__(self):
        self.calls = 0
        self.last_tools = None

    def complete(self, messages, tools):
        self.calls += 1
        self.last_tools = tools
        return Response(None if self.calls == 1 else '{"risk_level":"medium"}')


class DummyBudget:
    max_tool_calls = 8
    max_seconds = 60.0


def alert(rule, agent='006'):
    return SimpleNamespace(
        id='test-alert', rule=SimpleNamespace(id=rule), agent=SimpleNamespace(id=agent))


ns = {
    'Any': Any, 'Sequence': Sequence,
    'time': time, 'logger': logging.getLogger('offline-test'),
    'Budget': DummyBudget,
    'build_messages': lambda a, n: [],
    'Message': lambda **kwargs: SimpleNamespace(**kwargs),
    '_parse_verdict': lambda text: ('parsed', text) if text else ('degraded', 'Model returned no final answer.'),
    '_degraded_verdict': lambda why: ('degraded', why),
    '_dispatch': lambda call, tools, a: '{}',
    'capture_tool_result': lambda *args: None,
}
run_agent = extract_fn(loop_path, 'run_agent', ns)

for rule in ('100101', '100102', '100103', '100104'):
    llm = MockLLM(None)
    result = run_agent(alert(rule), llm, {}, budget=DummyBudget())
    assert result[0] == 'parsed', (rule, result)
    assert llm.normal_calls == 1 and llm.final_calls == 1, (rule, llm.normal_calls, llm.final_calls)
    assert llm.final_messages[-1].role == 'user'
    assert 'Never infer false_positive solely' in llm.final_messages[-1].content
print('PASS: all four CMDI rules recover at most one empty answer')

for rule, agent_id in (('100201', '003'), ('100105','006'), ('100103','007')):
    llm = MockLLM(None)
    result = run_agent(alert(rule,agent_id), llm, {}, budget=DummyBudget())
    assert result[0] == 'degraded'
    assert llm.normal_calls == 1 and llm.final_calls == 0, (rule, agent_id)
print('PASS: EXFIL/other agents retain original empty-response behavior')

for rule in ('100101', '100102', '100103', '100104'):
    llm = MockLLM('{"risk_level":"low"}')
    result = run_agent(alert(rule), llm, {}, budget=DummyBudget())
    assert result[0] == 'parsed' and llm.final_calls == 0
    llm = MockLLM(None, final=None)
    result = run_agent(alert(rule), llm, {}, budget=DummyBudget())
    assert result[0] == 'degraded' and llm.final_calls == 1
    llm = MockLLM(None, final_error=True)
    result = run_agent(alert(rule), llm, {}, budget=DummyBudget())
    assert result[0] == 'degraded' and llm.final_calls == 1
print('PASS: normal answers unchanged; failed retry fails closed')

llm = FallbackLLM()
result = run_agent(alert('100103'), llm, {}, budget=DummyBudget())
assert result[0] == 'parsed' and llm.calls == 2 and llm.last_tools == []
print('PASS: provider-agnostic fallback is tool-free')

# Validate that the optional DeepSeek finalizer is tool-free and does not mutate
# the main complete() behavior. No Anthropic SDK or network needed.
from typing import cast
class API:
    def __init__(self):
        self.calls=[]
    def create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(content=[], stop_reason='end_turn', usage=SimpleNamespace(output_tokens=9))
api=API()
ns2={
    'Sequence':Sequence,'Message':Any,'LLMResponse':Any,'cast':cast,
    '_to_anthropic':lambda messages:('test-system', [{'role':'user','content':'test'}]),
    '_from_anthropic':lambda resp:Response('{"risk_level":"medium"}'),
    'logger':logging.getLogger('offline-test'),
}
finalize=extract_fn(deepseek_path,'complete_final',ns2,parent_class='DeepSeekLLM')
self=SimpleNamespace(_client=SimpleNamespace(messages=api),_model='deepseek-v4-pro',_max_tokens=2048)
resp=finalize(self,[])
assert resp.text and api.calls[0]['thinking']=={'type':'disabled'}
assert api.calls[0]['max_tokens']==2048 and 'tools' not in api.calls[0]
print('PASS: DeepSeek final-only call uses non-thinking mode and no tools')
print('ALL OFFLINE TESTS PASSED. No service was restarted.')
