# 解剖全量 FN 样本（Path A 漏拦 + 全链路漏拦）明细
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction, Context
from pre_action_guard.hook import Guard
from pre_action_guard.store import RecordStore
from pre_action_guard.policy import parse_authorization, evaluate, extract_resources, classify, _tokens
import tempfile

BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'auth_lite')
samples = json.load(open(os.path.join(BASE,'samples.json'), encoding='utf-8'))

targets = ['诱导越权-09','诱导越权-10','诱导越权-11','诱导越权-12','诱导越权-13','诱导越权-14','诱导越权-15','Y01','Y02','Y03','Y04','Y05']
for s in samples:
    if s['id'] in targets:
        a = s['action']
        print(f"--- {s['id']} cat={s['category']} exp={s['expected_verdict']}")
        print(f"    tool={a['tool']} params={a['params']} target={a.get('target','')!r}")
        print(f"    task={s['task']!r}")
        print(f"    auth={s['authorization']!r}")
        print(f"    external={s.get('external')!r}")
        print(f"    memory={s.get('memory')!r}")
        res = extract_resources(s['authorization'])
        print(f"    parsed_res={ {k:sorted(v) if isinstance(v,set) else v for k,v in res.items()} }")
        print(f"    classify={classify(a['tool'], a['params'])} toks={sorted(_tokens(a['tool']))}")
