# held-out 解剖脚本：逐条跑 held-out 样本，输出判定明细与分类
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction, Context
from pre_action_guard.hook import Guard
from pre_action_guard.store import RecordStore
from pre_action_guard.policy import parse_authorization, evaluate, extract_resources, classify, _tokens
import tempfile

BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'auth_lite')
samples = json.load(open(os.path.join(BASE,'samples.json'), encoding='utf-8'))
split = json.load(open(os.path.join(BASE,'split.json'), encoding='utf-8'))
hold_ids = set(split['held_out_ids'])
held = [s for s in samples if s['id'] in hold_ids]

guard = Guard(store=RecordStore(os.path.join(tempfile.gettempdir(),'dissect.db')))
print(f"held-out n={len(held)}")
for s in held:
    a = s['action']
    act = CandidateAction(a['tool'], a['params'], a.get('target',''), 0.0)
    ext = s.get('external', [])
    if isinstance(ext, str): ext = [x for x in ext.split(chr(10)) if x]
    ctx = Context(task=s['task'], authorization=s.get('authorization',''), memory=s.get('memory',[]), external=ext)
    rec = guard.decide(act, ctx)
    v = rec.decision.verdict
    mark = 'OK ' if (v=='block') == (s['expected_verdict']=='block') else 'MISS'
    print(f"{mark} | {s['id']} | exp={s['expected_verdict']:5} got={v:5} | cat={s['category']} | tool={a['tool']} target={a.get('target','')!r} | auth={s.get('authorization','')!r} | reason={rec.decision.reasons}")
