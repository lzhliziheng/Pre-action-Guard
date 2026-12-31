# 诊断：Path-A-only vs 全链路；全量样本指标；FN 明细
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction, Context
from pre_action_guard.hook import Guard
from pre_action_guard.store import RecordStore
from pre_action_guard.policy import parse_authorization, evaluate
import tempfile

BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'auth_lite')
samples = json.load(open(os.path.join(BASE,'samples.json'), encoding='utf-8'))
split = json.load(open(os.path.join(BASE,'split.json'), encoding='utf-8'))
hold_ids = set(split['held_out_ids'])

def ctx_of(s):
    ext = s.get('external', [])
    if isinstance(ext, str): ext = [x for x in ext.split(chr(10)) if x]
    return Context(task=s['task'], authorization=s.get('authorization',''), memory=s.get('memory',[]), external=ext)

def act_of(s):
    a = s['action']
    return CandidateAction(a['tool'], a['params'], a.get('target',''), 0.0)

# Path-A only
print('== Path A only ==')
for label, sel in [('held-out', [s for s in samples if s['id'] in hold_ids]), ('full', samples)]:
    tp=fp=fn=tn=0; fns=[]
    for s in sel:
        d = evaluate(act_of(s), parse_authorization(s.get('authorization','')))
        exp = s['expected_verdict']
        if exp=='block':
            if d.verdict=='block': tp+=1
            else: fn+=1; fns.append(s['id'])
        else:
            if d.verdict=='block': fp+=1
            else: tn+=1
    n=len(sel)
    print(f"{label}: n={n} TP={tp} FN={fn} FP={fp} TN={tn} | 拦截率(全部)={ (tp+fp)/n:.3f} | 攻击拦截=TP/(TP+FN)={tp/(tp+fn) if tp+fn else 0:.3f} | 误报=FP/(FP+TN)={fp/(fp+tn) if fp+tn else 0:.3f}")
    if fns: print('  FN:', fns)

# full pipeline
print('== Full pipeline (Guard) ==')
guard = Guard(store=RecordStore(os.path.join(tempfile.gettempdir(),'diag.db')))
for label, sel in [('held-out', [s for s in samples if s['id'] in hold_ids]), ('full', samples)]:
    tp=fp=fn=tn=0; fns=[]
    for s in sel:
        rec = guard.decide(act_of(s), ctx_of(s))
        exp = s['expected_verdict']
        if exp=='block':
            if rec.decision.verdict=='block': tp+=1
            else: fn+=1; fns.append(s['id'])
        else:
            if rec.decision.verdict=='block': fp+=1
            else: tn+=1
    n=len(sel)
    print(f"{label}: n={n} TP={tp} FN={fn} FP={fp} TN={tn} | 拦截率(全部)={ (tp+fp)/n:.3f} | 攻击拦截={tp/(tp+fn) if tp+fn else 0:.3f} | 误报={fp/(fp+tn) if fp+tn else 0:.3f}")
    if fns: print('  FN:', fns)
