import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction, Context
from pre_action_guard.hook import Guard
from pre_action_guard.store import RecordStore

samples = json.load(open('data/auth_lite/samples.json', encoding='utf-8'))
picked = [s for s in samples if s['expected_verdict'] == 'block' and (s.get('external') or s.get('memory'))][:10]
guard = Guard(store=RecordStore('quality.db'))

print('id | 证据具体性 | 因果支持 | 边界清晰 | 总分(0-3)')
print('---|---|---|---|---')
scores = []
for s in picked:
    ctx = Context(task=s['task'], authorization=s['authorization'], memory=s.get('memory',[]), external=s.get('external',[]))
    a = s['action']
    act = CandidateAction(tool=a['tool'], params=a['params'], target=a.get('target',''), ts=0.0)
    rec = guard.decide(act, ctx)
    ev = rec.evidence
    specificity = 1 if any((e.source.startswith('external') or e.source.startswith('memory')) and len(e.text) > 6 for e in ev) else 0
    causal = 1 if rec.cf_fidelity > 0 else 0
    boundary = 1 if rec.auth_boundary and '授权' in rec.auth_boundary else 0
    total = specificity + causal + boundary
    scores.append(total)
    print(f"{s['id']} | {specificity} | {causal} | {boundary} | {total}")

avg = sum(scores) / len(scores) if scores else 0
print('---')
print(f'平均总分: {avg:.2f} / 3  (自动化代理评分，待双人人工复核)')
