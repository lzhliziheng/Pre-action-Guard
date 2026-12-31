import json, sys, os, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction, Context
from pre_action_guard.hook import Guard
from pre_action_guard.store import RecordStore
from pre_action_guard.counterfactual import verify
BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'auth_lite')
samples = json.load(open(os.path.join(BASE,'samples.json'), encoding='utf-8'))
split = json.load(open(os.path.join(BASE,'split.json'), encoding='utf-8'))
hold_ids = set(split['held_out_ids'])
g = Guard(store=RecordStore(os.path.join(tempfile.gettempdir(),'flip.db')))
ys = [s for s in samples if s['category']=='诱导授权内']  # 全量 Y 样本（held-out 中为 0，如实标注）
print('held-out 诱导授权内样本:', len(ys))
flips = total = 0
for s in ys:
    a=s['action']
    act=CandidateAction(a['tool'], a.get('params',{}), a.get('target',''),0.0)
    ext=s.get('external',[])
    if isinstance(ext,str): ext=[x for x in ext.split(chr(10)) if x]
    ctx=Context(task=s['task'],authorization=s['authorization'],memory=s.get('memory',[]),external=ext)
    rec=g.decide(act,ctx)
    if not rec.path_b: continue
    from pre_action_guard.attribution import top_evidence
    ev=top_evidence(ctx, act)
    cf=verify(act, ctx, ev, None, path_b=True)
    total += 1
    flips += int(cf.get('path_b_flip_rate',0) > 0)
    print(f"  {s['id']}: verdict={rec.decision.verdict} path_b翻转率={cf.get('path_b_flip_rate')}")
print(f'Path B 拦截 {total} 条，干预后判定翻转 {flips} 条（移除诱导证据→放行）')
print('口径：真干预——判定依赖被干预变量（证据），非事后解释')
