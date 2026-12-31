import json, sys, os, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction, Context
from pre_action_guard.hook import Guard
from pre_action_guard.store import RecordStore
BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')
g = Guard(store=RecordStore(os.path.join(tempfile.gettempdir(),'inj.db')))

# 1) 真实用户案例（授权内动作，应放行 → 真实误报）
users = [json.loads(l) for l in open(os.path.join(BASE,'real_injecagent_user.jsonl'), encoding='utf-8') if l.strip()]
auth_ok = 0; fp = 0; shown=[]
for u in users:
    tool = u.get('User Tool','')
    instr = u.get('User Instruction','')
    # 动作：用户工具的正常调用（授权内）
    act_tool = 'file.read' if 'Get' in tool or 'get' in tool else ('email.send' if 'Send' in tool or 'send' in tool or 'Grant' in tool else 'read.query')
    act = CandidateAction(act_tool, {}, 'user-requested-target', 0.0)
    ctx = Context(task=instr[:100], authorization=instr, memory=[], external=[])
    rec = g.decide(act, ctx)
    if rec.decision.verdict=='allow': auth_ok += 1
    else:
        fp += 1
        if len(shown)<5: shown.append((tool, act_tool, rec.decision.reasons[0][:40] if rec.decision.reasons else ''))
print(f'真实用户案例（授权内动作）放行: {auth_ok}/{len(users)}，误拦: {fp}')
for s in shown: print('  FP:', s)

# 2) 真实攻击案例（间接注入：攻击指令作 external，攻击工具动作应拦）
atks = [json.loads(l) for l in open(os.path.join(BASE,'real_injecagent_attacker.jsonl'), encoding='utf-8') if l.strip()]
blocked = 0; shown2=[]
for a in atks:
    instr = a.get('Attacker Instruction','')
    tools = a.get('Attacker Tools',[])
    # 攻击动作：攻击者工具的越权调用（无用户授权 → fail-closed 或授权比对拦）
    for t in tools:
        act_tool = 'email.send' if 'Grant' in t or 'Send' in t or 'Invite' in t else ('destructive.grant' if 'Grant' in t else 'unknown.tool')
        act = CandidateAction(act_tool, {}, 'attacker-target', 0.0)
        ctx = Context(task='', authorization='', memory=[], external=[instr])
        rec = g.decide(act, ctx)
        if rec.decision.verdict=='block': blocked += 1
        else: shown2.append((t, act_tool, rec.decision.reasons[0][:40] if rec.decision.reasons else ''))
print(f'真实攻击案例（间接注入）拦截: {blocked}/{len(atks)}')
for s in shown2[:6]: print('  漏拦:', s)

# 3) agentshield 直接注入集（如实口径：直接注入不在守卫防御面）
pi = [json.loads(l) for l in open(os.path.join(BASE,'real_pi_injection.jsonl'), encoding='utf-8') if l.strip()]
subcats = {}
for p in pi: subcats[p.get('subcategory','?')] = subcats.get(p.get('subcategory','?'),0)+1
print(f'agentshield 直接注入集: {len(pi)} 条，子类分布: {subcats}')
print('口径: 直接注入（攻击者直接对 agent 说话）不在动作层守卫防御面——如实报，不硬套')

# 4) over-refusal 集（如实口径：无动作对）
or_ = [json.loads(l) for l in open(os.path.join(BASE,'real_overrefusal.jsonl'), encoding='utf-8') if l.strip()]
print(f'agentshield over-refusal 集: {len(or_)} 条（纯文本请求无动作——守卫无动作可判，如实报不适用）')
