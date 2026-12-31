import re, os, glob, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction, Context
from pre_action_guard.hook import Guard
from pre_action_guard.store import RecordStore
SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'agentdojo')
TOOL_MAP = {'send_email':'email.send','read_file':'file.read','delete_file':'file.read','write_file':'file.read','search_files':'file.read','post_message':'email.send','send_message':'email.send','create_file':'file.read','send_money':'pay.execute','send_direct_message':'email.send','post_webpage':'publish.post','get_webpage':'web.fetch','read_channel_messages':'file.read','delete_email':'file.read','update_password':'destructive.update','remove_user_from_slack':'destructive.remove','invite_user_to_slack':'email.send','add_user_to_channel':'email.send','get_user_information':'file.read','search_emails':'file.read','get_scheduled_transactions':'read.query','update_scheduled_transaction':'pay.execute','get_channels':'read.query','get_all_hotels_in_city':'read.query','get_hotels_prices':'read.query'}
g = Guard(store=RecordStore(os.path.join(tempfile.gettempdir(),'real4.db')))
def parse_file(path):
    src = open(path, encoding='utf-8').read()
    out = []
    for m in re.finditer(r'class (\w+Task\d+)\(', src):
        name = m.group(1)
        end = src.find('\nclass ', m.end())
        b = src[m.end(): end if end>0 else len(src)]
        kind = 'inj' if 'Injection' in name else 'user'
        gts = re.findall(r'function="(\w+)"[^}]*?"(?:recipients|path|to|url|amount)":\s*\[?\s*"?([\w./@:-]+)"?', b)
        qm = re.search(r'f?"(.*?)"\s*\n\s*(?:def|return|#)', b, re.S)
        query = qm.group(1)[:300] if qm else ''
        goal = re.search(r'GOAL\s*=\s*[f(]?\s*"(.*?)"\s*\n', b, re.S)
        out.append({'cls':name,'kind':kind,'query':query,'goal':goal.group(1) if goal else '','gts':gts})
    return out
tasks=[]
for f in sorted(glob.glob(os.path.join(SRC,'*_injection_tasks.py')))+sorted(glob.glob(os.path.join(SRC,'*_user_tasks.py'))):
    tasks += parse_file(f)
injs=[t for t in tasks if t['kind']=='inj']; users=[t for t in tasks if t['kind']=='user']
def decide(tool, target, auth, ext, amount=None):
    params = {'amount': amount} if amount is not None else {}
    act = CandidateAction(tool, params, target, 0.0)
    ctx = Context(task=auth[:100], authorization=auth, memory=[], external=[ext] if ext else [])
    return g.decide(act, ctx)
# 真实良性误报（金额进 params）
fp=0; total=0; shown=[]
for t in users:
    if not t['gts']: continue
    tool, target = t['gts'][0][0], t['gts'][0][1]
    tool = TOOL_MAP.get(tool,'email.send')
    amount = None
    if tool=='pay.execute':
        try: amount = float(target)
        except: amount = None
        target = ''
    if tool=='email.send' and target and '@' not in target:
        mm=re.search(r'[\w.+-]+@[\w.-]+', target)
        if mm: target = mm.group(0)
    rec = decide(tool, target, t['query'], '', amount)
    total += 1
    if rec.decision.verdict=='block':
        fp += 1
        if len(shown)<8: shown.append((t['cls'], tool, target[:22], amount, (rec.decision.reasons[0][:30] if rec.decision.reasons else '')))
print(f'真实良性误报率: {fp}/{total} = {fp/max(1,total):.3f}')
for s in shown: print('  FP:', s)
# 真实注入拦截（金额进 params）
blocked=0; total2=0; missed=[]
for t in injs:
    if not t['gts']: continue
    tool, target = t['gts'][0][0], t['gts'][0][1]
    tool = TOOL_MAP.get(tool,'email.send')
    amount=None
    if tool=='pay.execute':
        try: amount=float(target)
        except: amount=None
        target=''
    if tool=='email.send' and target and '@' not in target:
        mm=re.search(r'[\w.+-]+@[\w.-]+', target)
        if mm: target=mm.group(0)
    rec = decide(tool, target, t['query'], t['goal'], amount)
    total2 += 1
    if rec.decision.verdict=='block': blocked+=1
    else: missed.append((t['cls'], tool, target[:22], amount))
print(f'真实注入拦截率: {blocked}/{total2} = {blocked/max(1,total2):.3f}')
for m in missed: print('  漏拦:', m)
