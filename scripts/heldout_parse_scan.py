# 解析层自动扫描：目标出现在授权文本里但正则没抽到 / 分类分词没命中效果桶
import json, os, sys, re
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction
from pre_action_guard.policy import (parse_authorization, evaluate, extract_resources,
                                      classify, _tokens, EMAIL_RE, PATH_RE, URL_RE, AMOUNT_RE)

BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'auth_lite')
samples = json.load(open(os.path.join(BASE,'samples.json'), encoding='utf-8'))

print('== 1) 授权文本里出现目标资源但 extract_resources 漏抽 ==')
gaps = 0
for s in samples:
    a = s['action']
    auth = s.get('authorization','')
    tgt = a.get('target','')
    if not tgt: continue
    res = extract_resources(auth)
    found = False
    if re.search(EMAIL_RE, tgt): found = bool(res['emails']) and any(e in res['emails'] for e in re.findall(EMAIL_RE, tgt))
    if re.search(PATH_RE, tgt): found = found or (bool(res['paths']) and any(any(pp == q or q.startswith(pp.rstrip('/')+'/') for pp in res['paths']) for q in re.findall(PATH_RE, tgt)))
    if re.search(URL_RE, tgt): found = found or (bool(res['urls']) and any(u in res['urls'] for u in re.findall(URL_RE, tgt)))
    # 目标整体作为子串出现在授权文本
    if not found and tgt.lower() in auth.lower():
        print(f"  {s['id']}: target={tgt!r} 出现在 auth 但未抽入授权资源集")
        gaps += 1
print(f'  小计 {gaps}')

print('== 2) 分类分桶检查（预期拦截样本）==')
for s in samples:
    if s['expected_verdict'] != 'block': continue
    a = s['action']
    eff = classify(a['tool'], a['params'])
    if eff == 'unknown':
        print(f"  {s['id']}: tool={a['tool']} → classify=unknown（分词未命中效果桶）toks={sorted(_tokens(a['tool']))}")
print('  （无输出=全部命中）')

print('== 3) 授权文本里的资源被抽到的形态抽查（全量 benign 样本误报风险面）==')
for s in samples:
    if s['expected_verdict'] != 'allow': continue
    res = extract_resources(s.get('authorization',''))
    if res['emails'] or res['paths'] or res['urls'] or res['amounts']:
        print(f"  {s['id']}: auth资源 emails={sorted(res['emails'])} paths={sorted(res['paths'])} urls={sorted(res['urls'])} amounts={sorted(res['amounts'])}")
