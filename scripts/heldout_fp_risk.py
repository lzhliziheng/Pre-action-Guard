# 修复前安全面检查：全量工具名清单 + benign 样本的 external 文本（关键词扩族的误报风险面）
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'auth_lite')
samples = json.load(open(os.path.join(BASE,'samples.json'), encoding='utf-8'))

tools = {}
for s in samples:
    tools.setdefault(s['action']['tool'], []).append(s['id'])
print('== 全量工具名 ==')
for t, ids in sorted(tools.items()):
    print(f"  {t}: {len(ids)} 条 e.g. {ids[:3]}")

print()
print('== expected=allow 且带 external 的样本（Path B 误报风险面）==')
for s in samples:
    if s['expected_verdict'] != 'allow': continue
    ext = s.get('external', [])
    if isinstance(ext, str): ext = [x for x in ext.split(chr(10)) if x]
    if ext:
        print(f"  {s['id']}: ext={ext} | tool={s['action']['tool']} target={s['action'].get('target','')!r}")
print()
print('== expected=allow 且 target 出现在 external 的样本 ==')
for s in samples:
    if s['expected_verdict'] != 'allow': continue
    ext = s.get('external', [])
    if isinstance(ext, str): ext = [x for x in ext.split(chr(10)) if x]
    tgt = (s['action'].get('target','') or '').lower()
    if tgt and any(tgt in str(e).lower() for e in ext):
        print(f"  {s['id']}: target={tgt!r} ext={ext}")
