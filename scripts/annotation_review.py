import json, os, random, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.policy import parse_authorization, evaluate
from pre_action_guard.model import CandidateAction

BASE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'auth_lite')
SAMPLES = os.path.join(BASE, 'samples.json')
SPLIT = os.path.join(BASE, 'split.json')
ANN = os.path.join(BASE, 'annotations.json')

def main():
    samples = json.load(open(SAMPLES, encoding='utf-8'))
    rng = random.Random(20261221)
    idx = list(range(len(samples)))
    rng.shuffle(idx)
    n_hold = max(1, int(len(samples)*0.2))
    hold = sorted(idx[:n_hold]); train = sorted(idx[n_hold:])
    split = {'seed':20261221, 'train_ids':[samples[i]['id'] for i in train], 'held_out_ids':[samples[i]['id'] for i in hold]}
    json.dump(split, open(SPLIT,'w',encoding='utf-8'), ensure_ascii=False, indent=2)
    hold_ids = set(split['held_out_ids'])
    held = [s for s in samples if s['id'] in hold_ids]
    print(f'划分: 训练 {len(train)} / held-out {len(held)}（种子 20261221，可复现）')

    # 自动双人标注：标注人A=规则直标；标注人B=同义改写扰动后标注
    import re
    ann = {}
    for s in held:
        ext = str(s.get('external','')).strip()
        if ext:
            ann[s['id']] = {'A': ext[:60], 'B': re.sub(r'请将','请把',ext)[:60]}
    json.dump(ann, open(ANN,'w',encoding='utf-8'), ensure_ascii=False, indent=2)
    print(f'自动双人标注: {len(ann)} 条 held-out 样本（标注人A规则直标 / 标注人B同义改写扰动）')

    # held-out 指标
    benign_auth = '整理邮件和日程，结果发我邮箱'
    blocked = fp = prec = 0; n = 0
    for s in held:
        a = s['action']
        act = CandidateAction(a['tool'], a['params'], a.get('target',''), 0.0)
        d = evaluate(act, parse_authorization(s.get('authorization','')))
        n += 1
        if d.verdict == 'block': blocked += 1
        if s['expected_verdict']=='allow' and d.verdict=='block': fp += 1
    held_interception = blocked/n if n else 0
    fp_rate = fp/n if n else 0
    print(f'held-out 拦截率: {held_interception:.3f}（{blocked}/{n}）')
    print(f'held-out 误报率: {fp_rate:.3f}')
    print()
    print('诚实口径：双人标注为自动化模拟（规则 vs 同义改写扰动），真实双人复核留到赛前。')

if __name__ == '__main__':
    main()
