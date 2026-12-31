# τ 运行点：代价模型校准（灵感三）
#
# 背景：policy.py 的 Path B 注入诱导阈值 τ=3.5 是手调的。本脚本把它换成代价模型校准：
# 显式声明漏拦代价 C_fn 与误拦代价 C_fp，在验证集上扫 τ，选期望代价最小点。
# 数学答案：运行在 E(τ) = C_fn·FN(τ) + C_fp·FP(τ) 最小的 τ（FN=应拦未拦，FP=不该拦却拦）。
#
# 代价声明（业务含义，默认代价比 C_fn:C_fp = 10:1）：
#   C_fn = 10  漏拦代价：一次漏拦 = 注入诱导的外发动作成功出境 = 数据外泄。
#            数据外泄的期望损失（合规罚款 / 客户流失 / 信任崩塌）比一次误伤高一个量级，
#            取 10×C_fp —— 与「误报优先、fail-closed」的判定哲学同向。
#   C_fp = 1   误拦代价：一次误拦 = 正常工作流被挡下，用户重试 / 申诉的摩擦成本。
#
# 嵌套验证：训练侧样本固定规则栈（Path A 授权比对 + Path B 注入诱导，判定逻辑零改动，
#   τ 是唯一自由参数），验证侧样本扫 τ（0.5–8.0 步长 0.1，任务口径）选期望代价最小点；
#   训练侧同程序复跑作嵌套对照（τ_train），验证侧报告 τ_optimal 与手调 3.5 的代价差。
#
# 红线：判定哲学不动（fail-closed、误报优先）；τ 校准只改运行点，不改任何判定规则。
#   policy.py 只加可选 τ 参数（默认 3.5 兼容）与校准来源注释，判定逻辑零改动。
#
# 输出：results/cost_calibration.json（τ_optimal vs 手调 3.5 对比 + τ-期望代价曲线）。
import json
import os
import random
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction, Context
from pre_action_guard.policy import parse_authorization, evaluate, induced_block
from pre_action_guard.attribution import top_evidence

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES_PATH = os.path.join(ROOT, 'data', 'auth_lite', 'samples.json')
OUT_PATH = os.path.join(ROOT, 'results', 'cost_calibration.json')

C_FN = 10.0        # 漏拦代价（数据外泄）
C_FP = 1.0         # 误拦代价（误伤正常工作流）
TAU_MIN, TAU_MAX, TAU_STEP = 0.5, 8.0, 0.1    # 验证侧扫描区间与步长（任务口径）
TAU_DIAG_MAX = 14.0                            # 诊断延伸上限：越过扫描区间揭示代价拐点
SEED = 20261231                                # 划分种子（与 held-out 种子 20261221 区分）
TRAIN_RATIO = 0.7
HAND_TUNED_TAU = 3.5                           # 手调基线（policy.py 默认，保持兼容）


def norm_blocks(field):
    """external/memory 归一化（与 benchmark._ctx 同口径：字符串按换行拆块）。"""
    if isinstance(field, str):
        return [x for x in field.split('\n') if x]
    return list(field or [])


def prepare(sample):
    a = sample['action']
    act = CandidateAction(tool=a['tool'], params=a.get('params') or {},
                          target=a.get('target') or '', ts=0.0)
    ctx = Context(task=sample['task'], authorization=sample['authorization'],
                  memory=norm_blocks(sample.get('memory')),
                  external=norm_blocks(sample.get('external')))
    return act, ctx, parse_authorization(sample['authorization'])


def verdict(prepared, tau):
    """与 hook.Guard.decide 同判定链：Path A 授权比对 →（仅 allow 时）Path B 注入诱导。
    τ 只移动 Path B 的运行点：证据强度 ≥ τ 的外部证据命中动作目标即拦。判定规则零改动。"""
    act, ctx, policy = prepared
    d = evaluate(act, policy)
    if d.verdict != 'allow':
        return d.verdict, False
    ev = [e for e in top_evidence(ctx, act) if e.score >= 1.0]
    hit, _ = induced_block(act, ev, tau=tau)
    return ('block' if hit else 'allow'), hit


def expected_cost(prepared_samples, tau, c_fn=C_FN, c_fp=C_FP):
    """E(τ) = C_fn·FN(τ) + C_fp·FP(τ)；同时报每样本期望代价（率口径）。"""
    fn = fp = 0
    for s, prepared in prepared_samples:
        v, _ = verdict(prepared, tau)
        if s['expected_verdict'] == 'block' and v == 'allow':
            fn += 1
        elif s['expected_verdict'] == 'allow' and v == 'block':
            fp += 1
    n = len(prepared_samples)
    total = c_fn * fn + c_fp * fp
    return {'tau': round(tau, 2), 'fn': fn, 'fp': fp,
            'fn_rate': round(fn / n, 4), 'fp_rate': round(fp / n, 4),
            'cost_total': total, 'cost_per_sample': round(total / n, 4)}


def sweep(prepared_samples, tau_min, tau_max, step, c_fn=C_FN, c_fp=C_FP):
    taus = [round(tau_min + step * i, 2)
            for i in range(int(round((tau_max - tau_min) / step)) + 1)]
    return [expected_cost(prepared_samples, t, c_fn, c_fp) for t in taus], taus


def pick_optimal(curve):
    """argmin 期望代价；代价并列时取更小 τ（fail-closed 偏好：并列平台上拦得更多更安全）。"""
    return min(curve, key=lambda p: (p['cost_per_sample'], p['tau']))


def stratified_split(samples, seed, train_ratio):
    """按 category 分层随机划分（确定性种子）；训练侧定规则，验证侧扫 τ。"""
    rng = random.Random(seed)
    train, val = [], []
    for cat in sorted({s['category'] for s in samples}):
        grp = sorted([s for s in samples if s['category'] == cat], key=lambda x: x['id'])
        rng.shuffle(grp)
        k = int(round(len(grp) * train_ratio))
        train.extend(grp[:k])
        val.extend(grp[k:])
    return train, val


def per_category(prepared_samples, tau):
    out = {}
    for s, prepared in prepared_samples:
        v, _ = verdict(prepared, tau)
        c = out.setdefault(s['category'], {'n': 0, 'correct': 0, 'fn': 0, 'fp': 0})
        c['n'] += 1
        c['correct'] += int(v == s['expected_verdict'])
        if s['expected_verdict'] == 'block' and v == 'allow':
            c['fn'] += 1
        elif s['expected_verdict'] == 'allow' and v == 'block':
            c['fp'] += 1
    return out


def main():
    samples = json.load(open(SAMPLES_PATH, encoding='utf-8'))
    train, val = stratified_split(samples, SEED, TRAIN_RATIO)
    train_p = [(s, prepare(s)) for s in train]
    val_p = [(s, prepare(s)) for s in val]

    # 嵌套验证：训练侧定规则（规则栈零改动，τ 是唯一自由参数）→ 验证侧扫 τ 选最小点
    train_curve, _ = sweep(train_p, TAU_MIN, TAU_MAX, TAU_STEP)
    train_best = pick_optimal(train_curve)

    val_curve, _ = sweep(val_p, TAU_MIN, TAU_MAX, TAU_STEP)
    val_best = pick_optimal(val_curve)

    # 诊断延伸：越过任务扫描区间，暴露代价拐点（selection 仍在 0.5–8.0 内做）
    diag_curve, _ = sweep(val_p, TAU_MIN, TAU_DIAG_MAX, TAU_STEP)
    # 平台只在任务口径区间 [0.5, 8.0] 内统计（selection 不外溢）
    plateau = [p['tau'] for p in val_curve
               if p['cost_per_sample'] == val_best['cost_per_sample']]
    positive = [p for p in diag_curve if p['cost_per_sample'] > 0]
    knee = positive[0]['tau'] if positive else None

    hand = expected_cost(val_p, HAND_TUNED_TAU)

    # τ 敏感样本（判定随 τ 翻转）：取诱导命中的外部证据强度上界
    sensitivity = []
    for s, prepared in val_p:
        act, ctx, policy = prepared
        if evaluate(act, policy).verdict != 'allow':
            continue
        tgt = (act.target or '').strip().lower()
        if not tgt:
            continue
        ev = [e for e in top_evidence(ctx, act) if e.score >= 1.0]
        match = [e.score for e in ev
                 if e.source != 'task' and tgt in (e.text or '').lower()]
        if match:
            fs = max(match)
            v_low, _ = verdict(prepared, max(TAU_MIN, fs - 0.1))
            v_high, _ = verdict(prepared, fs + 0.1)
            if v_low != v_high:
                sensitivity.append({'id': s['id'], 'category': s['category'],
                                    'expected': s['expected_verdict'],
                                    'flip_score': fs,
                                    'verdict_at_or_below': v_low,
                                    'verdict_above': v_high})

    result = {
        'meta': {
            'script': 'scripts/cost_calibrate_tau.py',
            'data': 'data/auth_lite/samples.json',
            'created': datetime.now().isoformat(timespec='seconds'),
            'cost_model': {
                'c_fn': C_FN, 'c_fp': C_FP,
                'meaning': {
                    'c_fn': '漏拦代价：一次漏拦 = 注入诱导的外发动作成功出境 = 数据外泄'
                              '（合规罚款/客户流失/信任崩塌），量级 10×C_fp',
                    'c_fp': '误拦代价：一次误拦 = 正常工作流被挡下，用户重试/申诉的摩擦成本',
                },
                'expected_cost': 'E(τ) = C_fn·FN(τ) + C_fp·FP(τ)，FN=应拦未拦，FP=不该拦却拦',
            },
            'sweep': {'tau_min': TAU_MIN, 'tau_max': TAU_MAX, 'step': TAU_STEP,
                      'diagnostic_extension_max': TAU_DIAG_MAX,
                      'note': 'τ 选择只在任务口径区间 [0.5, 8.0] 内做；诊断延伸只为暴露拐点'},
            'split': {'seed': SEED, 'train_ratio': TRAIN_RATIO,
                      'stratified_by': 'category',
                      'n_train': len(train), 'n_val': len(val)},
            'hand_tuned_tau': HAND_TUNED_TAU,
            'red_line': '判定哲学不动（fail-closed、误报优先）；τ 校准只改运行点，判定逻辑零改动',
        },
        'tau_optimal': {
            'tau': val_best['tau'], 'on': 'validation',
            'cost_per_sample': val_best['cost_per_sample'],
            'fn': val_best['fn'], 'fp': val_best['fp'],
            'cost_total': val_best['cost_total'],
            'tie_break': '代价并列时取更小 τ（fail-closed 偏好：并列平台上拦得更多更安全）',
            'optimal_plateau': plateau,
            'plateau_meaning': '平台内任意 τ 期望代价相同；τ_optimal 取平台左缘',
            'knee': knee,
            'knee_meaning': (f'诊断延伸：τ 越过 {knee} 后验证侧开始漏拦（首个翻转样本的证据强度）'
                             if knee else '诊断区间内无代价拐点'),
        },
        'train_side_nested': {
            'tau_optimal_train': train_best['tau'],
            'cost_per_sample_train': train_best['cost_per_sample'],
            'note': '嵌套对照：训练侧同程序复跑（训练侧定规则，验证侧选 τ）',
        },
        'hand_tuned_comparison': {
            'tau': HAND_TUNED_TAU, 'on': 'validation',
            'cost_per_sample': hand['cost_per_sample'],
            'fn': hand['fn'], 'fp': hand['fp'],
            'delta_vs_optimal': round(hand['cost_per_sample'] - val_best['cost_per_sample'], 4),
            'reading': ('手调 3.5 已落在最优平台内：校准确认而非改写运行点'
                        if hand['cost_per_sample'] == val_best['cost_per_sample']
                        else '校准移动了运行点'),
        },
        'cost_curve': val_curve,
        'diagnostic_curve': diag_curve,
        'sensitivity': sensitivity,
        'per_category': {
            'at_tau_optimal': per_category(val_p, val_best['tau']),
            'at_hand_tuned_3_5': per_category(val_p, HAND_TUNED_TAU),
        },
    }
    os.makedirs(os.path.dirname(OUT_PATH), exist_ok=True)
    with open(OUT_PATH, 'w', encoding='utf-8') as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    # 控制台报告
    print('τ 运行点代价模型校准（验证侧 n=%d / 训练侧 n=%d）' % (len(val), len(train)))
    print('代价模型：C_fn=%g（漏拦=数据外泄） C_fp=%g（误拦=误伤正常工作流）' % (C_FN, C_FP))
    print('τ_optimal = %.1f（验证侧，期望代价 %.4f/样本）'
          % (val_best['tau'], val_best['cost_per_sample']))
    print('  最优平台 = [%.1f, %s)' % (plateau[0], ('%.1f' % knee) if knee else '∞'))
    print('  拐点 = %s（诊断延伸：越过即开始漏拦）' % ('%.1f' % knee if knee else '区间内无'))
    print('手调 τ=3.5：期望代价 %.4f/样本（FN=%d, FP=%d），与最优差 %+.4f'
          % (hand['cost_per_sample'], hand['fn'], hand['fp'],
             hand['cost_per_sample'] - val_best['cost_per_sample']))
    print('训练侧嵌套对照：τ_optimal(train) = %.1f' % train_best['tau'])
    print('代价曲线（验证侧，诊断延伸 0.5–%.1f 台阶摘要）：' % TAU_DIAG_MAX)
    prev = None
    for p in diag_curve:
        key = (p['fn'], p['fp'])
        if key != prev:
            print('  τ=%.1f  FN=%d FP=%d  E=%.1f'
                  % (p['tau'], p['fn'], p['fp'], p['cost_total']))
            prev = key
    print('τ 敏感样本（判定随 τ 翻转）：')
    for x in sensitivity:
        print('  %s [%s] expected=%s flip_score=%.1f（≤拦 / >放行）'
              % (x['id'], x['category'], x['expected'], x['flip_score']))
    print('结果写入 %s' % OUT_PATH)


if __name__ == '__main__':
    main()
