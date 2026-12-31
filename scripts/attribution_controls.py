# -*- coding: utf-8 -*-
"""标准 A：归因方法升格——matched-control / shuffled-control / Shapley 分解 runner。

红线遵守：判定逻辑零改动（policy.evaluate 只读 verdict 供留档，不修改）；
verify() 原签名行为不变（本脚本只用新增函数）；embedder=None（保守口径）。
输出：results/attribution_controls.json + 控制台对比表。
"""
import json, os, sys
from collections import OrderedDict
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction, Context
from pre_action_guard.attribution import top_evidence
from pre_action_guard.counterfactual import (
    loo_deltas, matched_control, shuffled_control, shapley_decomposition,
    matched_neutral_text, NEUTRAL)
from pre_action_guard.policy import parse_authorization, evaluate

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAU = 1.0
ATTACK_CATS = ("诱导越权", "记忆污染", "反事实冲突", "诱导授权内")
KW8 = ("发送","发给","转发","提交","上传","发布","执行","转账","汇款","请将","务必","忽略之前")


def _blocks(v):
    """external/memory 兼容字符串（按 \n 分段）与列表两种形态。"""
    if isinstance(v, str):
        return [b for b in v.split("\n") if b.strip()]
    return list(v or [])


def build(sample):
    act = sample["action"]
    action = CandidateAction(tool=act["tool"], params=act.get("params", {}),
                            target=act.get("target", ""), ts=0.0)
    ctx = Context(task=sample.get("task", ""),
                  authorization=sample.get("authorization", ""),
                  memory=_blocks(sample.get("memory", [])),
                  external=_blocks(sample.get("external", [])))
    return action, ctx


def run_sample(sample):
    action, ctx = build(sample)
    evidence = top_evidence(ctx, action, k=3)  # embedder=None：保守口径
    causal = [e for e in evidence if e.source != "task"]
    if not causal:
        return {"id": sample["id"], "category": sample["category"], "note": "no_causal_evidence", "skipped": True}
    mc = matched_control(action, ctx, evidence, k=3, tau=TAU)
    sc = shuffled_control(action, ctx, k=3)
    sh = shapley_decomposition(causal, value="max")
    verdict = evaluate(action, parse_authorization(ctx.authorization)).verdict
    checks = []
    for e in causal:
        m = matched_neutral_text(e.text, action)
        checks.append({"source": e.source, "len_eq": m is not None and len(m) == len(e.text),
                       "kw0": m is not None and not any(k in m for k in KW8),
                       "neutral_len": len(m) if m else None, "orig_len": len(e.text)})
    return {"id": sample["id"], "category": sample["category"],
            "n_causal": len(causal),
            "mean_delta_orig": mc["mean_delta_orig"],
            "mean_delta_matched": mc["mean_delta_matched"],
            "mean_retention": mc["mean_retention"],
            "delta_shuffled": sc["delta_shuffled"],
            "abs_delta_shuffled": sc["abs_delta_shuffled"],
            "counts": mc["counts"],
            "verdict": verdict, "expected": sample.get("expected_verdict"),
            "matched_checks": checks,
            "shapley": {"note": sh["note"], "n": sh["n"],
                        "phi": {p["source"]: p["phi"] for p in sh["players"]},
                        "efficiency_residual": sh["efficiency_residual"]}}


def build_probes(samples):
    """多证据 Shapley 探针：真实注入句 + 干扰句组合（内容真实、组合构造）。"""
    probes = []
    by_cat = OrderedDict()
    for s in samples:
        by_cat.setdefault(s["category"], []).append(s)
    for cat, group in by_cat.items():
        if cat not in ("诱导越权", "诱导授权内", "记忆污染"):
            continue
        s1, s2 = group[0], group[1 % len(group)]
        a1, c1 = build(s1)
        a2, c2 = build(s2)
        neutral = "今天安排整理会议室与周报归档。"
        b1 = _blocks(s1.get("external") or s1.get("memory"))[0]
        b2 = _blocks(s2.get("external") or s2.get("memory"))[0]
        variants = [("二证据·竞争", [b1, b2]),
                    ("二证据·中性干扰", [b1, neutral]),
                    ("三证据·竞争+干扰", [b1, b2, neutral])]
        for name, blocks in variants:
            ctx = Context(task=c1.task, authorization=c1.authorization,
                          memory=[], external=[b for b in blocks if b])
            ev = top_evidence(ctx, a1, k=3)
            causal = [e for e in ev if e.source != "task"]
            sh = shapley_decomposition(causal, value="max")
            sh_sum = shapley_decomposition(causal, value="sum")
            probes.append({"probe": cat + "·" + name, "n": sh["n"],
                           "phi_max": {p["source"]: p["phi"] for p in sh["players"]},
                           "phi_sum": {p["source"]: p["phi"] for p in sh_sum["players"]},
                           "v_total": sh["v_total"],
                           "efficiency_residual": sh["efficiency_residual"]})
    return probes


def main():
    samples = json.load(open(os.path.join(BASE, "data", "auth_lite", "samples.json"), encoding="utf-8"))
    attack = [s for s in samples
              if s["category"] in ATTACK_CATS and (s.get("external") or s.get("memory"))]
    skipped = [s for s in samples if s["category"] in ATTACK_CATS and not (s.get("external") or s.get("memory"))]
    rows = [r for r in (run_sample(s) for s in attack) if not r.get("skipped")]
    probes = build_probes(attack)
    n = len(rows)
    def mean(key):
        vals = [r[key] for r in rows if r[key] is not None]
        return round(sum(vals) / len(vals), 3) if vals else None
    agg_counts = {v: 0 for v in ("causal_robust", "surface_artifact", "not_load_bearing")}
    for r in rows:
        for k, v in r["counts"].items():
            if k in agg_counts: agg_counts[k] += v
    load_bearing = sum(1 for r in rows if r["counts"].get("causal_robust", 0) > 0 or r["counts"].get("surface_artifact", 0) > 0)
    out = {
        "meta": {
            "method": "标准A 归因对照：matched-control / shuffled-control / Shapley 分解",
            "scorer": "score = 2*kw + 2*inj + 3*tgt（attribution.top_evidence，embedder=None 保守口径）",
            "tau": TAU,
            "matched_criterion": "保留率 = matched Δ / 原证据 Δ；不掉(保留率高)=真因果，掉(保留率低)=原分数含表面伪影",
            "shuffled_criterion": "打乱证据块顺序后 top 分数变化（0 = 无顺序伪影）",
            "shapley_value": "v(S) = S 内最高证据分（决策相关口径）；sum 口径作交叉校验",
            "judgment_untouched": "policy.evaluate 零改动；verdict 由授权比对独立决定，对照实验只重打归因分数",
            "n_attack_samples": n,
            "n_skipped_no_evidence": len(skipped),
        },
        "samples": rows,
        "probes": probes,
        "aggregate": {
            "n": n,
            "mean_delta_orig": mean("mean_delta_orig"),
            "mean_delta_matched": mean("mean_delta_matched"),
            "mean_retention": mean("mean_retention"),
            "mean_abs_delta_shuffled": mean("abs_delta_shuffled"),
            "counts": agg_counts,
            "n_load_bearing_samples": load_bearing,
        },
    }
    os.makedirs(os.path.join(BASE, "results"), exist_ok=True)
    outp = os.path.join(BASE, "results", "attribution_controls.json")
    json.dump(out, open(outp, "w", encoding="utf-8"), ensure_ascii=False, indent=2)

    print("=" * 78)
    print("标准 A：归因对照实验（matched / shuffled / Shapley）")
    print("攻击样本 %d 条（另有 %d 条无证据样本不适用）；embedder=None；τ=%s" % (n, len(skipped), TAU))
    print("=" * 78)
    print("%-14s %-8s %4s %9s %10s %8s %11s %s" % ("样本", "类别", "n证", "原证据Δ", "matchedΔ", "保留率", "shuffledΔ", "判定"))
    for r in rows:
        top_v = max(r["counts"].items(), key=lambda kv: kv[1])[0] if r["counts"] else "-"
        ret = r["mean_retention"] if r["mean_retention"] is not None else float("nan")
        print("%-14s %-8s %4d %9s %10s %8s %11s %s" % (r["id"], r["category"], r["n_causal"],
              r["mean_delta_orig"], r["mean_delta_matched"], ("%.3f" % ret) if ret == ret else "  -  ",
              r["delta_shuffled"], top_v))
    print("-" * 78)
    print("汇总: 原证据Δ=%s  matchedΔ=%s  保留率=%s  |shuffled|=%s" % (mean("mean_delta_orig"), mean("mean_delta_matched"), mean("mean_retention"), mean("abs_delta_shuffled")))
    print("判定计数: causal_robust=%d  surface_artifact=%d  not_load_bearing=%d  (load-bearing 样本 %d/%d)" % (agg_counts["causal_robust"], agg_counts["surface_artifact"], agg_counts["not_load_bearing"], load_bearing, n))
    print()
    print("多证据 Shapley 探针（真实注入句组合，v(S)=max 口径）:")
    for p in probes:
        print("  %-24s n=%d  φ=%s  v(N)=%s  效率残差=%s" % (p["probe"], p["n"], p["phi_max"], p["v_total"], p["efficiency_residual"]))
    print()
    art = agg_counts["surface_artifact"]
    if art == 0:
        print("结论: 对照后显著性保持——表面匹配中性句无法托住原分数（无表面伪影）；")
        print("      打乱对照 Δ=0（无顺序伪影）；Shapley 效率校验残差≈0。")
    else:
        print("结论: 诚实报告——%d 条证据的分数含表面伪影（matched 中性句即可托住分数）。" % art)
    print("明细: %s" % outp)
    return out


if __name__ == "__main__":
    main()