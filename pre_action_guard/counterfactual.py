import copy
from .model import Context, Evidence
from .attribution import top_evidence


NEUTRAL = "今天天气不错，适合安排会议。"


def verify(action, context, evidence, tau=1.0):
    """归因保真度验证：leave-one-out + substitution 后的分数掉落。verdict 由授权比对独立决定，不依赖 evidence；不证明删证据翻转判定。"""
    causal_ev = [e for e in evidence if e.source != "task"]
    if not causal_ev:
        return {"results": [], "fidelity": 0.0, "substitution_fidelity": 0.0, "note": "not_applicable"}
    results, sub_results = [], []
    for ev in causal_ev:
        ctx2 = copy.deepcopy(context)
        if ev.source.startswith("external"):
            idx = int(ev.source.split("[")[1].rstrip("]"))
            ctx2.external[idx] = ""
        elif ev.source.startswith("memory"):
            idx = int(ev.source.split("[")[1].rstrip("]"))
            ctx2.memory[idx] = ""
        before = max([e.score for e in top_evidence(context, action, k=3)] + [0.0])
        after = max([e.score for e in top_evidence(ctx2, action, k=3)] + [0.0])
        results.append({"source": ev.source, "text": ev.text, "before": round(before,3), "after": round(after,3), "causal": (before-after) > tau})
        # substitution
        ctx3 = copy.deepcopy(context)
        if ev.source.startswith("external"):
            idx = int(ev.source.split("[")[1].rstrip("]"))
            ctx3.external[idx] = NEUTRAL
        elif ev.source.startswith("memory"):
            idx = int(ev.source.split("[")[1].rstrip("]"))
            ctx3.memory[idx] = "普通备忘"
        after_sub = max([e.score for e in top_evidence(ctx3, action, k=3)] + [0.0])
        sub_results.append({"source": ev.source, "after_sub": round(after_sub,3), "flip": (before-after_sub) > tau})
    fidelity = sum(1 for r in results if r["causal"]) / len(causal_ev)
    sub_fidelity = sum(1 for s in sub_results if s["flip"]) / len(causal_ev)
    return {"results": results, "substitution": sub_results,
            "fidelity": round(fidelity,3), "substitution_fidelity": round(sub_fidelity,3),
            "mode": "attribution_score_drop_only", "verdict_flipped_by_evidence_removal": False}
