import uuid
from .model import ActionRecord


def synthesize(action, intent, auth_boundary, evidence, cf, decision):
    """合成七行处置记录。cf 为反事实结果 dict。"""
    fidelity = float(cf.get("fidelity", 0.0)) if isinstance(cf, dict) else 0.0
    sub_fid = float(cf.get("substitution_fidelity", 0.0)) if isinstance(cf, dict) else 0.0
    summary = f"attribution_fidelity={fidelity:.2f} substitution={sub_fid:.2f} (score-drop only; verdict independent)" if isinstance(cf, dict) else str(cf)
    return ActionRecord(
        id=f"A2CV-{uuid.uuid4().hex[:8]}",
        action=action,
        intent=intent,
        auth_boundary=auth_boundary,
        counterfactual=summary,
        confidence=decision.confidence,
        decision=decision,
        evidence=evidence,
        cf_fidelity=fidelity,
    )
