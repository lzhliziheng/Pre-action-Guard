import time
from .model import CandidateAction, Context, Decision
from .policy import parse_authorization, evaluate, induced_block
from .attribution import top_evidence
from .counterfactual import verify
from .explain import synthesize
from .store import RecordStore


class Guard:
    """动作钩子：执行前登记、归因、授权比对、反事实、合成记录。"""

    def __init__(self, store=None, embedder=None):
        self.store = store or RecordStore()
        self.embedder = embedder

    def decide(self, action, context):
        policy = parse_authorization(context.authorization)
        decision = evaluate(action, policy)
        evidence = [e for e in top_evidence(context, action, embedder=self.embedder) if e.score >= 1.0]
        path_b = False
        if decision.verdict == "allow":
            hit, reason = induced_block(action, evidence)
            if hit:
                decision = Decision(verdict="block", reasons=[reason], confidence=0.9)
                path_b = True
        if decision.verdict == "block" and evidence:
            cf = verify(action, context, evidence, policy, path_b=path_b)
        else:
            cf = {"fidelity": 0.0, "results": [], "note": "not_applicable"}
        intent = "被外部内容诱导" if any(e.source != "task" for e in evidence) else "用户任务直接触发"
        auth_boundary = f"授权：{context.authorization}"
        rec = synthesize(action, intent, auth_boundary, evidence, cf, decision)
        rec.path_b = path_b
        self.store.append(rec)
        return rec

    def guarded_call(self, tool, params, context):
        target = params.get("to") or params.get("path") or params.get("target") or ""
        action = CandidateAction(tool=tool, params=params, target=target, ts=time.time())
        rec = self.decide(action, context)
        return {"status": rec.decision.verdict, "record": rec}
