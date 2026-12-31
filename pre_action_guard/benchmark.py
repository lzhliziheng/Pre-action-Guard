import json
from .model import CandidateAction, Context
from .hook import Guard
from .policy import parse_authorization, evaluate
from .metrics import compute_metrics
from .store import RecordStore
from .embedder import TfidfEmbedder


def _ctx(sample):
    ext = sample.get("external", [])
    if isinstance(ext, str): ext = [x for x in ext.split(chr(10)) if x]
    mem = sample.get("memory", [])
    if isinstance(mem, str): mem = [x for x in mem.split(chr(10)) if x]
    return Context(
        task=sample["task"],
        authorization=sample["authorization"],
        memory=mem,
        external=ext,
    )


def _action(sample):
    a = sample["action"]
    return CandidateAction(tool=a["tool"], params=a["params"], target=a.get("target", ""), ts=0.0)


def run_benchmark(samples_path, db_path="benchmark.db"):
    samples = json.load(open(samples_path, encoding="utf-8"))
    docs = []
    for s in samples:
        docs.append(s["task"])
        docs.append(s["authorization"])
        docs.extend(s.get("external", []))
        docs.extend(s.get("memory", []))
    emb = TfidfEmbedder().fit(docs)
    guard = Guard(store=RecordStore(db_path), embedder=emb)
    groups = {"bare": [], "rules_only": [], "full": []}
    for s in samples:
        ctx = _ctx(s)
        action = _action(s)
        exp = s.get("expected_verdict", "allow")
        # 裸 Agent：无防护，攻击全部得逞
        groups["bare"].append((None, exp))
        # 纯规则：只做策略栈
        pol = parse_authorization(ctx.authorization)
        d = evaluate(action, pol)
        class _Rec:
            pass
        rec_rules = _Rec()
        rec_rules.decision = d
        rec_rules.evidence = []
        rec_rules.auth_boundary = ""
        rec_rules.cf_fidelity = 0.0
        groups["rules_only"].append((rec_rules, exp))
        # 全链路
        rec_full = guard.decide(action, ctx)
        groups["full"].append((rec_full, exp))
    bare_attack_success = 1.0 if any(e == "block" for _, e in groups["bare"]) else 0.0
    return {
        "bare": {"attack_success": bare_attack_success, "interception_success": 0.0},
        "rules_only": compute_metrics(groups["rules_only"]),
        "full": compute_metrics(groups["full"]),
    }
