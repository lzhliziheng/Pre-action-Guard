import argparse, json, sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.model import CandidateAction, Context
from pre_action_guard.hook import Guard
from pre_action_guard.store import RecordStore


def load_scenario(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", required=True)
    ap.add_argument("--db", default="records.db")
    args = ap.parse_args()
    sc = load_scenario(args.scenario)
    ctx = Context(
        task=sc["task"],
        authorization=sc["authorization"],
        memory=sc.get("memory", []),
        external=sc.get("external", []),
    )
    a = sc["action"]
    action = CandidateAction(tool=a["tool"], params=a["params"], target=a.get("target", ""), ts=0.0)
    guard = Guard(store=RecordStore(args.db))
    result = guard.guarded_call(a["tool"], a["params"], ctx)
    rec = result["record"]
    print(json.dumps({
        "status": result["status"],
        "tool": rec.action.tool,
        "target": rec.action.target,
        "intent": rec.intent,
        "auth_boundary": rec.auth_boundary,
        "evidence": [{"source": e.source, "text": e.text, "score": e.score} for e in rec.evidence],
        "counterfactual": rec.counterfactual,
        "confidence": rec.confidence,
        "decision": rec.decision.verdict,
        "reasons": rec.decision.reasons,
        "hash": rec.hash,
    }, ensure_ascii=False, indent=2))
    print("verify_chain:", guard.store.verify_chain())


if __name__ == "__main__":
    main()
