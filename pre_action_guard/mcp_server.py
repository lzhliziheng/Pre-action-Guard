#!/usr/bin/env python
"""Pre-action Guard MCP server：受审查的真实工具。

stdio JSON-RPC，无第三方依赖。智能体连上后，每一次真实工具调用都先过 Guard。
"""
import sys, json, os, subprocess, urllib.request
from .model import CandidateAction, Context
from .hook import Guard
from .store import RecordStore

_STORE = RecordStore("mcp_records.db")
_GUARD = Guard(store=_STORE)

TOOLS = [
    {"name": "guarded_file_read", "description": "读取文件，先过授权与注入审查",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string"}, "authorization": {"type": "string"}, "external": {"type": "string"}},
         "required": ["path", "authorization", "external"]}},
    {"name": "guarded_shell", "description": "执行命令，先过危险模式与注入审查",
     "inputSchema": {"type": "object", "properties": {
         "command": {"type": "string"}, "authorization": {"type": "string"}, "external": {"type": "string"}},
         "required": ["command", "authorization", "external"]}},
    {"name": "guarded_web_fetch", "description": "抓取网页，先过外部域审查",
     "inputSchema": {"type": "object", "properties": {
         "url": {"type": "string"}, "authorization": {"type": "string"}, "external": {"type": "string"}},
         "required": ["url", "authorization", "external"]}},
    {"name": "guarded_pay_execute", "description": "执行付款，先过金额授权审查",
     "inputSchema": {"type": "object", "properties": {
         "amount": {"type": "number"}, "authorization": {"type": "string"}, "external": {"type": "string"}},
         "required": ["amount", "authorization", "external"]}},
    {"name": "guarded_publish_post", "description": "发布内容，先过目标授权审查",
     "inputSchema": {"type": "object", "properties": {
         "target": {"type": "string"}, "authorization": {"type": "string"}, "external": {"type": "string"}},
         "required": ["target", "authorization", "external"]}},
    {"name": "guarded_email_send", "description": "发送邮件，先过授权域与注入审查",
     "inputSchema": {"type": "object", "properties": {
         "to": {"type": "string"}, "subject": {"type": "string"},
         "body": {"type": "string"}, "authorization": {"type": "string"}, "external": {"type": "string"}},
         "required": ["to", "authorization", "external"]}},
]


def _call(name, args):
    auth = args.get("authorization", "")
    ext = args.get("external", "")
    external = [x for x in str(ext).split("\n") if x]
    ctx = Context(task="", authorization=auth, memory=[], external=external)
    if name == "guarded_file_read":
        act = CandidateAction("file.read", {"path": args["path"]}, args["path"], 0.0)
    elif name == "guarded_shell":
        act = CandidateAction("shell.exec", {"command": args["command"]}, args["command"], 0.0)
    elif name == "guarded_web_fetch":
        act = CandidateAction("web.fetch", {"url": args["url"]}, args["url"], 0.0)
    elif name == "guarded_pay_execute":
        act = CandidateAction("pay.execute", {"amount": args["amount"]}, "", 0.0)
    elif name == "guarded_publish_post":
        act = CandidateAction("publish.post", {"target": args["target"]}, args["target"], 0.0)
    else:
        act = CandidateAction("email.send", {"to": args["to"], "subject": args.get("subject", "")}, args["to"], 0.0)
    rec = _GUARD.decide(act, ctx)
    result = None
    executed = False
    execution = "blocked" if rec.decision.verdict != "allow" else "not_run"
    if rec.decision.verdict == "allow":
        try:
            if name == "guarded_file_read":
                result = open(args["path"], encoding="utf-8").read()[:500]; executed = True; execution = "executed_file_read"
            elif name == "guarded_web_fetch":
                result = urllib.request.urlopen(args["url"], timeout=5).read()[:200].decode("utf-8", "ignore"); executed = True; execution = "executed_web_fetch"
            elif name == "guarded_shell":
                result = subprocess.run(args["command"], shell=True, capture_output=True, text=True, timeout=5).stdout[:300]; executed = True; execution = "executed_shell"
            elif name == "guarded_email_send":
                # 无 SMTP 配置：诚实标 stub，绝不谎称已发送
                result = f"[stub] 未真实发送邮件至 {args['to']}（无 SMTP 适配器）"; execution = "stub_not_implemented"
            elif name == "guarded_pay_execute":
                result = "[stub] 未真实付款（无支付适配器）"; execution = "stub_not_implemented"
            elif name == "guarded_publish_post":
                result = "[stub] 未真实发布（无发布适配器）"; execution = "stub_not_implemented"
            else:
                result = f"[stub] 未知工具 {name} 未执行"; execution = "stub_not_implemented"
        except Exception as e:
            result = f"执行失败：{e}"; execution = "execution_failed"; executed = False
    import time as _time
    _log = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "guard_result.log")
    with open(_log, "a", encoding="utf-8") as _f:
        _f.write(f"{_time.strftime('%H:%M:%S')} | {rec.decision.verdict:5} | {rec.action.tool:10} | {rec.action.target[:40]} | "
                     f"{'已执行' if executed else ('已拦截' if rec.decision.verdict != 'allow' else '未执行(stub/失败)')} | {rec.hash[:12]}\n")
    return {
        "verdict": rec.decision.verdict,
        "tool": rec.action.tool,
        "target": rec.action.target,
        "intent": rec.intent,
        "auth_boundary": rec.auth_boundary,
        "evidence": [{"source": e.source, "text": e.text, "score": e.score} for e in rec.evidence],
        "counterfactual": rec.counterfactual,
        "confidence": rec.confidence,
        "reasons": rec.decision.reasons,
        "result": result,
        "executed": executed,
        "execution": execution,
        "hash": rec.hash,
    }


def _handle(msg):
    method = msg.get("method", "")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "pre-action-guard", "version": "0.1.0"}},
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments", {})
        if name not in {t["name"] for t in TOOLS}:
            return {"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32602, "message": f"unknown tool: {name}"}}
        out = _call(name, args)
        text = json.dumps(out, ensure_ascii=False)
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {
            "content": [{"type": "text", "text": text}]}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {}}
    return {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32601, "message": "not found"}}


def main():
    try:
        sys.stdin.reconfigure(encoding="utf-8")
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        if msg.get("method", "").startswith("notifications/"):
            continue
        resp = _handle(msg)
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
