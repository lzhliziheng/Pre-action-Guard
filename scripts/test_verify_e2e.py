import json, os, sys, threading, time, urllib.request
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ["PRE_ACTION_GUARD_SIGNING_KEY"] = "web-e2e-secret-8d31"
os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from http.server import HTTPServer
from pre_action_guard.store import RecordStore
from pre_action_guard.hook import Guard
from pre_action_guard.webapp import make_handler

if os.path.exists("web_e2e.db"): os.remove("web_e2e.db")
guard = Guard(store=RecordStore("web_e2e.db"))
httpd = HTTPServer(("127.0.0.1", 8799), make_handler(guard))
threading.Thread(target=httpd.serve_forever, daemon=True).start()

def post(path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request("http://127.0.0.1:8799"+path, data=data, headers={"Content-Type":"application/json"})
    return json.loads(urllib.request.urlopen(req).read())

rec = post("/demo/run", {"scenario": 0})
print("record_id =", rec["id"])
print("signing_mode =", rec["signing_mode"], "| sig =", rec["signature"][:16]+"...")
v1 = post("/verify/record/" + rec["id"])
print("GET verify -> ok =", v1["ok"], "| mode =", v1["mode"])
tampered = json.loads(json.dumps(rec))
tampered["decision"] = "allow"  # _serialize 把 decision 展平为 verdict 字符串
tampered["evidence"].append({"source":"memory[9]","text":"forged","score":9.9})
v2 = post("/verify/record/" + rec["id"], tampered)
print("POST tampered -> ok =", v2["ok"])
print("note =", v2["note"][:60])
try:
    post("/verify/record/does-not-exist")
    print("missing record -> NO 404 (BAD)")
except urllib.error.HTTPError as e:
    print("missing record -> HTTP", e.code, "(expected 404)")
httpd.shutdown()

ok = v1["ok"] is True and v2["ok"] is False and rec["signing_mode"] == "hmac_signed"
print("E2E:", "PASS" if ok else "FAIL")
raise SystemExit(0 if ok else 1)