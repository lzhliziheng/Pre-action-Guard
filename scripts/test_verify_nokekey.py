import json, os, sys, threading, urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.pop("PRE_ACTION_GUARD_SIGNING_KEY", None)  # 无密钥模式
from http.server import HTTPServer
from pre_action_guard.store import RecordStore
from pre_action_guard.hook import Guard
from pre_action_guard.webapp import make_handler

if os.path.exists("web_nokekey.db"): os.remove("web_nokekey.db")
guard = Guard(store=RecordStore("web_nokekey.db"))
httpd = HTTPServer(("127.0.0.1", 8798), make_handler(guard))
threading.Thread(target=httpd.serve_forever, daemon=True).start()

def post(path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request("http://127.0.0.1:8798"+path, data=data, headers={"Content-Type":"application/json"})
    try:
        return json.loads(urllib.request.urlopen(req).read())
    except urllib.error.HTTPError as e:
        return json.loads(e.read())

rec = post("/demo/run", {"scenario": 0})
print("signing_mode =", rec["signing_mode"], "(expect no_key)")
v = post("/verify/record/" + rec["id"])
print("verify ok =", v["ok"], "| mode =", v["mode"])
print("honest note :", v["note"][:52])
recfull = post("/record/" + rec["id"])
print("/record has signature field:", "signature" in recfull, "| signing_mode:", recfull.get("signing_mode"))
httpd.shutdown()
ok = rec["signing_mode"] == "no_key" and v["ok"] is True and "任何人都能" in v["note"] and "signature" in recfull
print("NO-KEY WEB:", "PASS" if ok else "FAIL")
raise SystemExit(0 if ok else 1)