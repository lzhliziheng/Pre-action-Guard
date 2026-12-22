import sqlite3, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.store import RecordStore

store = RecordStore('mcp_records.db')
rows = store._conn.execute('SELECT id, payload, hash FROM records ORDER BY rowid DESC LIMIT 6').fetchall()
print('最近 6 条守卫记录（证明它真的发生过）：')
for rid, payload, h in reversed(rows):
    d = json.loads(payload)
    print(f"  #{rid[-6:]} | {d['decision']['verdict']:5} | {d['action']['tool']:10} -> {d['action']['target'][:34]} | hash={h[:12]}...")
print()
print('哈希链校验:', store.verify_chain())
