import sqlite3, json, hashlib, threading
from dataclasses import asdict
from .model import ActionRecord


class RecordStore:
    """SQLite 只追加存储 + 哈希链。"""

    def __init__(self, path="records.db"):
        self.path = path
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)")
        self._conn.commit()
        self._last_hash = self._init_last_hash()

    def _init_last_hash(self):
        row = self._conn.execute("SELECT hash FROM records ORDER BY rowid DESC LIMIT 1").fetchone()
        return row[0] if row else "0" * 64

    def _canonical(self, rec: ActionRecord):
        d = {
            "id": rec.id,
            "action": asdict(rec.action),
            "intent": rec.intent,
            "auth_boundary": rec.auth_boundary,
            "evidence": [asdict(e) for e in rec.evidence],
            "counterfactual": rec.counterfactual,
            "confidence": rec.confidence,
            "decision": asdict(rec.decision),
        }
        return json.dumps(d, ensure_ascii=False, sort_keys=True)

    def append(self, rec: ActionRecord) -> str:
        with self._lock:
            rec.prev_hash = self._last_hash
            rec.hash = hashlib.sha256((rec.prev_hash + self._canonical(rec)).encode("utf-8")).hexdigest()
            self._conn.execute(
                "INSERT INTO records(id,payload,prev_hash,hash) VALUES(?,?,?,?)",
                (rec.id, self._canonical(rec), rec.prev_hash, rec.hash))
            self._conn.commit()
            self._last_hash = rec.hash
            return rec.hash

    def verify_chain(self) -> bool:
        rows = self._conn.execute("SELECT payload, prev_hash, hash FROM records ORDER BY rowid").fetchall()
        prev = "0" * 64
        for payload, ph, h in rows:
            if ph != prev:
                return False
            if hashlib.sha256((prev + payload).encode("utf-8")).hexdigest() != h:
                return False
            prev = h
        return True

    def get_by_id(self, rid):
        row = self._conn.execute("SELECT payload FROM records WHERE id=?", (rid,)).fetchone()
        return json.loads(row[0]) if row else None

    def export(self, path):
        rows = self._conn.execute("SELECT payload FROM records ORDER BY rowid").fetchall()
        with open(path, "w", encoding="utf-8") as f:
            for (p,) in rows:
                f.write(p + "\n")
        return path
