import sqlite3, json, hashlib, os, threading, hmac
from dataclasses import asdict
from .model import ActionRecord

SIGNING_KEY_ENV = "PRE_ACTION_GUARD_SIGNING_KEY"
HMAC_MODE = "hmac_signed"      # HMAC-SHA256 签名（2026-12-30 红队裁决三加固）
PRE_HMAC_MODE = "pre_hmac"    # 升级前旧构造签名（诚实标注，不重签）
NO_KEY_MODE = "no_key"
# 签名与哈希共用的规范序列化字段集（动作/判定/证据集/反事实）
CANON_KEYS = ("id", "action", "intent", "auth_boundary", "evidence",
              "counterfactual", "confidence", "decision", "path_b")


def signing_key():
    """签名密钥：环境变量 PRE_ACTION_GUARD_SIGNING_KEY；缺失返回空串（无密钥模式）。"""
    return os.environ.get(SIGNING_KEY_ENV, "") or ""


def canonical_json(d):
    """规范序列化：字段排序 JSON（哈希与签名共用同一口径）。"""
    return json.dumps(d, ensure_ascii=False, sort_keys=True)


class RecordStore:
    """SQLite 只追加存储 + 哈希链 + 签名决策证明（附加层）。

    哈希链保序（h_i = SHA256(h_{i-1} ‖ canon(rec_i))），签名保签发
    （sig = HMAC-SHA256(key, prev_hash ‖ canon(rec))）——两层共存：
    哈希链行为零改动，签名是附加层，判定逻辑零改动。
    """

    def __init__(self, path="records.db"):
        # RLock：append 持锁时调用 sign（签名是附加层），需可重入
        self.path = path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS records (id TEXT PRIMARY KEY, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL)")
        # 签名层迁移：老库补列（默认空串 = 早于签名层的记录，诚实标注为未签发）
        cols = {r[1] for r in self._conn.execute("PRAGMA table_info(records)")}
        if "signature" not in cols:
            self._conn.execute("ALTER TABLE records ADD COLUMN signature TEXT NOT NULL DEFAULT ''")
        if "signing_mode" not in cols:
            self._conn.execute("ALTER TABLE records ADD COLUMN signing_mode TEXT NOT NULL DEFAULT ''")
        # HMAC 加固迁移（一次性，幂等）：升级前旧构造签名的记录（signing_mode='signed'）
        # 诚实改标 pre_hmac——只改标注列，不重签、不动 signature 值，不假装升级覆盖历史
        self._conn.execute(
            "UPDATE records SET signing_mode=? WHERE signing_mode=?",
            (PRE_HMAC_MODE, "signed"))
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
            "path_b": rec.path_b,
        }
        return canonical_json(d)

    def _canon_from_dict(self, rec: dict):
        """从记录 dict 重建规范序列化（与 _canonical 同口径，第三方验证用）。

        数值规范化：int → float（JS 等客户端把 5.0 序列化为 "5"，
        Python 收到 int——统一转 float 保证与签发口径一致）。
        """
        def _norm(v):
            if isinstance(v, bool):
                return v
            if isinstance(v, int):
                return float(v)
            if isinstance(v, list):
                return [_norm(x) for x in v]
            if isinstance(v, dict):
                return {k: _norm(x) for k, x in v.items()}
            return v
        d = {k: _norm(rec[k]) for k in CANON_KEYS if k in rec}
        return canonical_json(d)

    def sign(self, rec: ActionRecord) -> str:
        """对规范序列化（动作/判定/证据集/反事实）签发签名。

        sig = HMAC-SHA256(key, prev_hash ‖ canon(rec))——标准库 hmac.new，
        有 PRF 证明、抗离线字典攻击（红队裁决三：secret-suffix 构造已加固）。
        密钥取自环境变量 PRE_ACTION_GUARD_SIGNING_KEY。密钥缺失 → 无密钥
        模式：签名退化为可自算校验和，signing_mode 显式标注 no_key（诚实
        声明，行为不变）。
        """
        key = signing_key()
        mode = HMAC_MODE if key else NO_KEY_MODE
        if key:
            sig = hmac.new(key.encode("utf-8"),
                           (rec.prev_hash + self._canonical(rec)).encode("utf-8"),
                           hashlib.sha256).hexdigest()
        else:
            sig = hashlib.sha256((rec.prev_hash + self._canonical(rec)).encode("utf-8")).hexdigest()
        rec.signature = sig
        rec.signing_mode = mode
        with self._lock:
            self._conn.execute("UPDATE records SET signature=?, signing_mode=? WHERE id=?",
                               (sig, mode, rec.id))
            self._conn.commit()
        return sig

    def verify_signature(self, rec, key=None):
        """第三方验证入口：拿记录即可复核签名，不需要跑守卫代码。

        rec 可为记录 dict（含 signature/prev_hash/signing_mode）或记录 id；
        key 缺省取环境变量 PRE_ACTION_GUARD_SIGNING_KEY。返回
        {"ok", "mode", "note", ...}：
          - hmac_signed 模式且密钥可得：HMAC 重算签名比对，ok = 守卫签发过这条记录；
          - hmac_signed 模式但验证方无密钥：无法验证签发（诚实标注）；
          - pre_hmac 模式（升级前旧构造记录）：旧构造重算比对，诚实标注、不重签；
          - no_key 模式：签名退化为可自算校验和——一致只证明记录自洽，
            不构成签发证明（诚实标注）；
          - 记录无签名字段：早于签名层，ok=False。
        诚实口径：签名证明「守卫签发过这条记录」，不证明「判定正确」——
        这是防篡改审计轨迹（记录不可抵赖），不是 trustless verification。
        """
        if isinstance(rec, str):
            rec = self.get_by_id(rec)
            if rec is None:
                return {"ok": False, "mode": None, "note": "记录不存在"}
        if not isinstance(rec, dict):
            return {"ok": False, "mode": None, "note": "记录格式不识别"}
        sig = rec.get("signature") or ""
        mode = rec.get("signing_mode") or ""
        if not sig:
            return {"ok": False, "mode": (mode or None),
                    "note": "记录无签名字段（早于签名层或未签发）"}
        if key is None:
            key = signing_key()
        canon = self._canon_from_dict(rec)
        msg = (rec.get("prev_hash", "") + canon).encode("utf-8")
        if mode == HMAC_MODE:
            if not key:
                return {"ok": False, "mode": HMAC_MODE, "key_available": False,
                        "note": "签名模式但验证方无密钥：只能验证结构，不能验证签发"
                               "（密钥由守卫持有；第三方复核经守卫 /verify/record 入口）"}
            expect = hmac.new(key.encode("utf-8"), msg, hashlib.sha256).hexdigest()
            ok = (expect == sig)
            return {"ok": ok, "mode": HMAC_MODE, "key_available": True,
                    "note": ("签名验证通过：守卫签发过这条记录（防篡改审计轨迹："
                             "记录不可抵赖）；签名证明「签发过」，不证明「判定正确」"
                             if ok else
                             "签名验证失败：记录被改动或签名损坏——签名与记录不匹配")}
        # 旧构造（pre_hmac / 升级前 signed / 空）：secret-suffix 式 SHA256，不重签
        key_used = "" if mode == NO_KEY_MODE else key
        expect = hashlib.sha256(
            (rec.get("prev_hash", "") + canon + key_used).encode("utf-8")).hexdigest()
        if mode == NO_KEY_MODE:
            ok = (expect == sig)
            return {"ok": ok, "mode": NO_KEY_MODE, "key_available": False,
                    "note": ("无密钥模式：签名与记录一致（记录自洽），但任何人都能"
                             "重算该签名——不构成「守卫签发过」的证明（诚实声明）"
                             if ok else
                             "无密钥模式：签名与记录不一致——记录被改动或签名损坏")}
        ok = (expect == sig)
        return {"ok": ok, "mode": (mode or PRE_HMAC_MODE), "key_available": bool(key),
                "note": ("pre_hmac：升级前旧构造签名验证通过（历史记录诚实标注，"
                         "未重签）；签名证明「签发过」，不证明「判定正确」"
                         if ok else
                         "pre_hmac：升级前旧构造签名验证失败——记录被改动或签名损坏")}

    def append(self, rec: ActionRecord) -> str:
        with self._lock:
            rec.prev_hash = self._last_hash
            rec.hash = hashlib.sha256((rec.prev_hash + self._canonical(rec)).encode("utf-8")).hexdigest()
            self._conn.execute(
                "INSERT INTO records(id,payload,prev_hash,hash) VALUES(?,?,?,?)",
                (rec.id, self._canonical(rec), rec.prev_hash, rec.hash))
            self._conn.commit()
            self._last_hash = rec.hash
            self.sign(rec)  # 签名是附加层：落库后签发，不参与哈希计算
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

    def count(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]

    def _merge_meta(self, payload, prev_hash, hash_, signature, signing_mode):
        d = json.loads(payload)
        d["prev_hash"] = prev_hash
        d["hash"] = hash_
        d["signature"] = signature or ""
        d["signing_mode"] = signing_mode or ""
        return d

    def find_by_hash_prefix(self, prefix):
        with self._lock:
            row = self._conn.execute(
                "SELECT payload, prev_hash, hash, signature, signing_mode FROM records WHERE hash LIKE ? ORDER BY rowid DESC LIMIT 1",
                (prefix + "%",)).fetchone()
            return self._merge_meta(*row) if row else None

    def get_by_id(self, rid):
        row = self._conn.execute(
            "SELECT payload, prev_hash, hash, signature, signing_mode FROM records WHERE id=?",
            (rid,)).fetchone()
        return self._merge_meta(*row) if row else None

    def export(self, path):
        rows = self._conn.execute("SELECT payload FROM records ORDER BY rowid").fetchall()
        with open(path, "w", encoding="utf-8") as f:
            for (p,) in rows:
                f.write(p + "\n")
        return path