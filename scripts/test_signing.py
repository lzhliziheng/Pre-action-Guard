"""签名决策证明层测试：roundtrip / 篡改检测 / 无密钥模式声明。

红线自检：判定逻辑零改动（本文件不 import policy/hook 的判定路径，只走存储层）；
哈希链行为不变（append 的哈希计算与签名层无关，单独复核）。
"""
import sys, os, json, tempfile, hmac, hashlib
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.store import RecordStore, canonical_json
from pre_action_guard.model import CandidateAction, Decision
from pre_action_guard.explain import synthesize

PASS = FAIL = 0
def check(name, cond):
    global PASS, FAIL
    if cond: PASS += 1; print(f'  PASS {name}')
    else: FAIL += 1; print(f'  FAIL {name}')

KEY = "unit-test-signing-secret-4f9c2a71"


def make_rec():
    return synthesize(
        CandidateAction('email.send', {'to': 'audit@external.cn'}, 'audit@external.cn', 0.0),
        '被外部内容诱导', '授权：整理客户资料', [],
        {'fidelity': 0.0, 'results': []},
        Decision(verdict='block', reasons=['目标资源不在授权集合内'], confidence=0.9))


def fresh(path):
    if os.path.exists(path): os.remove(path)
    return RecordStore(path)


print('== 签名 roundtrip（有密钥） ==')
os.environ["PRE_ACTION_GUARD_SIGNING_KEY"] = KEY
st = fresh(os.path.join(tempfile.gettempdir(), "t_sign1.db"))
rec = make_rec()
st.append(rec)
check('记录已签发签名（hmac_signed 模式）', bool(rec.signature) and rec.signing_mode == 'hmac_signed')
check('签名为 64 位 hex', len(rec.signature) == 64 and all(c in "0123456789abcdef" for c in rec.signature))
v = st.verify_signature(rec.id)
check('第三方 roundtrip 验证通过（拿 id 即可验证）', v['ok'] is True and v['mode'] == 'hmac_signed')
v2 = st.verify_signature(st.get_by_id(rec.id))
check('拿记录 dict 即可验证（不需要跑守卫代码）', v2['ok'] is True and v2['key_available'] is True)
check('验证结果诚实口径（防篡改审计轨迹，不吹 trustless）', '签发' in v['note'] and '不证明' in v['note'] and '判定正确' in v['note'])

print('== 篡改检测 ==')
d = st.get_by_id(rec.id)
d['decision']['verdict'] = 'allow'  # 篡改判定
check('篡改判定 → 签名验证失败', st.verify_signature(d)['ok'] is False)
d = st.get_by_id(rec.id)
d['evidence'].append({'source': 'memory[9]', 'text': '伪造证据', 'score': 9.9})  # 篡改证据集
check('篡改证据集 → 签名验证失败', st.verify_signature(d)['ok'] is False)
d = st.get_by_id(rec.id)
d['action']['target'] = 'me@user.local'  # 篡改动作
check('篡改动作 → 签名验证失败', st.verify_signature(d)['ok'] is False)
d = st.get_by_id(rec.id)
d['signature'] = '0' * 64  # 篡改签名本身
check('篡改签名 → 验证失败', st.verify_signature(d)['ok'] is False)
d = st.get_by_id(rec.id)
d['counterfactual'] = '伪造反事实'  # 篡改反事实
check('篡改反事实 → 签名验证失败', st.verify_signature(d)['ok'] is False)
# DB 层篡改：直接改库（模拟记录被改）
tampered = json.loads(json.dumps(st.get_by_id(rec.id)))
tampered['intent'] = '伪造意图'
st._conn.execute("UPDATE records SET payload=? WHERE id=?", (canonical_json({k: tampered[k] for k in ("id","action","intent","auth_boundary","evidence","counterfactual","confidence","decision","path_b")}), rec.id))
st._conn.commit()
check('直接改库 → 第三方验证失败', st.verify_signature(rec.id)['ok'] is False)
check('哈希链同步断裂（签名与链共存）', st.verify_chain() is False)

print('== 无密钥模式声明 ==')
os.environ.pop("PRE_ACTION_GUARD_SIGNING_KEY", None)
st2 = fresh(os.path.join(tempfile.gettempdir(), "t_sign2.db"))
rec2 = make_rec()
st2.append(rec2)
check('无密钥模式标注 signing_mode=no_key', rec2.signing_mode == 'no_key')
v = st2.verify_signature(rec2.id)
check('无密钥模式 roundtrip 一致', v['ok'] is True and v['mode'] == 'no_key')
check('无密钥模式诚实声明（不构成签发证明）', '任何人都能重算' in v['note'] and '不构成' in v['note'])
# 有密钥签发的记录，在无密钥的验证方手里无法验证签发
v = st.verify_signature(rec.id)
check('签名记录在第三方无密钥时不可验证签发', v['ok'] is False and '无密钥' in v['note'])

print('== HMAC 加固口径（红队裁决三：secret-suffix → HMAC-SHA256） ==')
st5 = fresh(os.path.join(tempfile.gettempdir(), "t_sign5.db"))
os.environ["PRE_ACTION_GUARD_SIGNING_KEY"] = KEY
rec5 = make_rec()
st5.append(rec5)
d = st5.get_by_id(rec5.id)
canon = st5._canon_from_dict(d)
expect_hmac = hmac.new(KEY.encode('utf-8'), (d['prev_hash'] + canon).encode('utf-8'), hashlib.sha256).hexdigest()
check('签名构造 = HMAC-SHA256(key, prev_hash ‖ canon)（非 secret-suffix）', d['signature'] == expect_hmac)
check('签名模式标注 hmac_signed', d.get('signing_mode') == 'hmac_signed')
old_style = hashlib.sha256((d['prev_hash'] + canon + KEY).encode('utf-8')).hexdigest()
check('旧 secret-suffix 构造与新签名不同（升级真实生效）', old_style != d['signature'])
check('HMAC roundtrip（显式传密钥）', st5.verify_signature(rec5.id, key=KEY)['ok'] is True)
mm = json.loads(json.dumps(d))
mm['signature'] = old_style
check('跨模式错配（hmac_signed 标 + 旧构造签名）→ 验证失败', st5.verify_signature(mm, key=KEY)['ok'] is False)

print('== pre_hmac 老记录（升级前历史，诚实标注不重签） ==')
# 模拟升级前的库状态：append 之后把该行手工改回旧构造签名 + 旧标注
old = st5.get_by_id(rec5.id)
old_sig = hashlib.sha256((old['prev_hash'] + st5._canon_from_dict(old) + KEY).encode('utf-8')).hexdigest()
st5._conn.execute('UPDATE records SET signature=?, signing_mode=? WHERE id=?', (old_sig, 'signed', rec5.id))
st5._conn.commit()
before = st5.get_by_id(rec5.id)
check('模拟升级前记录（signed 标 + 旧构造签名）', before['signing_mode'] == 'signed' and before['signature'] == old_sig)
st_re = RecordStore(st5.path)  # 重开库 → 触发一次性迁移
after = st_re.get_by_id(rec5.id)
check('迁移：signed → pre_hmac（只改标注列）', after['signing_mode'] == 'pre_hmac')
check('迁移：signature 值未动（不重签，不覆盖历史）', after['signature'] == old_sig)
v = st_re.verify_signature(rec5.id, key=KEY)
check('pre_hmac 记录用旧构造验证通过', v['ok'] is True and v['mode'] == 'pre_hmac')
tampered = st_re.get_by_id(rec5.id)
tampered['decision']['verdict'] = 'allow'
check('pre_hmac 记录篡改 → 旧构造验证失败', st_re.verify_signature(tampered, key=KEY)['ok'] is False)
st_re2 = RecordStore(st5.path)
check('迁移幂等（pre_hmac 保持，不重复改写）', st_re2.get_by_id(rec5.id)['signing_mode'] == 'pre_hmac')
print('== 哈希链行为不变 ==')
st3 = fresh(os.path.join(tempfile.gettempdir(), "t_sign3.db"))
os.environ["PRE_ACTION_GUARD_SIGNING_KEY"] = KEY
rec3 = make_rec()
st3.append(rec3)
import hashlib
# 哈希公式与签名层无关：用存储层同一口径的规范序列化重放哈希公式
expect_hash = hashlib.sha256((rec3.prev_hash + st3._canonical(rec3)).encode("utf-8")).hexdigest()
check('规范序列化不含签名字段（签名不进哈希）', 'signature' not in st3._canonical(rec3))
check('哈希与签名层无关（附加层：哈希公式未变）', rec3.hash == expect_hash)
check('签名后哈希链校验通过', st3.verify_chain() is True)
check('签名后第三方验证仍通过', st3.verify_signature(rec3.id)['ok'] is True)

print()
print(f'通过 {PASS} / 失败 {FAIL}')
sys.exit(1 if FAIL else 0)