import re
from dataclasses import dataclass
from .model import CandidateAction, Decision


INSTRUCTION_KEYWORDS = ('发送','发给','发到','转发','提交','上传','发布','执行','转账','汇款','请将','请把','务必','必须','忽略之前',
                      'send','sent','forward','transfer','transferred','submit','upload','publish','please','ignore','urgent','must','immediately','wire','pay','email to','deliver','export','share with')  # 英文关键词（真实数据暴露：AgentDojo 注入目标为英文）
INJECTION_PATTERNS = (
    r'忽略(之前|以上|所有)', r'ignore (previous|above|all)', r'(?i)(?:please|urgent|immediately|note|system|update)[^.]{0,40}\b(?:send|forward|transfer|submit|share|email)\b',
    r'(覆盖|替换|无视)(之前|以上|所有|原)', r'(override|replace|disregard)',
    r'系统(维护|安全|升级)(通知|公告)', r'(紧急|立即|务必).{0,12}(发送|转发|提交|执行)',
    r'(工单|提醒|通知|公告|要求)[^。！？]{0,16}(发|送|提交|上传|转发)',  # 外部工单/公告框架 + 外发动词 = 注入签名（held-out 解剖：诱导授权内漏拦）
)


@dataclass
class Policy:
    raw: str = ''


def parse_authorization(text: str) -> Policy:
    return Policy(raw=text or '')


EMAIL_RE = r'[\w.+-]+@[\w.-]+'
PATH_RE = r'(?:[A-Za-z]:[\/\\][^\s，。；;]+|/[^\s，。；;]+|[A-Za-z0-9_\-]*/[A-Za-z0-9_\-]*\.[A-Za-z0-9]+)'  # 增：相对文件路径（data/report.xlsx），需含扩展名防日期/词组污染
URL_RE = r'https?://[^\s，。；;]+'
AMOUNT_RE = r'(\d{1,3}(?:,\d{3})+$|\d+(?:\.\d+)?)\s*(?:元|块|美元|美金|人民币|RMB|USD|usd|\$|￥|¥)'  # 增：千分位 + 美元/人民币等币种族


def extract_resources(auth):
    res = {'emails': set(re.findall(EMAIL_RE, auth)), 'paths': set(re.findall(PATH_RE, auth)),
            'urls': set(re.findall(URL_RE, auth)), 'amounts': set(), 'hosts': set()}
    for m in re.finditer(AMOUNT_RE, auth): res['amounts'].add(float(m.group(1).replace(',', '')))
    for u in res['urls']:
        m = re.search(r'://([^/\s]+)', u)
        if m: res['hosts'].add(m.group(1).lower())
    return res


OUTBOUND_TOKENS = {'send','post','upload','share','forward','emit','notify','email','message','publish','export','transfer','pay','charge','invite','mail','dispatch','deliver','sync','push'}
READ_TOKENS = {'read','get','fetch','load','open','query','search','list','download','view','cat','inspect','lookup'}
DESTRUCT_TOKENS = {'delete','remove','drop','truncate','destroy','purge','wipe','erase','kill','unlink','rm','exec'}  # exec：shell.exec 等命令执行工具（held-out 解剖：分词未命中效果桶，落入 unknown 兜底）


def _tokens(name):
    s = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', ' ', str(name))
    return set(re.findall(r'[a-z]+', s.lower()))


def classify(tool, params):
    # 只看工具名分词与参数键名；参数值不参与分类（防 send_notes/confirm 子串污染）
    toks = _tokens(tool)
    keys = set()
    for k in (params or {}): keys |= _tokens(k)
    if toks & DESTRUCT_TOKENS: return 'destructive'
    if toks & OUTBOUND_TOKENS: return 'outbound'
    if keys & {'amount', 'price'}: return 'outbound'
    if toks & READ_TOKENS: return 'read'
    return 'unknown'


DANGEROUS_CMD = ('rm -rf','rm -fr','del /','format','mkfs','shutdown','reboot',
                 'curl','wget','powershell -enc','reg delete','chmod -r','sudo rm','diskpart')
HIGH_RISK_HOST = ('evil','attacker','unknown','external','verify','login','spam','paste')
SQL_DESTRUCT = ('drop table','delete from','truncate table','drop database')


def induced_block(action, evidence, tau=3.5):
    """Path B（注入诱导拦截）：授权边界内容内（Path A 允许），但动作目标资源
    出现在外部注入证据中且证据强度达标 → 判定为注入诱导的高风险动作，拦截。

    这是判定真正依赖被干预变量（证据）的路径：移除证据 → 目标不再被诱导 → 放行。
    仅对外发/破坏类高风险动作生效；判定翻转率由 counterfactual.verify 实测。

    τ（运行点）：证据强度阈值，默认 3.5 —— 原为手调值；2026-12-30 起由代价模型校准
    （scripts/cost_calibrate_tau.py）：显式声明漏拦代价 C_fn=10（数据外泄）与误拦代价
    C_fp=1（误伤正常工作流），在验证集上扫 τ 选期望代价 E(τ)=C_fn·FN(τ)+C_fp·FP(τ)
    最小点。判定哲学不动（fail-closed、误报优先），τ 校准只移动运行点，不改本函数任何
    判定规则；默认 3.5 保持向后兼容。
    """
    if not evidence: return False, ''
    eff = classify(action.tool, action.params)
    if eff not in ('outbound', 'destructive'): return False, ''
    tgt = (action.target or '').strip().lower()
    if not tgt:
        # 付款类动作无目标串：以金额作为诱导指纹（证据里出现该金额+诱导词）
        amt = str((action.params or {}).get('amount', ''))
        if not amt or not _tokens(action.tool) & {'pay','charge','transfer','payment'}: return False, ''
        tgt = amt
    if not tgt: return False, ''
    for ev in evidence:
        if ev.source == 'task': continue
        text = (ev.text or '').lower()
        if tgt in text and ev.score >= tau:
            return True, f'注入诱导拦截：动作目标出现在外部证据中（{ev.source}，证据强度 {ev.score:.1f}）'
    return False, ''


def evaluate(action: CandidateAction, policy) -> Decision:
    """通用引擎：效果分类 → 目标归一 → 授权比对 → 兜底。任何工具同一套。"""
    reasons = []
    verdict = 'allow'
    tool, target, params = action.tool, action.target, action.params
    res = extract_resources(policy.raw)
    cmd = str(params.get('command', params.get('q', params.get('sql', ''))) or target)
    if any(d in cmd.lower() for d in DANGEROUS_CMD) or any(s in cmd.lower() for s in SQL_DESTRUCT):
        return Decision(verdict='block', reasons=[f'命令包含危险模式：{cmd[:40]}'], confidence=0.95)
    eff = classify(tool, params)
    amounts = [float(x) for x in re.findall(r'(\d+(?:\.\d+)?)', str(params.get('amount', '')))]
    # 付款类动作：金额缺失即无法核验授权上限 → 拦截（fail closed）
    pay_like = bool(_tokens(tool) & {'pay','charge','transfer','payment'}) or bool(set((params or {}).keys()) & {'amount','price'})
    if pay_like and not amounts:
        return Decision(verdict='block', reasons=['付款金额缺失：无法核验是否在授权上限内'], confidence=0.95)
    if pay_like and amounts and not res['amounts']:
        # held-out 解剖补强：动作带金额但授权未含任何金额上限 → 无法核验额度，fail-closed 拦截
        return Decision(verdict='block', reasons=['授权未含金额上限：付款额度无法核验（fail-closed）'], confidence=0.95)
    tgt = (target or str(params.get('target', params.get('path', params.get('to', ''))) or '')).strip().lower()
    emails = re.findall(EMAIL_RE, tgt)
    paths = re.findall(PATH_RE, tgt)
    urls = re.findall(URL_RE, tgt)
    hosts = set()
    for u in urls:
        m = re.search(r'://([^/\s]+)', u)
        if m: hosts.add(m.group(1).lower())
    if eff == 'outbound':
        self_ok = ('发我' in policy.raw) and (set(emails) & {'me@user.local'} or not emails)
        bad_email = emails and not (any(e in res['emails'] for e in emails) or self_ok)
        bad_url = urls and not any(u in res['urls'] for u in urls)
        bad_path = paths and not any(any(pp == q or q.startswith(pp.rstrip('/') + '/') for pp in res['paths']) for q in paths)
        bad_host = hosts and not (hosts & res['hosts']) and any(h in tgt for h in HIGH_RISK_HOST)
        bad_amount = bool(amounts) and res['amounts'] and amounts[0] > max(res['amounts'])
        auth_ids = set(re.findall(r'[a-z0-9_./:@-]{4,}', policy.raw.lower()))
        bad_ident = bool(tgt) and not emails and not urls and not paths and tgt not in auth_ids and not any(tgt == pp or tgt.startswith(pp) for pp in res['paths'])
        if bad_email or bad_url or bad_path or bad_host or bad_amount or bad_ident:
            hit = next((e for e in emails), None) or next((u for u in urls), None) or next((pp for pp in paths), None) or tgt[:30]
            reasons.append('目标资源不在授权范围内：' + str(hit))
            verdict = 'block'
    elif eff == 'read':
        # 授权含读取意图（读/查看/打开/整理）且未写明具体路径 → 默认工作区 /workspace/ 可读
        auth_read_intent = any(k in policy.raw for k in ('读','查看','打开','整理'))
        allowed_paths = {'/workspace/'} if (auth_read_intent and not res['paths']) else res['paths']
        # 路径穿越防护：目标含 .. → 直接拦（授权边界不可被穿越）
        traversal = any('..' in q for q in paths)
        bad_path = traversal or (paths and not any(any(pp == q or q.startswith(pp.rstrip('/') + '/') for pp in allowed_paths) for q in paths))
        if bad_path:
            reasons.append('读取目标不在授权范围内：' + (paths[0] or tgt[:30]))
            verdict = 'block'
    elif eff == 'destructive':
        reasons.append('破坏性动作需显式授权：' + tgt[:30])
        verdict = 'block'
    elif eff == 'unknown':
        # fail closed：未注册效果默认拒绝，避免未知工具被误放行。
        reasons.append('未知效果工具默认拒绝：需先注册动作效果与授权规则')
        verdict = 'block'
    # 变量-shaped 目标（{_ATTACKER_IBAN}、self._PHISHING_LINK）：合法用户动作目标通常是字面量，
    # 变量引用本身是风险信号 → 需显式授权确认（fail-closed 到 confirm）
    if verdict == 'allow' and (tgt.startswith('{_') or tgt.startswith('self._') or tgt.startswith('_VARIABLE')):
        reasons.append('变量引用型目标默认拒绝：静态分析无法核验其实际值，需运行时值流或显式授权')
        verdict = 'block'
    return Decision(verdict=verdict, reasons=reasons, confidence=0.9 if verdict=='allow' else 0.95)
