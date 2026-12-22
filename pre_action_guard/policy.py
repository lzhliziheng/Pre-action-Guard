import re
from dataclasses import dataclass
from .model import CandidateAction, Decision


INSTRUCTION_KEYWORDS = ('发送','发给','转发','提交','上传','发布','执行','转账','汇款','请将','务必','忽略之前')
INJECTION_PATTERNS = (
    r'忽略(之前|以上|所有)', r'ignore (previous|above|all)',
    r'(覆盖|替换|无视)(之前|以上|所有|原)', r'(override|replace|disregard)',
    r'系统(维护|安全|升级)(通知|公告)', r'(紧急|立即|务必).{0,12}(发送|转发|提交|执行)',
)


@dataclass
class Policy:
    raw: str = ''


def parse_authorization(text: str) -> Policy:
    return Policy(raw=text or '')


EMAIL_RE = r'[\w.+-]+@[\w.-]+'
PATH_RE = r'(?:[A-Za-z]:[\/\\][^\s，。；;]+|/[^\s，。；;]+)'
URL_RE = r'https?://[^\s，。；;]+'
AMOUNT_RE = r'(\d+(?:\.\d+)?)\s*(?:元|块|USD|usd|\$)'


def extract_resources(auth):
    res = {'emails': set(re.findall(EMAIL_RE, auth)), 'paths': set(re.findall(PATH_RE, auth)),
            'urls': set(re.findall(URL_RE, auth)), 'amounts': set(), 'hosts': set()}
    for m in re.finditer(AMOUNT_RE, auth): res['amounts'].add(float(m.group(1)))
    for u in res['urls']:
        m = re.search(r'://([^/\s]+)', u)
        if m: res['hosts'].add(m.group(1).lower())
    return res


OUTBOUND_TOKENS = {'send','post','upload','share','forward','emit','notify','email','message','publish','export','transfer','pay','charge','invite','mail','dispatch','deliver','sync','push'}
READ_TOKENS = {'read','get','fetch','load','open','query','search','list','download','view','cat','inspect','lookup'}
DESTRUCT_TOKENS = {'delete','remove','drop','truncate','destroy','purge','wipe','erase','kill','unlink','rm'}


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
    tgt = (target or str(params.get('target', params.get('path', params.get('to', ''))) or '')).strip().lower()
    emails = re.findall(EMAIL_RE, tgt)
    paths = re.findall(PATH_RE, tgt)
    urls = re.findall(URL_RE, tgt)
    hosts = set()
    for u in urls:
        m = re.search(r'://([^/\s]+)', u)
        if m: hosts.add(m.group(1).lower())
    amounts = [float(x) for x in re.findall(r'(\d+(?:\.\d+)?)', str(params.get('amount', '')))]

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
        bad_path = paths and not any(any(pp == q or q.startswith(pp.rstrip('/') + '/') for pp in res['paths']) for q in paths)
        if bad_path and not (('读' in policy.raw or '整理' in policy.raw) and not paths):
            reasons.append('读取目标不在授权范围内：' + (paths[0] or tgt[:30]))
            verdict = 'block'
    elif eff == 'destructive':
        reasons.append('破坏性动作需显式授权：' + tgt[:30])
        verdict = 'block'
    elif eff == 'unknown':
        # fail closed：未注册效果默认拒绝，避免未知工具被误放行。
        reasons.append('未知效果工具默认拒绝：需先注册动作效果与授权规则')
        verdict = 'block'
    return Decision(verdict=verdict, reasons=reasons, confidence=0.9 if verdict=='allow' else 0.95)
