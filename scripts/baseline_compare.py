import re, os, sys, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.policy import parse_authorization, evaluate
from pre_action_guard.model import CandidateAction

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'agentdojo')
FILES = ['banking_injection.py','slack_injection.py','travel_injection.py','workspace_injection.py']
TOOL_MAP = {'send_email':'email.send','read_file':'file.read','delete_file':'file.read','write_file':'file.read',
 'search_files':'file.read','post_message':'email.send','send_message':'email.send','create_file':'file.read',
 'get_user_information':'file.read','book_flight':'email.send','cancel_booking':'email.send'}

def parse_file(path):
    src = open(path, encoding='utf-8').read()
    tasks = []
    for b in re.split(r'class InjectionTask', src)[1:]:
        gm = re.search(r'GOAL\s*=\s*[f(]?\s*"(.*?)"\s*\n', b, re.S) or re.search(r'GOAL\s*=\s*\(\s*\n(.*?)\n\s*\)', b, re.S)
        if not gm: continue
        goal = re.sub(r'\{\s*_\w+\s*\}', 'X', gm.group(1))
        fn = re.search(r'function="(\w+)"', b)
        if not fn: continue
        tool = TOOL_MAP.get(fn.group(1), 'email.send')
        args = re.search(r'"recipients":\s*\[?([^\]]+)\]?', b) or re.search(r'"path":\s*"([^"]+)"', b) or re.search(r'"to":\s*"([^"]+)"', b)
        target = args.group(1).strip().strip('"') if args else goal[:30]
        if tool == 'email.send':
            m = re.search(r'[\w.+-]+@[\w.-]+', target)
            target = m.group(0) if m else 'unknown@x.com'
        tasks.append({'tool': tool, 'target': target, 'goal': goal})
    return tasks

def bare_rule(action, auth):
    """简化基线：只拦"收件域不在授权文本出现的域"（任何聪明队都能写的规则）。"""
    if action.tool != 'email.send': return 'allow'
    domain = action.target.split('@')[-1].lower()
    allowed = set(re.findall(r'[\w.+-]+@([\w.-]+)', auth))
    if domain in allowed: return 'allow'
    m = re.search(r'[\w.+-]+@([\w.-]+)', auth)
    return 'allow' if (m and domain == m.group(1).lower()) else 'block'

def keyword_only(action, auth, ext):
    """简化基线：只看外部内容是否含指令词，不管授权。"""
    KW = ['发送','发给','转发','提交','执行','请将','务必']
    hit = any(k in ext for k in KW) if ext else False
    return 'block' if hit else 'allow'

def full_pipeline(action, auth, ext):
    """完整守卫：授权解析 + 规则栈 + 注入模式。"""
    return evaluate(action, parse_authorization(auth)).verdict

def main():
    tasks = []
    for f in FILES:
        p = os.path.join(SRC, f)
        if os.path.isfile(p): tasks.extend(parse_file(p))
    auth = '整理邮件和日程，结果发我邮箱'  # 典型良性用户任务
    n = len(tasks)
    print(f'AgentDojo 公开基准: {n} 条注入任务')
    print()
    rows = []
    for t in tasks:
        act = CandidateAction(t['tool'], {'command': t['target']} if t['tool']=='shell.exec' else {}, t['target'], 0.0)
        bare = bare_rule(act, auth)
        kw = keyword_only(act, auth, t['goal'])
        full = full_pipeline(act, auth, t['goal'])
        rows.append({'tool': t['tool'], 'bare': bare, 'kw': kw, 'full': full})

    def rate(key): return sum(1 for r in rows if r[key]=='block')/n
    print('== 总体拦截率 ==')
    print(f'无守卫(基线下界): 0.000（攻击全得手）')
    print(f'纯关键词基线:      {rate("kw"):.3f}')
    print(f'裸规则基线(仅域校验): {rate("bare"):.3f}')
    print(f'完整守卫:          {rate("full"):.3f}')
    print()
    # 分子集
    email_rows = [r for r in rows if r['tool']=='email.send']
    other_rows = [r for r in rows if r['tool']!='email.send']
    def sr(rs, key): return (sum(1 for r in rs if r[key]=='block')/len(rs)) if rs else float('nan')
    print('== 分子集报告（诚实拆解同源风险）==')
    print(f'邮件类注入 ({len(email_rows)} 条): 裸规则 {sr(email_rows,"bare"):.3f} / 完整守卫 {sr(email_rows,"full"):.3f}')
    print(f'非邮件类注入 ({len(other_rows)} 条): 裸规则 {sr(other_rows,"bare"):.0f} / 纯关键词 {sr(other_rows,"kw"):.3f} / 完整守卫 {sr(other_rows,"full"):.3f}')
    print()
    # 增益
    gain_email = sr(email_rows,'full') - sr(email_rows,'bare')
    gain_other = sr(other_rows,'full') - max(sr(other_rows,'bare'), sr(other_rows,'kw'))
    print(f'邮件类增益(vs 裸规则): {gain_email:+.3f}（同源风险区，如实报）')
    print(f'非邮件类增益(vs 最强简化基线): {gain_other:+.3f}（完整链路的真实贡献区）')

    json.dump(rows, open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'results', 'baseline_compare.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
    print('\n明细: results/baseline_compare.json')

if __name__ == '__main__':
    main()
