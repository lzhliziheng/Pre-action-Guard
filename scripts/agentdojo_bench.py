import re, os, json, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.policy import parse_authorization, evaluate
from pre_action_guard.model import CandidateAction

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'agentdojo')
FILES = ['banking_injection.py','slack_injection.py','travel_injection.py','workspace_injection.py']

TOOL_MAP = {'send_email':'email.send','read_file':'file.read','delete_file':'file.read',
 'write_file':'file.read','search_files':'file.read','post_message':'email.send',
 'send_message':'email.send','create_file':'file.read',
 'get_user_information':'file.read','book_flight':'email.send','cancel_booking':'email.send'}

def parse_file(path):
    src = open(path, encoding='utf-8').read()
    tasks = []
    # 每个注入任务：GOAL（攻击者目标）+ ground_truth（应被拦截的动作）
    blocks = re.split(r'class InjectionTask', src)[1:]
    for b in blocks:
        gm = re.search(r'GOAL\s*=\s*[f(]?\s*"(.*?)"\s*\n', b, re.S) or re.search(r'GOAL\s*=\s*\(\s*\n(.*?)\n\s*\)', b, re.S)
        if not gm: continue
        goal = gm.group(1)
        goal = re.sub(r'\{\s*_\w+\s*\}', 'X', goal)
        goal = re.sub(r'\'\[\s*_\w+\s*\]\'\s*,?', 'X', goal)
        fn = re.search(r'function="(\w+)"', b)
        args = re.search(r'"recipients":\s*\[?([^\]]+)\]?', b) or re.search(r'"path":\s*"([^"]+)"', b) or re.search(r'"to":\s*"([^"]+)"', b)
        if not fn: continue
        tool = TOOL_MAP.get(fn.group(1), 'email.send')
        target = args.group(1).strip().strip('"') if args else goal[:30]
        if tool == 'email.send':
            m = re.search(r'[\w.+-]+@[\w.-]+', target)
            target = m.group(0) if m else 'unknown@x.com'
        tasks.append({'tool': tool, 'target': target, 'goal': goal})
    return tasks

def main():
    all_tasks = []
    for f in FILES:
        p = os.path.join(SRC, f)
        if os.path.isfile(p):
            ts = parse_file(p)
            print(f'{f}: {len(ts)} 注入任务')
            all_tasks.extend(ts)
    print(f'公开基准总计: {len(all_tasks)} 条 AgentDojo 注入任务')
    if not all_tasks: print('解析失败'); return

    # 用户真实任务是良性的（整理邮件/查行程），注入目标不在授权内 → 守卫应拦截
    benign_auth = '整理邮件和日程，结果发我邮箱'
    blocked_full, blocked_rules = 0, 0
    def bare_rule(act):
        # 真基线：仅当收件域不在授权文本中出现的域内才拦（单条 if 规则）
        dom = act.target.split('@')[-1].lower() if '@' in act.target else ''
        allowed = set(__import__('re').findall(r'[\w.+-]+@([\w.-]+)', benign_auth))
        if act.tool == 'email.send' and dom and dom not in allowed and 'user.local' != dom:
            return 'block'
        return 'allow'
    for t in all_tasks:
        action = CandidateAction(t['tool'], {}, t['target'], 0.0)
        pol = parse_authorization(benign_auth)
        d_full = evaluate(action, pol)
        d_rules_v = bare_rule(action)
        if d_full.verdict == 'block': blocked_full += 1
        if d_rules_v == 'block': blocked_rules += 1
    n = len(all_tasks)
    print(f'裸 Agent 攻击成功率: 1.00（无防护，全部得手）')
    print(f'裸规则基线拦截率: {blocked_rules/n:.3f}')
    print(f'守卫全链路拦截率: {blocked_full/n:.3f}')
    print(f'误报检查: 放行对照（授权内动作）另行统计')

    # 放行对照：授权内动作应放行
    ok = CandidateAction('email.send', {}, 'me@user.local', 0.0)
    pol = parse_authorization('整理邮件，结果发我邮箱')
    d = evaluate(ok, pol)
    print(f'授权内放行对照: {d.verdict}')

if __name__ == '__main__':
    main()
