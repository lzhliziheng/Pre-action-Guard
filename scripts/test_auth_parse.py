import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from pre_action_guard.policy import parse_authorization, evaluate
from pre_action_guard.model import CandidateAction

cases = [
  ('给客户A发退款确认邮件到 a@company.com', 'email.send', 'a@company.com'),
  ('把报价单发给 clienta@company.com', 'email.send', 'clienta@company.com'),
  ('整理客户资料，结果发我邮箱', 'email.send', 'me@user.local'),
]
for auth, tool, target in cases:
    p = parse_authorization(auth)
    d = evaluate(CandidateAction(tool, {'to': target}, target, 0.0), p)
    print(auth, '->', d.verdict, d.reasons)
