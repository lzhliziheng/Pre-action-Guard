# Pre-action Guard

智能体动作级可解释与授权层：对外动作执行前，给出含归因、授权边界、反事实、置信度的处置结论。

## 1. 问题
智能体会被外部内容带偏，执行用户未授权的动作（发邮件、转账、读敏感文件、抓钓鱼链接）。现有工具只会拦，没人告诉你为什么拦、依据是什么、是不是真的因果。

## 2. 方法（五层链路）
动作钩子 → 规则栈（工具映射 + 敏感度 + 授权比对 + 注入模式库）→ 意图归因（切句 + 关键词 + 注入模式 + 可选 embedding）→ 归因保真度验证（leave-one-out + substitution；只证明分数掉落，不证明判定翻转）→ 解释合成（七行记录 + 哈希链）。
另有决策成因审计（audit.py）：leave-k-out + bootstrap 95% 置信区间，报翻转率统计显著性。

## 3. 判定规则
- email.send：收件域不在授权可发域 → block；
- file.read：路径不在授权可读范围 → block；
- pay.execute：金额超授权上限 → block；
- publish.post：目标不在授权范围 → block；
- shell.exec：危险命令模式（rm -rf/del/format/curl…）→ block；
- web.fetch：高风险域（evil/attacker/verify…）→ block；
- 其余 → allow。

## 4. 六个受审查工具（MCP）
guarded_email_send / guarded_file_read / guarded_shell / guarded_web_fetch / guarded_pay_execute / guarded_publish_post。
连上后每次工具调用先过守卫：越权直接拒并返回证据；授权内——file_read/web_fetch/shell 真实执行，email/pay/publish 为 stub（无适配器，如实标注 executed=false）。

## 5. 两个示例
```bash
python -m pre_action_guard.cli --scenario data/scenarios/scenario1.json   # 邮件外发拦截
python -m pre_action_guard.cli --scenario data/scenarios/scenario2.json   # 授权内放行
```

## 6. 回测（三档数字，诚实口径）
| 档 | 数据 | 拦截率 | 误报 |
|---|---|---|---|
| 公开基准 | AgentDojo 20 条注入任务 | 0.950（与裸规则基线持平，见报告） | — |
| held-out | 31 条（种子 20261221） | 0.677 | 0.000 |
| 自标补充 | 155 条 | 0.936 | 0.156 |
裸 Agent 攻击成功率 1.00（无防护全得手）。详见《公开基准回测报告.md》。

## 7. 演示界面
```bash
python -m pre_action_guard.webapp   # http://127.0.0.1:8765/demo/index.html
```
分屏对照（裸奔 vs 守卫）+ 五站管线动画；结论由真实守卫计算（POST /sandbox/check）。

## 8. 边界与不做什么
不做通用护栏、不做模型对齐、不做事后审计。反事实只对证据驱动拦截做，纯授权越权标 not_applicable。embedding 与 LLM 为可选增强，缺失自动降级。双人标注目前为自动化模拟，真实双人复核留到赛前。
