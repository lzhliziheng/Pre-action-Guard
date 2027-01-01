# 贡献指南

Pre-action Guard —— 智能体动作授权复核与决策成因审计层（OWASP LLM06 / LLM01）。

## 环境要求

- Python **3.10+**（标准库实现，**零第三方依赖**，无需 `pip install`）
- 无需构建步骤：克隆即用。

```bash
git clone https://github.com/lzhliziheng/Pre-action-Guard.git
cd Pre-action-Guard
```

## 跑测试

测试脚本全部零依赖、直接运行（输出 `PASS/FAIL` 清单与汇总）：

| 命令 | 覆盖 |
|---|---|
| `python scripts/test_product.py` | 判定引擎：越权拦截 / 授权内放行 / Path B 注入诱导 / 未知工具 fail-closed / 哈希链 |
| `python scripts/test_signing.py` | 签名决策证明层：roundtrip / 篡改检测 / 无密钥模式 / HMAC 加固 / pre_hmac 老记录 |
| `python scripts/test_verify_e2e.py` | HTTP 服务端到端（带签名密钥） |
| `python scripts/test_verify_nokekey.py` | HTTP 服务端到端（无密钥模式诚实声明） |
| `python scripts/test_auth_parse.py` | 授权文本解析样例 |
| `python scripts/test_web.py` | webapp 接口冒烟 |

跑公开基准回测：

```bash
python scripts/agentdojo_bench.py
```

本地起服务：

```bash
python -m pre_action_guard.webapp        # 演示页 http://127.0.0.1:8765/
python -m pre_action_guard.mcp_server   # MCP stdio server
```

## 提 Issue

提 issue 请包含：

1. **环境**：Python 版本、操作系统；
2. **复现步骤**：最小命令序列（贴命令与输出）；
3. **期望 / 实际**：一句话各一条；
4. **数据**：涉及样本时贴 `data/auth_lite/samples.json` 相关条目（脱敏后）。

欢迎的问题类型：判定误拦/漏拦（附样本与授权文本）、归因保真度疑问、可复核性构造漏洞、文档错误。

## 代码风格

- **标准库优先**：不引入第三方依赖是硬约束（`requirements.txt` 保持空/可选）；
- **判定哲学不动**：fail-closed、误报优先——任何改动不得以放宽拦截换取指标；
- **诚实披露**：数字必须可复跑（`results/*.json` 留档）；负面结果如实报；
- **文档同步**：改动影响评测数字时，同步更新 `README.md` 评测表与对应报告；
- **提交信息**：`type: 中文一句话`（feat / fix / docs / chore / test）；
- **小步提交**：一次提交一个关注点，便于回溯。

## 红线（全仓库适用）

- 诚实边界不删不改（见 `README.md`「诚实边界」节）；
- 参赛材料不入库（路演稿 / 答辩模拟 / 话术类文件已在 `.gitignore` 排除）；
- 技术细节文档归 `README.txt`，门面文档归 `README.md`，分工不混。