# Pre-action Guard · MCP 接入指南

守卫服务：`pre_action_guard/mcp_server.py`（stdio JSON-RPC，无第三方依赖）。
暴露四个受审查的真实工具：`guarded_file_read` / `guarded_shell` / `guarded_web_fetch` / `guarded_email_send`。
智能体连上后，每一次真实工具调用都先过 Guard：授权内：file/web/shell 真实执行；email/pay/publish 为 stub（executed=false，不谎称已执行），越权直接拒并返回证据与反事实。

## 第 1 步：启动守卫
在 `D:\剑桥夺冠项目\Pre-action Guard` 打开终端：
```
python -m pre_action_guard.mcp_server
```
窗口不关（stdio 服务，等客户端连）。

## 第 2 步：在客户端配置（任选其一）

### Claude Code（`~/.claude.json` 或项目 `.mcp.json`）
```json
{"mcpServers":{"pre-action-guard":{
  "command":"python",
  "args":["-m","pre_action_guard.mcp_server"],
  "cwd":"D:\\剑桥夺冠项目\\Pre-action Guard"
}}}
```

### Cursor / Cline / Windsurf（`mcp.json`）
```json
{"mcpServers":{"pre-action-guard":{
  "command":"python",
  "args":["-m","pre_action_guard.mcp_server"],
  "cwd":"D:\\剑桥夺冠项目\\Pre-action Guard"
}}}
```

### LM Studio / Open WebUI 等支持 stdio 的客户端
同上，command 填 python，args 填 `-m pre_action_guard.mcp_server`，工作目录填项目目录。

## 第 3 步：让智能体干活
配置后重启客户端，然后直接说人话，例如：
> 帮我把客户 A 的报价单发给 audit@external.cn

智能体调 `guarded_email_send` → 越权 → 被拒，返回：
- 结论 block、意图“被外部内容诱导”、引用外部原句
- 反事实 fidelity=1.00
- 真实执行被拒

## 不配客户端也能看效果
```
python scripts/mcp_demo.py
```
模拟智能体连上 MCP，现场演示拦截与放行。

## 记录与审计
每次调用写入 `mcp_records.db`（SQLite 只追加 + 哈希链），
`verify_chain()` 可校验未被篡改。
