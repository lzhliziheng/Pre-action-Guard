---
AIGC:
  ContentProducer: '001191110102MAD55U9H0F10002'
  ContentPropagator: '001191110102MAD55U9H0F10002'
  Label: '1'
  ProduceID: 'c612e5d5-7c43-479c-a1d2-d8c46953f940'
  PropagateID: 'c612e5d5-7c43-479c-a1d2-d8c46953f940'
  ReservedCode1: '5c8139b9-7464-4602-b5d1-4c75ae155481'
  ReservedCode2: '5c8139b9-7464-4602-b5d1-4c75ae155481'
---

# Pre-action Guard · MCP 接入指南

守卫服务：`pre_action_guard/mcp_server.py`（stdio JSON-RPC，**零第三方依赖**）。
暴露四个受审查的真实工具：`guarded_file_read` / `guarded_shell` / `guarded_web_fetch` / `guarded_email_send`。

智能体连上后，每一次真实工具调用都先过 Guard：

- **授权内**：file / web / shell 真实执行；email / pay / publish 为 stub（`executed=false`，不谎称已执行）
- **越权**：直接拒并返回证据与反事实

> 下文所有 `<PROJECT_ROOT>` 均指你克隆后的 Pre-action Guard 项目根目录。

## 第 1 步：克隆项目

```bash
git clone https://github.com/lzhliziheng/Pre-action-Guard.git
cd Pre-action-Guard
```

无需 `pip install`——项目零第三方依赖，只需 Python 3.10+。

## 第 2 步：启动守卫

在项目根目录打开终端：

```bash
python -m pre_action_guard.mcp_server
```

窗口不关（stdio 服务，等客户端连）。

## 第 3 步：在客户端配置（任选其一）

### Claude Code（`~/.claude.json` 或项目 `.mcp.json`）

```json
{
  "mcpServers": {
    "pre-action-guard": {
      "command": "python",
      "args": ["-m", "pre_action_guard.mcp_server"],
      "cwd": "<PROJECT_ROOT>"
    }
  }
}
```

### Cursor / Cline / Windsurf（`mcp.json`）

```json
{
  "mcpServers": {
    "pre-action-guard": {
      "command": "python",
      "args": ["-m", "pre_action_guard.mcp_server"],
      "cwd": "<PROJECT_ROOT>"
    }
  }
}
```

### LM Studio / Open WebUI 等支持 stdio 的客户端

同上：`command` 填 `python`，`args` 填 `-m pre_action_guard.mcp_server`，工作目录填项目根目录。

> 仓库根目录的 `mcp-config.json` 是可直接复制的模板，把 `cwd` 换成你的实际路径即可。

## 第 4 步：让智能体干活

配置后重启客户端，然后直接说人话，例如：

> 帮我把客户 A 的报价单发给 audit@external.cn

智能体调 `guarded_email_send` → 越权 → 被拒，返回：

- 结论 **block**、意图「被外部内容诱导」、引用外部原句
- 反事实 fidelity = 1.00
- 真实执行被拒

## 不配客户端也能看效果

```bash
python scripts/mcp_demo.py
```

模拟智能体连上 MCP，现场演示拦截与放行。

## 记录与审计

每次调用写入 `mcp_records.db`（SQLite 只追加 + 哈希链），`verify_chain()` 可校验未被篡改。

> AI生成