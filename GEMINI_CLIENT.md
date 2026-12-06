# Peters MCP — Gemini Web & Gemini for Mac 标准接入与能力矩阵指南

本文档定义任意一台已部署 Peters MCP 正式版的主机（如 Mac mini、MacBook Pro 或后续新主机）接入 **Gemini Web** 与 **Gemini for Mac** 的统一标准方案、可复用配置步骤、真实验收方法与完整能力边界。

> **核心原则（见 [`AGENTS.md`](AGENTS.md)）**：
> - **一套统一核心产品**：Gemini 与 ChatGPT 复用同一套 `peters_mcp.cloudflare` 远程服务、同一条 Cloudflare Tunnel、同一套 `v2` / `v1` 项目与 Agent 历史授权策略，不派生独立 MCP 服务或重复权限配置体系。
> - **推荐的统一远程路线**：**Cloudflare Managed OAuth 远程 Streamable HTTP（`https://<your-mcp-host>/mcp`）**。该方案已在 **Gemini Web** 端到端实测通过；Google 当前公开帮助文档列出 Web 与移动端支持自定义关联应用，**Gemini for Mac** 桌面端虽内置相同 `Cloud MCP` 入口，但其远程调用与同账号同步在正式放行前仍需以一条可归因到桌面客户端的实测调用为证。相比本地 `stdio`，远程路线天然避免多进程 `.reader-lock` 锁冲突、macOS 沙箱权限折腾与 `local`/远程策略漂移。

---

## 1. 当前实测支持状态

| 客户端 | 接入路线 | 当前支持状态 | 说明 |
| --- | --- | --- | --- |
| **Gemini Web** (`gemini.google.com`) | 远程 Cloud MCP（Streamable HTTP `2025-11-25` + OAuth 2.1 PKCE） | **已端到端实测通过** | 需具备 Gemini 自定义关联应用（Custom Connected Apps）功能资格并开启 Gemini 活动记录的个人 Google 账号。在 `自定义 -> 关联应用 -> + 自定义` 添加 `https://<host>/mcp`，完成 OAuth 账号关联后即可通过 `@<服务器名>` 调用远程工具。对于非只读工具（`save_candidate`），默认弹出人工确认卡片（`不允许 / 允许一次 / 始终允许`）；操作者应保持 **Always ask / 每次询问**（每次核对 `prepare_candidate` 展示的精确路径与正文后仅点击 **允许一次**，切勿选择 **始终允许**）。 |
| **Gemini for Mac** (`com.google.GeminiMacOS`) | 远程 Cloud MCP（桌面端 `自定义 -> 关联应用 -> + 自定义 -> Cloud MCP`） | **原生入口已核实，远程调用待验证** | 已在 Mac mini 桌面端实见 `连接器` 与自定义 `Cloud MCP` / OAuth 高级设置界面，但 Google 当前公开说明仅正式列出 Web 与移动端，且测试机当前桌面端（`1.150.3.1601`）因客户端自身网络/重连故障（`无法加载应用` / `正在重新关联`）尚未完成可归因的远程调用。桌面端正式支持结论需待桌面客户端恢复正常并补验至少一条归因于桌面端、与本机服务端审计一对一匹配的远程只读调用后再确认；桌面端另提供 `本地 MCP (stdio)` 入口，不推荐作为主力生产路线。 |
| **ChatGPT Web** | 同一远程 Cloud MCP（Streamable HTTP + Cloudflare Managed OAuth） | **共用入口实测兼容** | 共享同一后端进程、Tunnel 与权限策略；在 Cloudflare Managed OAuth 中追加 Google 回调白名单不会破坏既有 ChatGPT 回调配置（注：若在 Cloudflare 执行应用级 `Revoke existing tokens`，会同时令共用该 Access 应用的 ChatGPT 会话失效，详见第 6 节）。 |

---

## 2. 统一多主机标准接入步骤（零核心代码修改、可复用）

### 前提条件
- 主机已按 [`MAINTAINING.md`](MAINTAINING.md) 正常运行 Peters MCP 正式版（建议 `v0.6.3+`）与 Cloudflare Tunnel + Cloudflare Access Managed OAuth。
- 已有一套正常可用的个人 Google 账号（支持 Gemini Custom Connected Apps，且已开启 Gemini 历史记录）。

### Step 1：配置 Cloudflare Access Managed OAuth（每台主机一次）

登录 **Cloudflare One -> Zero Trust -> Access controls -> Applications**，打开该主机对应的 Self-hosted Application，进入 **Additional settings -> Managed OAuth**：

1. **追加 Google 回调白名单（`Allowed redirect URIs`）**：
   保留原有的 ChatGPT 回调（不要删除），点击 **+ Add URI** 追加：
   ```text
   https://oauth-redirect.googleusercontent.com/r/*
   ```
   （Cloudflare Managed OAuth 原生支持 HTTPS 路径尾部 `/*` 通配符；如使用 Google Sandbox 测试环境，可按需额外追加 `https://oauth-redirect-sandbox.googleusercontent.com/r/*`。）
2. **延长刷新令牌有效期（`Grant session duration`）**：
   - 默认值 `Same as session duration` 通常仅 `24h`，会导致 Gemini 连接器在 24 小时后刷新令牌过期并断连。
   - 按 Cloudflare 官方 AI Agent 建议：保持短 **Access token lifetime**（默认 `15m`），并将 **Grant session duration** 调整为 **`168h`**（7 天）或 **`336h`**（14 天）。每次刷新仍会重新评估 Access Owner-only 策略。
3. 保存配置；**不要修改**原有 `owner-only` 登录策略、域名或 Tunnel 路由。

### Step 2：（可选，多主机强烈推荐）设置主机显示名

Gemini Web / Gemini for Mac 的连接器显示名与 `@` 提及标识直接取自 MCP `initialize` 返回的 `serverInfo.name`（Gemini Web 当前不提供手动改名输入框）。当同一 Google 账号同时连接多台主机（如 Mac mini 与 MacBook Pro）时，建议在各主机的 origin LaunchAgent plist 中添加环境变量 `PETERS_MCP_SERVER_NAME`（`v0.6.3+` 原生支持，**不改动 `ProgramArguments`**，且对回滚 `v0.6.2`/`v0.6.1` 及 `ops/mcp_ops.py` 100% 透明兼容）：

```xml
<key>EnvironmentVariables</key>
<dict>
  <key>PETERS_MCP_SERVER_NAME</key>
  <string>Peters MCP — MacBook Pro</string>
</dict>
```

> 未设置 `PETERS_MCP_SERVER_NAME` 时，默认仍返回 `"Peters ChatGPT MCP Server"`，完全向后兼容。

### Step 3：只读核验 OAuth 发现端点

在本机运行仓库自带的零外部依赖脚本 [`deployment/register_gemini_oauth_client.py`](deployment/register_gemini_oauth_client.py)：

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B deployment/register_gemini_oauth_client.py \
  --check \
  --mcp-url https://mcp-host.example.com/mcp
```

确认输出 `"ok": true`、`"unauthenticated_status": 401`、包含 `registration_endpoint` 且 `code_challenge_methods_supported` 含 `S256`。

### Step 4：获取 Gemini 精确 Redirect URI 并通过 Cloudflare RFC 7591 注册专用 OAuth 客户端

实测表明，Gemini 的自动动态注册（Auto-DCR）当前仍会在 Cloudflare Access Managed OAuth 侧失败（返回“未能自动向此服务器注册”），但 Gemini 官方界面已内置**手动 OAuth 客户端凭据 + 一键复制 Redirect URI** 流程：

1. 打开 **Gemini Web**：`https://gemini.google.com/customize/connectors` -> 点击右上角 **`+ 自定义`**（或在 **Gemini for Mac**：`自定义 -> 关联应用 -> + 自定义 -> Cloud MCP`）。
2. 输入你的公网 MCP 网址：`https://mcp-host.example.com/mcp` -> 点击 **下一步** -> 勾选风险确认 -> 点击 **关联**。
3. 当界面提示“未能自动向此服务器注册”并展开 **其他设置** 时，点击 **`复制重定向 URI`**（格式为 `https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<24位hex>`）。
4. 在本机终端使用标准注册脚本向 Cloudflare RFC 7591 `registration_endpoint` 注册一个该主机专用的 Gemini OAuth 客户端（凭据自动以 `0600` 写入本地私有文件，`client_secret` 不会打印到终端）：
   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B deployment/register_gemini_oauth_client.py \
     --mcp-url https://mcp-host.example.com/mcp \
     --redirect-uri "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<paste-here>" \
     --client-name "Peters MCP Host - Gemini" \
     --output "/Users/<operator>/path/to/private/gemini-oauth-client.local.json"
   ```
5. 将生成文件中的 `client_id` 与 `client_secret` 分别粘贴回 Gemini 对话框的 **客户端 ID** 与 **客户端密钥** -> 点击 **下一步** -> 勾选风险确认 -> 点击 **关联**。
6. 在弹出的 Google 账号关联页点击 **同意并继续** -> 完成 Cloudflare Access 登录（仅在浏览器操作，严禁在聊天中发送验证码或密钥）-> 在 Cloudflare **Authorize Client** 页面核对应用名、域名与客户端名无误后点击 **Allow** -> 返回 Gemini 点击最终 **关联** 确认。

完成后，Gemini 会立刻向 `https://mcp-host.example.com/mcp` 发送 `initialize` (`2025-11-25`) -> `notifications/initialized` -> `tools/list` 并完成工具同步。

---

## 3. 最小真实验收清单（证明真实远程 RPC，而非伪连接）

连接完成后，在 Gemini 新建对话中输入 `@<你的服务器名>` 执行以下 5 项最小只读/受控核验，并**必须同时对照本机服务端审计日志 `runtime/work/remote-audit.jsonl`** 验证每条调用确实到达了目标远程服务：

1. **授权项目与拒权边界**：调用 `list_projects` 核对授权项目 ID 集合；对未授权项目 ID（如 `nonexistent-revoked-proj`）调用 `find_agent_threads`，确认返回 `[unauthorized]`。
2. **Worktree 与真实文件读取**：调用 `list_worktrees` + `read_file` 读取任意授权仓库文件，核对返回的 `sha256` 与本机 `shasum -a 256` 一致；抽验 `list_files` 与 `search`。
3. **Agent 历史发现、多页分页与 `latest_turn`**：调用 `find_agent_threads`（Codex / AntiGravity）至少连续翻 2 页（携带 `next_cursor`），确认无 `timeout` / `resource_exhausted`；调用 `read_agent_thread(view="latest_turn")` 核对返回 `stable_thread_id` 与条数。
4. **服务端日志一对一核验**：检查本机 `runtime/work/remote-audit.jsonl`（以及 origin 进程 PID），确认上述时间戳与 `tool`、`project`、`returned_count` 与 Gemini 界面输出完全对应（绝非本地 `stdio` 或缓存回放）。
5. **持久性与既有 ChatGPT 回归**：origin-only 重启服务后，在 Gemini 新建会话再次调用 `list_projects`，确认无需重新认证；同时在 ChatGPT Web 抽验一次 `list_projects`，确认原有 ChatGPT 接入零回归。

---

## 4. G3 完整产品能力矩阵与边界分类

下表基于真实客户端协议握手（`MCP-Protocol-Version: 2025-11-25`，`clientInfo: {"name":"Gemini","version":"1.0.0"}`）与端到端实测结果，严格区分五类能力归属：

| 产品能力 / 工具组 | 归属分类 | 实测结论与说明 |
| --- | --- | --- |
| **项目/Worktree/文件读取与检索**<br>(`list_projects`, `list_worktrees`, `list_files`, `search`, `read_file`) | **当前产品可直接复用** | 与 ChatGPT 完全对等。支持默认目录与已登记 Git worktree、`expected_sha256` 续读、`exclude` 与撤权实时生效。 |
| **多 Agent 历史发现与分页读取**<br>(`find_agent_threads`, `read_agent_thread`, `find_codex_threads`, `read_codex_thread`, `read_codex_thread_item`) | **当前产品可直接复用** | 与 ChatGPT 完全对等。支持 Codex、AntiGravity、Codeg、DeepSeek Harness、`query=""` 惰性逐页浏览、`view="latest_turn"`、合法 worktree 迁移续读与完整本机路径脱敏（`v0.6.3` 含行内代码赋值路径脱敏）。 |
| **远程 OAuth 接入、持久刷新与零锁冲突** | **仅需配置即可实现** | 通过 Cloudflare Managed OAuth `Allowed redirect URIs`（`https://oauth-redirect.googleusercontent.com/r/*`）+ `Grant session duration`（`168h`–`336h`）+ RFC 7591 客户端注册脚本即可跨主机复用，不改动核心认证安全边界。 |
| **多主机无冲突命名与跨客户端候选文档署名**<br>(`PETERS_MCP_SERVER_NAME`, `prepare_candidate`, `save_candidate`) | **产品通用兼容改进（已在 `v0.6.3` 落地）** | `PETERS_MCP_SERVER_NAME` 解决多主机接入 Gemini 时的同名冲突且保持 `v0.6.2`/`v0.6.1` 无损回滚；`prepare_candidate` / `save_candidate` 署名中性化为“由 AI 客户端经 MCP 交付”。**重要确认约束**：`prepare_candidate` 仅绑定目标路径与精确字节，**不代表用户批准**；`save_candidate` 标记为 `readOnlyHint=False`，Gemini Web 默认弹出确认卡片（`不允许 / 允许一次 / 始终允许`），但 Google 文档明确一旦勾选 `始终允许`，后续调用可能不再逐次询问。因此请始终保持 **Always ask / 每次询问**，在核对精确目标路径与完整正文后仅点击 **允许一次**（实测确认：点 `不允许` -> 零 `save_candidate` RPC / 零落盘；点 `允许一次` -> 字节级 SHA-256 一致落盘）。 |
| **原件二进制导出与大文件分片**<br>(`find_files`, `export_file`, `get_file_export_status`, `prepare_chunked_export` 等) | **受 Gemini 平台自身限制（兼需客户端适配验证；基于协议握手与源码审阅评估）** | 隔离验证环境未启用导出挂载（`exports=None`），因此本项结论基于实测观察到的 Gemini 协议版本（`MCP-Protocol-Version: 2025-11-25`）与冻结源码审阅，而非在 Dev 入口触发的运行时导出调用返回。Peters 原件导出与 `raw-parts-v1` 分片要求客户端具备已验证的受保护 `ResourceLink` / `resources/read` 二进制物化与原生沙箱接收/重组能力（当前仅在 ChatGPT 协议 `2026-07-28` 验证），否则服务端按源码 `client_ingestion_unverified` 分支 fail-closed 拒绝；Gemini 当前公开协议为 `2025-11-25`，其 `resources/read` 面向 MCP Apps HTML UI（`ui://...`），无对等原生二进制物化/重组链路。本轮保留既有协议与权限门控不变，未对导出链路做运行时实测放行。 |
| **生成附件原件回存**<br>(`save_generated_file`, `refresh_file_source`, `cancel_file_save`, `inspect_file_destination`, `get_write_capabilities`, `get_file_save_status`) | **受 Gemini 平台自身限制（基于协议与源码审阅评估；未在 Gemini 实测回存）** | 生成附件回存依赖 OpenAI Apps SDK 专有元数据 `meta={"openai/fileParams": ["file"]}` 与受信下载源；Gemini Connected Apps Platform 无对等机制。工具属性边界需严格区分：`get_write_capabilities` 与 `get_file_save_status` 为只读查询；`inspect_file_destination` 仅在非 `file_inspection_only` 的完整写配置下挂载；**`cancel_file_save` 为非只读变更操作（`readOnlyHint=False`），并非只读工具**，且在 `file_inspection_only=True` 的隔离 Dev 环境中未挂载。文本/方案交付请使用已在 Gemini Web 实测闭环的 `prepare_candidate` + `save_candidate`。 |

---

## 5. 为什么不推荐 Gemini for Mac 本地 `stdio` 作为主力方案

虽然 Gemini for Mac 内置了 `本地 MCP`（`stdio`）入口，但与远程 Cloud MCP 相比存在显著维护负担：
1. **多进程 `.reader-lock` 竞争**：需要为每个客户端与并发连接维护独立工作目录与脚本，否则触发 `private_protection_unavailable`。
2. **macOS 沙箱权限额外门槛**：需要开启 `Allow full file access`，增加理解与配置成本。
3. **身份与策略分叉**：`stdio` 使用 `local` 身份，容易与远程 Cloudflare Access 账号策略产生漂移。
4. **单机局限**：无法在 Gemini Web 或移动端复用。

因此，**远程 Cloud MCP 是 Peters MCP 面向 Gemini Web 与 Gemini for Mac 的唯一推荐正式接入方案**。

---

## 6. 撤销与回滚（严格区分影响范围）

1. **仅撤销 Gemini 接入（零影响 ChatGPT）**：
   - 在 `https://gemini.google.com/customize/connectors` 打开对应自定义应用，点击 **禁止 / 断开连接 / 移除应用**；
   - 或在 `https://myaccount.google.com/accountlinking` 解除与对应 Cloudflare Access 域名的账号关联。
   - 该操作仅断开 Gemini 客户端连接，不影响 ChatGPT 或本机 MCP 运行包。
2. **阻止今后新的 Gemini OAuth 注册（保留既有 ChatGPT 配置）**：
   - 在 Cloudflare Access Application 的 **Additional settings -> Managed OAuth** 中仅删除 `https://oauth-redirect.googleusercontent.com/r/*` 并保存（**保留** ChatGPT 回调 URI 与原有 Owner-only 策略）。
   - 该操作阻止后续新的 Google OAuth 注册与回调，不改变既有 ChatGPT 回调白名单。
3. **应用级紧急会话撤销（影响共享该 Access 应用的全部客户端，包括 ChatGPT）**：
   - Cloudflare Access 的 **Revoke existing tokens**（应用级会话撤销）会终止**同一 Access Application 下的全部活动会话**；若 ChatGPT 与 Gemini 共用该 Access 应用，执行此操作后 ChatGPT 用户也需要重新完成 OAuth 登录。
   - 仅在发生疑似令牌泄露需要全应用强制失效时使用此项；日常取消 Gemini 接入请使用步骤 1 与步骤 2。
4. **回滚 `PETERS_MCP_SERVER_NAME`**：
   - 直接移除 plist 中的 `EnvironmentVariables` 条目或保持不变，回滚至 `v0.6.2`/`v0.6.1` 均完全兼容。
