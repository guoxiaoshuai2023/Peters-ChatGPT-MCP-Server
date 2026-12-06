# Peters MCP — Gemini Web & Gemini for Mac 标准接入与能力矩阵指南

本文档定义任意一台已部署 Peters MCP 正式版的主机（如 Mac mini、MacBook Pro 或后续新主机）接入 **Gemini Web** 与 **Gemini for Mac** 的统一标准方案、可复用配置步骤、真实验收方法与完整能力边界。

> **核心原则（见 [`AGENTS.md`](AGENTS.md)）**：
> - **一套统一核心产品**：Gemini 与 ChatGPT 复用同一套 `peters_mcp.cloudflare` 远程服务、同一条 Cloudflare Tunnel、同一套 `v2` / `v1` 项目与 Agent 历史授权策略，不派生独立 MCP 服务或重复权限配置体系。
> - **推荐的统一远程路线**：**Cloudflare Managed OAuth 远程 Streamable HTTP（`https://<your-mcp-host>/mcp`）**。该方案已在受测正式主机与受测个人 Google 账号下完成 **Gemini Web**（代表性读写与长历史读取）与 **Gemini for Mac（`com.google.GeminiMacOS 1.150.3.1601`，原生只读接入与同账号同步）** 双端实测；相比本地 `stdio`，远程路线天然避免多进程 `.reader-lock` 锁冲突、macOS 沙箱权限折腾与 `local`/远程策略漂移。需注意 Google 公开帮助当前仍将自定义关联应用正式列为 Web 与移动端，Mac 客户端实测结论限定于受测账号、客户端版本与受测入口，不等同于跨账号/跨版本的通用平台保证。

---

## 1. 当前实测支持状态

| 客户端 | 接入路线 | 当前支持状态 | 说明 |
| --- | --- | --- | --- |
| **Gemini Web** (`gemini.google.com`) | 远程 Cloud MCP（Streamable HTTP `2025-11-25` + OAuth 2.1 PKCE） | **已在受测正式主机完成代表性读写实测** | 需具备 Gemini 自定义关联应用（Custom Connected Apps）功能资格并开启 Gemini 活动记录的个人 Google 账号。在 `自定义 -> 关联应用 -> + 自定义` 添加 `https://<host>/mcp`，完成 OAuth 账号关联后即可通过 `@<应用名称>` 调用远程工具。受测覆盖项目/worktree/文件、代表性 Codex 与 AntiGravity 长会话翻页/`latest_turn`、未授权/排除拒访及 Web 端 `prepare_candidate` + `save_candidate` 人工确认门控（`不允许 / 允许一次`；Codeg 与 DeepSeek 共用同一引擎，本轮未单独在 Gemini 复跑）。对于非只读工具（`save_candidate`），操作者应始终保持 **Always ask / 每次询问**，核对精确路径与正文后仅点击 **允许一次**，切勿选择 **始终允许**。 |
| **Gemini for Mac** (`com.google.GeminiMacOS`) | 同一远程 Cloud MCP（受测账号下经 Google 账号自动同步，亦内置 `自定义 -> 关联应用 -> + 自定义 -> Cloud MCP`） | **已在受测账号与版本（`1.150.3.1601`）完成原生正式只读接入实测** | 在受测主机与受测个人账号的 `Gemini.app 1.150.3.1601` 上实测通过：Gemini Web 关联后桌面端自动同步同一连接器与 OAuth 授权，通过 `@<应用名称>` 完成项目枚举、文件读取及 AntiGravity 历史读取（注：该次桌面历史读取成功，但界面截图显示末轮 18 条而服务端审计记录 `returned_count=19`，计数未对齐，已如实归档；桌面端候选写入未单独复跑）。Google 公开帮助当前仍列为 Web 与移动端，因此不将此单机实测外推为所有账号/版本的通用保证。若 Mac 客户端偶发瞬态 `无法加载应用` / `正在重新关联`（如本机代理/TUN 切换导致的 `curl code 35` 或 `iRPC code=14`），待代理/TUN 稳定后点击 **`重试`**（或重启 `Gemini.app`）即可恢复。桌面端另提供 `本地 MCP (stdio)` 入口，不推荐作为主力生产路线。 |
| **ChatGPT Web** | 同一远程 Cloud MCP（Streamable HTTP + Cloudflare Managed OAuth） | **共用入口代表性只读复验通过** | 共享同一后端进程、Tunnel 与权限策略；在受测主机 Cloudflare Managed OAuth 中保留原有 ChatGPT 回调、仅追加一条精确 Google 回调并调整 `Grant session duration` 后，既有 ChatGPT 正式会话未断连，且通过了代表性 `list_projects` 与 `read_file` 只读抽验（注：若在 Cloudflare 执行应用级 `Revoke existing tokens`，会同时令共用该 Access 应用的 ChatGPT 与 Gemini 会话失效，详见第 6 节）。 |

---

## 2. 统一多主机标准接入步骤（最小权限、零核心代码修改、可复用）

### 前提条件
- 主机已按 [`MAINTAINING.md`](MAINTAINING.md) 正常运行 Peters MCP 正式版（建议 `v0.6.3+`）与 Cloudflare Tunnel + Cloudflare Access Managed OAuth。
- 已有一套正常可用的个人 Google 账号（支持 Gemini Custom Connected Apps，且已开启 Gemini 历史记录）。

### Step 1：（可选，多主机强烈推荐）设置主机显示名

Gemini Web / Gemini for Mac 的连接器默认显示名与 `@` 提及标识预填自 MCP `initialize` 返回的 `serverInfo.name`（最终保存弹窗 `保存自定义应用` 会自动规整标点并允许确认/微调显示名）。当同一 Google 账号同时连接多台主机（如 Mac mini 与 MacBook Pro）时，建议在**关联之前**先在各主机的 origin LaunchAgent plist 中添加环境变量 `PETERS_MCP_SERVER_NAME`（`v0.6.3+` 原生支持，**不改动 `ProgramArguments`**，且对回滚 `v0.6.2`/`v0.6.1` 及 `ops/mcp_ops.py` 100% 透明兼容）：

```xml
<key>EnvironmentVariables</key>
<dict>
  <key>PETERS_MCP_SERVER_NAME</key>
  <string>Peters MCP — MacBook Pro</string>
</dict>
```

修改 plist 后需执行一次 **origin-only 重载**（`launchctl bootout gui/$(id -u)/<origin-label>` 后再 `launchctl bootstrap gui/$(id -u) <origin-plist>`；仅 `kickstart -k` 不会重载磁盘上新增的 plist `EnvironmentVariables`），严禁触动 Cloudflare Tunnel 进程。未设置 `PETERS_MCP_SERVER_NAME` 时默认返回 `"Peters ChatGPT MCP Server"`，完全向后兼容。

### Step 2：先在 Gemini Web 读取该绑定对应的精确 Redirect URI

在受测 `(Google 账号, MCP 网址)` 绑定上复测观察到，Gemini 生成的回调 URI 保持一致（格式为 `https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<24位hex>`），且受测账号下的 Gemini Web 与 Gemini for Mac 共用了该同一绑定。因此正式生产优先仅白名单此单条精确 Google 回调 URI，无需在生产侧为 Google 开放通配符 `/*`：

1. 打开 **Gemini Web**：`https://gemini.google.com/customize/connectors` -> 点击右上角 **`+ 自定义`**。
2. 输入你的公网 MCP 网址：`https://mcp-host.example.com/mcp` -> 点击 **下一步** -> 勾选风险确认 -> 点击 **关联**。
3. 当界面提示“未能自动向此服务器注册”并展开 **其他设置** 时，点击 **`复制重定向 URI`**，记录该精确 URI（若后续更换网址或删除重建后 Google 生成了新的后缀，再同步更新 Cloudflare 中的该条记录即可）。

### Step 3：最小权限配置 Cloudflare Access Managed OAuth（每台主机一次）

登录 **Cloudflare One -> Zero Trust -> Access controls -> Applications**，打开该主机对应的 Self-hosted Application，进入 **Additional settings -> Managed OAuth**：

1. **追加精确单条 Google 回调白名单（`Allowed redirect URIs`，生产推荐最小权限）**：
   **保留**原有的 ChatGPT 回调条目（如 `https://chatgpt.com/connector/oauth/*` 与 `https://chatgpt.com/connector_platform_oauth_redirect`，不要删除），点击 **+ Add URI**，仅追加 Step 2 复制出的**精确单条 Google URI**：
   ```text
   https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<你的24位hex>
   ```
   - **约束范围说明**：该精确条仅约束 Google 这一条 RFC 7591 动态注册与回调白名单（原有两条 ChatGPT 回调保持不变）；相比 Google 侧通配符，可在 DCR 注册阶段即拒绝其他未登记 Google 回调，同时满足受测账号下 Web 与 Mac 共用。
   - **隔离测试用通配方式（非生产默认）**：仅当在**隔离测试环境**需要频繁重建临时连接器且已获得**另行授权**时，才考虑使用范围通配 `https://oauth-redirect.googleusercontent.com/r/*`；切勿未经审阅将隔离测试通配配置直接复制到正式生产。
2. **调整刷新令牌有效期（`Grant session duration`）**：
   - 默认值 `Same as session duration` 通常跟随应用会话时长（例如 `24h`），到期后需要重新完成 OAuth 授权。
   - 保持短 **Access token lifetime**（默认 `15m`）、应用 `Session Duration`（`24h`）及 `Allow localhost / loopback clients = Off` 不变，按需将 **Grant session duration** 配置为 **`1 week`（`168h`）** 或 **`2 weeks`（`336h`）**。`15m` 为 Access token 寿命；当客户端实际使用 refresh token 续签时，Cloudflare Access 会重新评估 Owner-only 策略（注：本轮已实测验证 origin 重启后的短时跨会话连续性；跨 24 小时以上至 14 天的长周期实走耗时尚未做实测观察，属刷新令牌期限配置能力）。
3. 点击 **Save** 保存；**不要修改**原有 `owner-only` 登录策略、域名或 Tunnel 路由。

### Step 4：只读核验 OAuth 发现端点并执行 RFC 7591 注册与最终关联

1. **只读核验发现端点**（如本机终端需经本地代理访问公网，请附带 `HTTPS_PROXY` / `HTTP_PROXY`）：
   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B deployment/register_gemini_oauth_client.py \
     --check \
     --mcp-url https://mcp-host.example.com/mcp
   ```
   确认输出 `"ok": true`、`"unauthenticated_status": 401`、包含 `registration_endpoint` 且 `code_challenge_methods_supported` 含 `S256`。
2. **注册该主机专用 Gemini OAuth 客户端**（绑定 Step 2 精确 URI；凭据自动以 `0600` 写入本地私有文件，`client_secret` 不打印到终端）：
   ```sh
   PYTHONDONTWRITEBYTECODE=1 python3 -B deployment/register_gemini_oauth_client.py \
     --mcp-url https://mcp-host.example.com/mcp \
     --redirect-uri "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<你的24位hex>" \
     --client-name "Peters MCP Host - Gemini" \
     --output "/Users/<operator>/path/to/private/gemini-oauth-client.local.json"
   ```
3. **完成 Gemini Web 最终关联**：
   将生成文件中的 `client_id` 与 `client_secret` 分别粘贴回 Gemini 对话框的 **客户端 ID** 与 **客户端密钥** -> 点击 **下一步** -> 勾选风险确认 -> 点击 **关联** -> 在弹出的 Google 账号关联页点击 **同意并继续** -> 完成 Cloudflare Access 登录并核对 **Authorize Client** 页面后点击 **Allow** -> 返回 Gemini 在 **保存自定义应用** 弹窗确认显示名并点击最终 **关联**。
4. **核验 Gemini for Mac（若本机使用受测桌面版本）**：
   打开同一 Google 账号登录的 **Gemini for Mac** -> `自定义 -> 关联应用 -> 自定义应用`，核实同名连接器是否已同步出现（在受测账号与 `1.150.3.1601` 上实测自动同步；若遇瞬态加载失败点击 `重试`），在新建对话中输入 `@<应用名称>` 发起一条只读调用并与服务端 `remote-audit.jsonl` 对照确认。

完成后，Gemini 会立刻向 `https://mcp-host.example.com/mcp` 发送 `initialize` (`2025-11-25`) -> `notifications/initialized` -> `tools/list` 并完成工具同步。

---

## 3. 最小真实验收清单（证明真实远程 RPC，而非伪连接）

连接完成后，在 Gemini 新建对话中输入 `@<你的服务器名>` 执行以下 5 项最小只读/受控核验，并**必须同时对照本机服务端审计日志 `runtime/work/remote-audit.jsonl`** 验证每条调用确实到达了目标远程服务：

1. **授权项目、未授权拒访与排除边界**：调用 `list_projects` 核对授权项目 ID 集合；对未授权项目调用 `list_worktrees(project_id="nonexistent-revoked-proj")` 或 `find_agent_threads`，核实被拒且区分客户端外层错误（如 `INVALID_REQUEST`）与服务端工具错误码（`v2` 实际返回如 `[scope_revoked]` 或 `[unauthorized]`）；对项目已排除路径调用 `read_file`，核实返回 `[configured_exclusion]`。
2. **Worktree 与真实文件读取**：调用 `list_worktrees` + `read_file` 读取任意授权仓库文件，核对返回的 `sha256` 与本机 `shasum -a 256` 一致；抽验 `list_files` 与 `search`。
3. **Agent 历史发现、多页分页与 `latest_turn`**：调用 `find_agent_threads`（Codex / AntiGravity）至少连续翻 2 页（携带 `next_cursor`），确认无 `timeout` / `resource_exhausted`；调用 `read_agent_thread(view="latest_turn")` 核对返回 `stable_thread_id` 与条数。
4. **服务端日志一对一核验**：检查本机 `runtime/work/remote-audit.jsonl`（以及 origin 进程 PID），确认上述时间戳与 `tool`、`project`、`returned_count` 与 Gemini 界面输出对应（若在受测账号的桌面端同步验证，需以可核对的时间戳与返回值实证为准，不假设与 Web 完全无差异）。
5. **短时持久性与既有 ChatGPT 代表性复验**：origin-only 重启服务后，在 Gemini 新建会话再次调用 `list_projects` 与 `read_file`，确认无需重新认证；同时在 ChatGPT Web 抽验代表性只读调用（如 `list_projects` 与 `read_file`），确认既有 ChatGPT 入口保持可用。

---

## 4. G3 完整产品能力矩阵与边界分类

下表基于真实客户端协议握手（`MCP-Protocol-Version: 2025-11-25`，`clientInfo: {"name":"Gemini","version":"1.0.0"}`）与受测主机正式生产实测结果，严格区分各能力归属与当前未实测边界：

| 产品能力 / 工具组 | 归属分类 | 实测结论与说明 |
| --- | --- | --- |
| **项目/Worktree/文件读取与检索**<br>(`list_projects`, `list_worktrees`, `list_files`, `search`, `read_file`) | **当前产品可直接复用** | 已在受测主机 Gemini Web（及受测桌面版本只读项）实测通过。支持默认目录与已登记 Git worktree、`expected_sha256` 续读、`exclude` 与撤权实时生效。 |
| **多 Agent 历史发现与分页读取**<br>(`find_agent_threads`, `read_agent_thread`, `find_codex_threads`, `read_codex_thread`, `read_codex_thread_item`) | **当前产品可直接复用** | 已在受测主机 Gemini Web 实测 Codex 多页发现与 231 条长线程全页读取、AntiGravity 长线程 `latest_turn` 及路径脱敏（`v0.6.3` 含行内代码赋值脱敏）；受测 Gemini for Mac 完成 AntiGravity 历史只读实测（界面 18 / 审计 19 计数差异已记录）。Codeg 与 DeepSeek Harness 共用同一历史引擎，本轮未单独在 Gemini 客户端复跑。 |
| **远程 OAuth 接入、刷新期限配置与零锁冲突** | **仅需配置即可实现** | 通过 Cloudflare Managed OAuth `Allowed redirect URIs`（Google 侧仅追加精确单条 `https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<24位hex>`，原有 ChatGPT 回调原样保留）+ `Grant session duration`（`168h`–`336h` 刷新令牌期限配置）+ RFC 7591 客户端注册脚本即可跨主机复用，不改动核心认证安全边界。 |
| **多主机无冲突命名与跨客户端候选文档署名**<br>(`PETERS_MCP_SERVER_NAME`, `prepare_candidate`, `save_candidate`) | **产品通用兼容改进（已在 `v0.6.3` 落地）** | `PETERS_MCP_SERVER_NAME` 解决多主机接入 Gemini 时的同名冲突且保持 `v0.6.2`/`v0.6.1` 无损回滚；`prepare_candidate` / `save_candidate` 署名中性化为“由 AI 客户端经 MCP 交付”。**重要确认约束**：`prepare_candidate` 仅绑定目标路径与精确字节，**不代表用户批准**；`save_candidate` 标记为 `readOnlyHint=False`，Gemini Web 默认弹出确认卡片（`不允许 / 允许一次 / 始终允许`），但 Google 文档明确一旦勾选 `始终允许`，后续调用可能不再逐次询问。因此请始终保持 **Always ask / 每次询问**，在核对精确目标路径与完整正文后仅点击 **允许一次**（已在受测主机 Gemini Web 正式实测确认：点 `不允许` -> 零 `save_candidate` RPC / 零落盘；点 `允许一次` -> 字节级 SHA-256 一致落盘；桌面端写入未单独复跑）。 |
| **原件二进制导出与大文件分片**<br>(`find_files`, `export_file`, `get_file_export_status`, `prepare_chunked_export` 等) | **当前集成未实测边界 + 服务端主动 fail-closed 门控（暂不做重型改造）** | 现网受测主机未挂载原件导出（`exports=None`），本项未在 Gemini 侧执行运行时导出或分片实测。Peters 原件导出与 `raw-parts-v1` 分片底层使用标准 MCP `ResourceLink` 与受保护 `resources/read`，但服务端 `file_export_tools.py` 主动按协议版本 fail-closed（仅放行已验证原生二进制接收链路的 `2026-07-28`，对其余协议返回 `client_ingestion_unverified`）。协议能力声明与服务端源码本身不能证明 Gemini 平台永久不支持某种资源物化；在获得正实证的端侧字节级物化验证前，继续保持既有 fail-closed 门控，不为了形式对等另建复杂下载系统。 |
| **生成附件原件回存**<br>(`save_generated_file`, `refresh_file_source`, `cancel_file_save`, `inspect_file_destination`, `get_write_capabilities`, `get_file_save_status`) | **当前集成依赖 OpenAI 专有元数据（Gemini 侧未实测回存）** | Peters 当前的生成附件原件回存实现强依赖 OpenAI Apps SDK 的 `meta={"openai/fileParams": ["file"]}` 附件参数注入与受信下载源（`NativeFile` 四字段），未在 Gemini 侧实测回存；仅凭握手 `capabilities` 与现有源码不能断定 Gemini 平台未来全面不支持任何形式的附件回传，因此将其归类为**当前集成依赖与未实测范围**。工具属性边界需严格区分：`get_write_capabilities` 与 `get_file_save_status` 为只读查询；`inspect_file_destination` 仅在非 `file_inspection_only` 写配置下挂载；**`cancel_file_save` 为非只读变更操作（`readOnlyHint=False`）**。日常替代方案：文本/方案/代码类产出直接使用已在 Gemini Web 正式实测闭环的 `prepare_candidate` + `save_candidate`；二进制生成物直接通过浏览器或 Mac 客户端本地下载。 |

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
2. **回退 Cloudflare Managed OAuth 配置（保留既有 ChatGPT 回调与策略）**：
   - 在 Cloudflare Access Application 的 **Additional settings -> Managed OAuth** 中：
     - 仅删除新增的那条 Google Redirect URI（精确单条 `https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-<hex>` 或测试通配条），**保留**原有两条 ChatGPT 回调 URI 与 Owner-only 策略；
     - 将 **Grant session duration** 恢复为调整前的原值（如 `Same as session duration`）并保存。
   - **边界区分**：删除 DCR Redirect URI 白名单会限制今后新的 Google 动态注册与新授权回调，但**不会自动吊销已签发的活动刷新令牌**；如需终止既有 Gemini 授权，应配合步骤 1（仅断开 Gemini）或步骤 3（应用级紧急吊销）。
3. **应用级紧急会话撤销（影响共享该 Access 应用的全部客户端，包括 ChatGPT）**：
   - Cloudflare Access 的 **Revoke existing tokens**（应用级令牌吊销）会立即终止**同一 Access Application 下的全部活动会话与令牌**；若 ChatGPT 与 Gemini 共用该 Access 应用，执行此操作后 ChatGPT 用户也需要重新完成 OAuth 登录。
   - 仅在发生疑似令牌泄露需要全应用强制失效时使用此项；日常取消 Gemini 接入请使用步骤 1 与步骤 2。
4. **回退 `PETERS_MCP_SERVER_NAME` 显示名环境变量**：
   - 仅从 origin LaunchAgent plist 的 `EnvironmentVariables` 中移除 `PETERS_MCP_SERVER_NAME` 这一个键（若存在其他环境变量则保留，不改动 `ProgramArguments`、策略文件与 Tunnel），再按既有 origin-only 流程（`launchctl bootout` + `bootstrap`）重载；回滚至 `v0.6.2`/`v0.6.1` 时该环境变量亦完全透明兼容。
