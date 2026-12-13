# Peters ChatGPT MCP Server — 统一真实验收规范（`ACCEPTANCE_SPEC` v2，完全兼容 v1 历史账本）

本文定义跨主机、跨版本、跨角色（核心研发发布中心 `producer` / 消费主机 `consumer` / 独立验收方 / Owner）共同遵循的验收口径、分级状态机、证据要求与职责分离边界，对应的机器可读契约版本为 `acceptance_contract_version = "v2"`（兼容并原样保留所有既有 `v1` 不可变历史事件文件）。

> **架构与优化方案总览**：[`docs/DEPLOYMENT_OPTIMIZATION_PLAN.md`](docs/DEPLOYMENT_OPTIMIZATION_PLAN.md)
> **零 Agent 通用安装与升级 CLI**：[`tools/mcp_lifecycle.py`](tools/mcp_lifecycle.py)（提供 `install` / `upgrade` / `rollback` / `status` / `doctor` / `verify` / `migrate-layout` / `rollback-legacy` 8 个子命令；写操作与 `ops/mcp_ops.py` 只读运维层严格解耦）

---

## 1. 职责分离与防假绿灯红线

- **开发方 / 本地自动探针（`developer_self_check` / `host_automated_contract_probe`）**：可运行合成回归测试、隔离预检与自动契约/安全自检，但**严禁**签发真实 ChatGPT/Gemini 端到端绿灯（任何 `verifier_role = "developer_self_check"` 或 `evidence_tier = "host_automated_contract_probe"` 的记录均绝不会点亮 `passed_real`、`passed_controlled` 或 `verified_no_sample`）。
- **独立验收方（如 Codex 或 Owner）**：使用 `verifier_role = "independent"` 记录真实端到端验收结论（含单次代表性版本金丝雀 `release_canary`）、原生无样本核实或失败结论。
- **主机角色边界（`host_role`）**：`host-profile.local.json` 支持显式声明 `host_role = "producer" | "consumer"`；缺省时按 **fail-closed 原则默认为 `"producer"`**（绝不对未声明角色的主机静默降级验收门槛）。
- **公网隔离**：所有验收清单与看板均为离线/私有状态，绝不向公开仓库提交真实项目名、本机绝对路径、会话正文或客户端链接，也绝不扩大正式公网 MCP 入口（`127.0.0.1:8766` / Cloudflare 隧道）的暴露面。

---

## 2. 验收单元与分级标准

### 2.1 历史读取：`Host × Project × Agent`（正向主矩阵）

以各主机实时运行态快照（`hosts/<host>/snapshot.json`）中实际授权的 `项目 × 来源（codex / antigravity / codeg / deepseek）` 为唯一正向测试范围：

| 结论 (`verdict`) | 必需证据等级 (`evidence_tier`) | 判定门槛（必须全部满足） |
| --- | --- | --- |
| `passed_real`（🟢 **真实已通过**） | `real_chatgpt_business` | 在真实 ChatGPT 网页通过正式插件入口，以正常项目名、Agent 与原标题（或无标题时的合法定位方式）找到真实业务会话，读至公开正文末页（`has_more=false`），必要分页完整，且首末位置及最后一轮问答与独立只读原生记录吻合。必须填写 `report_path` 与 `sample_summary`。 |
| `passed_controlled`（🔵 **受控已通过**） | `real_chatgpt_controlled` | 仅当某授权组合确无真实业务会话、但使用受控样本完成真实 ChatGPT 端到端查找与末页读取时使用。必须填写 `report_path` 与 `sample_summary`。**绝不可冒充 `passed_real`。** |
| `verified_no_sample`（⚪ **已核实无真实样本**） | `native_audit` 或 `real_chatgpt_business` | 仅适用于 `repo_agent` 历史单元格。**严禁仅因 MCP 查询返回 0 条就标为无样本。**必须经独立只读核查对应原生存储，确认本机确实不存在属于该项目的合法历史会话，并填写可追溯的 `report_path` 与 `sample_summary`。 |
| `coverage_unconfirmed`（🟣 **覆盖未确认**） | 任意合法等级 | 因 `coverage_complete=false`、`resource_exhausted`、`unverified_project_candidates > 0` 或来源不可用而无法确认时如实标记。 |
| `failed`（🔴 **验收失败**） | 任意合法等级 | 未满足上述任一条件（特别是 `failure_reason = "mcp_missing_native_session"`：本地存在合法会话但 MCP 未发现或无法读取），如实记录失败原因与私有报告路径。 |

### 2.2 非历史产品能力（主机代表性验收 + 显式项目范围）

覆盖 `project_files_read`、`candidate_markdown`、`native_file_save`、`original_file_export`、`chunked_file_export`（按各主机实际启用状态判断；未启用或只读检视态显示 ⬛ `not_authorized`）：

- 允许在已开放项目中选取代表性项目完成真实 ChatGPT 行为验收（例如文件浏览/搜索/读取校验哈希、候选 Markdown 确认新建不覆盖、受控原件导出核对 SHA-256 等）；
- **强制透明原则**：启用的能力目标**禁止**使用 `verified_no_sample`（未启用能力已自动标为 `not_authorized`）；`passed_real` / `passed_controlled` 必须填写至少一个有效的 `tested_projects`、`report_path` 与 `sample_summary`（留空将被校验器直接拒绝）；看板并列展示“现网实际开放项目范围（按原生语义剔除全路径排除或未启用候选的项目，保留部分排除下仍可读的项目）”与“本次实际测试项目”。一旦任一 `tested_projects` 被撤权，或项目有效工作树清单（增删/注销 worktree）及安全边界变化，旧结论自动降级为 🟡 `stale`，**绝不把单个受控项目的通过外推为全部项目均已逐一验收**。
- **v1 主机级未归属项目显式会话**：若 v1 配置中存在未绑定 `project_id` 且未开启 `inherit_projects` 的 Codex 显式会话，采集器仅在来源级单列记录并展示于主机概览，绝不将其摊入各个项目的历史矩阵。

### 2.3 主机级反向安全基线（4 项必检）

每台主机独立追踪以下 4 项，**绑定整机 `runtime_fingerprint + host_security_boundary_digest`**（覆盖策略、Access `audience`/允许邮箱及全部文件能力边界；升级版本或任意安全边界变动均自动转黄提醒复核；必检安全项禁止使用 `verified_no_sample`）：

1. `unauthorized_project_isolation`：未授权项目拒绝发现与读取；
2. `private_exclude_isolation`：项目 `exclude` 目录及自托管策略存储目录严格不可见；
3. `revocation_and_denied_threads`：撤权项目或 `denied_threads` 立即 fail-closed（含翻页中途撤权）；
4. `non_public_content_redaction`：隐藏推理、系统注入块、高敏感内容与本机私有路径脱敏不泄露。

### 2.4 消费端版本升级分层金丝雀与 `consumer_verified`（`💠 消费端已自动核验`）

针对 `v0.6.6+`（携带 `manifest.json` v2 域级摘要）的常规版本升级，为消除“1 个文件小修导致全机 30+ 单元全部转黄”的组合爆炸，同时坚持**零假绿灯**：

1. **升级分级（由 `ops/releases.py:classify_upgrade_tier` 纯函数根据清单密码学差异自动判定）**：
   - **Tier 0（`tier0_patch` — 隔离内部修补）**：仅隔离叶模块（如 `history_redaction.py`）或文档/版本号变动；`requirements_sha256`、`tool_schema_digests`、`server_wiring_digest`、`core_auth`（3 模块纯叶闭包）、`export_protocol_digest`、`history_core_digest` 与全部 5 项文件能力域均无变化。
   - **Tier 1（`tier1_core` — 核心逻辑变更）**：非 Tier 2，但 `server_wiring_digest`、`project_files_read`（`catalog`/`workspaces`）、`candidate_markdown`、`native_file_save`、`history_core_digest` 或 3 项非脱敏安全域之一发生变化（含 `catalog`/`workspaces`/`file_config` 修复）。
   - **Tier 2（`tier2_major` — 依赖/Schema/认证/导出协议/传输入口/Plist 重大变更）**：`requirements_sha256`、`tool_schema_digests`、`core_auth`、`export_protocol_digest`（6 个导出传输协议文件摘要）、关键入口/远程传输层（`peters_mcp/cloudflare.py`、`peters_mcp/http_transport.py`、`run_release.py`、`peters_mcp/_file_release_mode.py`）或 LaunchAgent plist 发生变化，或缺少 v2 域摘要（`<= v0.6.5`）。
2. **消费端自动核验状态 `consumer_verified`（`💠`）**：严格独立于 `passed_real`（`🟢`），绝不冒充本机人工/独立端到端验收。消费主机（`host_role = "consumer"`）单元仅在**以下全部条件同时满足**时进入 `consumer_verified`：
   - 现网运行包匹配 `RELEASES.json` 中已获研发中心独立验收通过的 `approved_production` 版本，且 `manifest.json` v2 全部必填键（11 项 `domain_code_digests`、3 项 `tool_schema_digests`——`v0.7.0+` 为语义化档位 `{"core","save","full"}` 对应 16 / 20 / 29 工具，历史 `v0.6.6`–`v0.6.8` 兼容数字档位 `{"14","18","27"}`——以及 `code_fingerprint`、`requirements_sha256`、`server_wiring_digest`、`history_core_digest`、`export_protocol_digest`）完整无缺并经实盘字节重算/注册表交叉核验；
   - `health.ok == true`、`runtime_binding_verified == true` 且无 iCloud 同步降级；
   - 本机 `tools/mcp_lifecycle.py` 产出的签名 Layer B 证明（`output_dir/.local-host-probe.json`，`0600`，由 `ops/inspect_host.py` 独立校验证书摘要并绑定至当前 `runtime_fingerprint`、活进程 `pid` 与 `host_security_boundary_digest`）全部通过（无锁竞争 Probe B1 实时只读策略/支持格式文件读取/实际正文扫描且严格区分 `inspected`/`absent`/`unavailable`/`timed_out` 与隔离正反对照撤权校验 + 同卷非重叠隔离沙箱 Probe B2 按语义化 `core`/`save`/`full`（16 / 20 / 29）或历史 `14`/`18`/`27` 档位执行工具/Schema 校验及进程内 ASGI 远程 HTTP 传输契约校验（未认证 `401`、无状态 `GET`/`DELETE /mcp -> 405 + Allow: POST + Connection: close`、已认证 `POST /mcp` 的 `initialize` / `tools/list` / 只读 `tools/call`（`list_projects` 与 `read_file`）严格 JSON-RPC 语义与正文校验，拒绝 HTTP `200` 携 RPC `error` 或 `isError` 假通过）+ 本机回环 `401` 探活与连接压力分离（正常高并发连接余量仅输出非阻断 `warnings` / `origin_pressure=elevated`，单次 `503` 经轻量复查区分瞬时繁忙恢复 `transient_busy` 与持续饱和失败 `persistent_saturated`）+ 公网 MCP `401` 与 OAuth 发现双项均通过 + 隧道 PID 未中断；跳过公网检测时 `all_passed` 必为 `false`）；
   - 运行态快照 `health.availability` 严格分层：`current_live` 仅代表本次快照时刻的本机进程、回环就绪态、连接余量/压力并显式标记 `live_external_edge_checked=false`、`live_business_rpc_checked=false`、`live_business_status="not_probed_live"`；`last_probe_attestation` 仅代表历史探针回执（显式携带 `captured_at_utc`、`age_hours`、`fresh_within_24h` 及 `represents_current_live_state=false`），禁止将过期回执冒充当前实时业务可用；历史 `consumer_verified` 资格仍按签名绑定与版本/作用域规则独立计算，不因常规 `inspect_host` 未实测实时业务而误触发健康失败或自动回滚；
   - 该单元本机权限与作用域（`item_scope_digest` / `host_security_boundary_digest`）未发生漂移（凡本机增删项目/权限/排除规则，仍强制转黄走权限增量验收流程）；
   - **跨多跳基线结转约束**：有效升级级别与待履约金丝雀义务始终相对于**最近一次经独立验收方真实通过的 `passed_real` 基线**计算——若此前存在尚未履约的 Tier 1 / Tier 2 变更，后续再叠加一次 Tier 0 小版本升级**绝不会**清除待验金丝雀；仅当相对该基线仍为 **Tier 0**，或已由独立验收方（`verifier_role = "independent"`）为当前版本与安全边界签发了 **1 条主机级 `target_type = "release_canary"`** 真实验证记录时，方可进入 `consumer_verified`。
   - 在 Tier 1 / Tier 2 尚未签发 `release_canary` 之前，`acceptance-targets.json` 为消费主机仅输出 **1 条 `release_canary` 目标**（明确列出变更域），不再膨胀出数十条重复的 `Project × Agent` 矩阵待验项。

---

## 3. 自动失效与防假绿灯规则（由 `ops/acceptance.py` 纯函数计算）

看板不存储人工勾选的绿灯状态。任一条件触发时，原有正面结论**自动降级为 🟡 `stale`（需重验）**并写明原因：

1. **域级代码子图变更（v2）或整包版本变更（v1 回退）**：
   - 当记录与现网快照均携带经载荷实盘验真且键集完整的 `manifest.json` v2 域级摘要时，按目标所属域精确核对 `verified_domain_code_digest == live_domain_code_digest`、`verified_core_auth_digest == live_core_auth_digest`（fail-closed 必检，缺失任一现网必填绑定即按失效处理）、`verified_requirements_sha256`、`verified_tool_schema_digest` 与 `verified_server_wiring_digest`（共 11 个 AST 传递闭包域：`core_auth`、`project_files_read`、`candidate_markdown`、`native_file_save`、`original_file_export`、`chunked_file_export`、`agent_history` 以及 4 项 `negative_security`，其中 `revocation_and_denied_threads` 与 `non_public_content_redaction` 覆盖真实历史拒访与公开正文投影实现）；未变更域的既有 `passed_real` 绿灯自动延续，变更域按 fail-closed 立即失效；
   - 当任一方缺少完整 v2 域摘要（如 `<= v0.6.5` 或历史 v1 事件）或清单元信息校验不通过时，严格回退至整包 `verified_runtime_fingerprint != live.runtime.content_fingerprint` 校验，且升级分级 fail-closed 为 `tier2_major`。
2. **权限/作用域变更**：`verified_item_scope_digest != live.item_scope_digest`（覆盖项目根目录、有效工作树增删/注销、身份钉住、排除规则、来源启用/别名/撤权、v1 授权列表与共享安全边界；正常新增对话或普通 Git 提交不会触发误失效）；
3. **契约升级**：`acceptance_contract_version` 变更时仅接受白名单契约版本（`v1` / `v2`），所有历史事件原样保留其原始契约号，绝不静默改写；
4. **运行健康与活进程绑定异常**：服务宕机、HTTP 非 `401`、LaunchAgent plist / 活进程 `ps` 参数 / 活进程 `cwd` 与 `runtime_dir.resolve()` 任一项漂移或无法核实（含不可变软链 `runtime/current` 切换后未重启导致的旧 PID `live_cwd_runtime_mismatch`）、`runtime/` 载荷校验失败、启动冻结型配置文件（`--file-config` / `--file-export-config` / `--chunked-export-config` / `--access-config`）修改时间晚于活进程启动时间或与 macOS 秒级启动时间处于同一秒（顺序不可判定）、策略 `lint` 非空，或本机存在晚于共享快照的失败巡检记录（`.local-inspect-status.json`）。`ps` 固定使用 `LC_ALL=C` 避免本地化日期解析失败；待重启、同秒先后不可判定或启动时刻仍无法核实的启动冻结能力（无论磁盘启用还是停用方向）均不计入当前已开放 `acceptance_targets`，而是单列于 `unverified_capabilities`（无历史记录时呈 `coverage_unconfirmed`，有历史记录时恒降级为 `stale`，区分工具注册状态与运行期按磁盘策略即时拒绝 `write_not_enabled` / `export_disabled`）；
5. **iCloud 同步退化（与遥测时效解耦）**：检测到已知对端主机缺失、对端回执领先于本地快照（含查看端已记住的较新对端水位）、本机已观测到的未决同序不同摘要冲突（持久化于 `.observed-watermarks.json` 的 `unresolved_conflicts`，在探针暂缺或回退旧探针时仍保持降级，直至发送方产出严格更高序号的权威快照消歧）、本机水位文件损坏/回退、未下载 `.icloud` 占位符、冲突副本或损坏事件文件。
   - **遥测时效解耦（`telemetry_freshness`）**：主机快照超过刷新阈值（默认 24 小时，例如笔记本合盖休眠）会在主机层显示 **`telemetry_freshness.stale = true`** 提醒执行 `refresh`，但**不再仅因空闲超时而将代码与权限均未变化的已验收单元格误降级为 🟡 `stale`**。

**当前作用域优先原则**：若当前版本与作用域下已存在新的有效独立记录（特别是当前作用域的 `failed` 🔴），较晚结束并按旧作用域副本回填的历史记录仅保留于 `historical_evidence` 供审计追溯，**绝不遮盖或将当前作用域的 `failed` 降级为 `stale`**。同一作用域下较晚的 `failed` 恒覆盖更早的通过记录。

---

## 4. iCloud 私有状态目录与冲突规避约定

共享状态目录（位于本机 iCloud Drive 下，严禁与任何已授权 MCP 项目根目录重叠）仅存放最小元数据，**严禁存放凭据、Cookie、原始配置全文、日志或对话正文**：

- `hosts/<host_id>/snapshot.json`：**单写者**（仅 `<host_id>` 原子写入，递增 `snapshot_seq` 与 `self_sha256`）。
- `acceptance/<host_id>/<YYYYMMDDTHHMMSSZ>_<8hex>.json`：**不可变事件文件**（每次回写生成唯一新文件，允许 Codex 在一台机器上同时为两台主机记录验收结论而永不覆盖冲突）。
- `sync-probes/<host_id>.json`：轻量双机连通性探针。
- 生成产物 `dashboard.html` 与 `acceptance-targets.json` **仅生成在各机本地私有输出目录**，不回写 iCloud。

### 独立验收方标准回写命令示例（强制绑定开始取证时的目标清单或冻结快照）

- 推荐做法：开始验收前先将 `acceptance-targets.json`（或快照）另存为**独立命名的冻结副本**（如 `run-A-targets.json`），回写时传入 `--target-file <run-A-targets.json>`（或 `--snapshot-file <run-A-snapshot.json>`）。
- **可变规范路径防错绑**：直接将原地覆盖的规范文件名 `acceptance-targets.json` 或 `snapshot.json` 传给 `--target-file` / `--snapshot-file`，或使用 `--from-snapshot` 读取当前共享快照时，**必须**同时提供验收开始前记录的 `--expect-snapshot-sha256`（或同时锁定 `--expect-snapshot-seq` + `--expect-runtime-fingerprint` + `--expect-scope-digest`）；缺少开始锚点、任意断言与绑定源不一致、或 `--verified-at` / `--verification-started-at` 早于所绑定快照的 `captured_at_utc` 时，CLI 一律拒绝写入。时间戳保留微秒精度，且同微秒并发冲突时按保守优先级由 `failed` 胜出。
- **旧契约/异常事件隔离说明**：正式账本文件一经写入保持不可变；若未来跨契约迁移时存在旧格式不合规文件触发 `corrupt_acceptance_file` 降级，应先经 Owner 批准将其完整移至本机私有归档目录保留审计证据，再以新契约重新独立复验，绝不静默丢弃或改写既有历史事件。

```sh
# 1) 单条回写（支持 repo_agent / capability / negative_security / release_canary）
PYTHONDONTWRITEBYTECODE=1 "$PY" -B ops/mcp_ops.py record \
  --profile private/host-profile.local.json \
  --host-id <target-host-id> \
  --target-file <start-of-run-acceptance-targets.json> \
  --target-type release_canary \
  --verdict passed_real \
  --evidence-tier real_chatgpt_business \
  --verifier-role independent \
  --verified-by owner \
  --sample-summary "Tier 1 变更域代表性真实验证通过，审计日志一对一吻合" \
  --report-path "private/l5-independent-canary/REPORT.md" \
  --evidence-ref "EVIDENCE-SHA256SUMS" \
  --render

# 2) 批量回写（单次边界核验 + 原子全量校验 + 单次重绘，避免 N 次重复 git 发现）
PYTHONDONTWRITEBYTECODE=1 "$PY" -B ops/mcp_ops.py record-batch \
  --profile private/host-profile.local.json \
  --input <records-batch.json> \
  --render
```
