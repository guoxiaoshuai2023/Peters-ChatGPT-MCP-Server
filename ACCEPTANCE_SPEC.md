# Peters ChatGPT MCP Server — 统一真实验收规范（`ACCEPTANCE_SPEC` v1）

本文定义跨主机、跨版本、跨角色（开发方 / 独立验收方 / Owner）共同遵循的验收口径、状态推导规则、证据要求与职责分离边界，对应的机器可读契约版本为 `acceptance_contract_version = "v1"`。

---

## 1. 职责分离红线

- **开发方（如主维护 Agent）**：可运行合成回归测试、隔离预检与自验，但**严禁**签发真实 ChatGPT L5 绿灯（任何 `verifier_role = "developer_self_check"` 的记录均会被状态机排除，仅作参考备注，绝不会点亮 `passed_real`、`passed_controlled` 或 `verified_no_sample`）。
- **独立验收方（如 Codex 或 Owner）**：使用 `verifier_role = "independent"` 记录真实 ChatGPT 验收结论、原生无样本核实或失败结论。
- **公网隔离**：所有验收清单与看板均为离线/私有状态，绝不向公开仓库提交真实项目名、本机绝对路径、会话正文或 ChatGPT 链接，也绝不扩大正式公网 MCP 入口（`127.0.0.1:8766` / Cloudflare 隧道）的暴露面。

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

---

## 3. 自动失效与防假绿灯规则（由 `ops/acceptance.py` 纯函数计算）

看板不存储人工勾选的绿灯状态。任一条件触发时，原有正面结论**自动降级为 🟡 `stale`（需重验）**并写明原因：

1. **版本变更**：`verified_runtime_fingerprint != live.runtime.content_fingerprint`；
2. **权限/作用域变更**：`verified_item_scope_digest != live.item_scope_digest`（覆盖项目根目录、有效工作树增删/注销、身份钉住、排除规则、来源启用/别名/撤权、v1 授权列表与共享安全边界；正常新增对话或普通 Git 提交不会触发误失效）；
3. **契约升级**：`acceptance_contract_version` 变更（旧契约历史输入原样保留其旧契约号，绝不静默改写为当前契约）；
4. **运行健康与活进程绑定异常**：服务宕机、HTTP 非 `401`、LaunchAgent plist / 活进程 `ps` 参数 / 活进程 `cwd` 与 `runtime_dir` 任一项漂移或无法核实、`runtime/` 载荷校验失败、启动冻结型配置文件（`--file-config` / `--file-export-config` / `--chunked-export-config` / `--access-config`）修改时间晚于活进程启动时间或与 macOS 秒级启动时间处于同一秒（顺序不可判定）、策略 `lint` 非空，或本机存在晚于共享快照的失败巡检记录（`.local-inspect-status.json`）。`ps` 固定使用 `LC_ALL=C` 避免本地化日期解析失败；待重启、同秒先后不可判定或启动时刻仍无法核实的启动冻结能力（无论磁盘启用还是停用方向）均不计入当前已开放 `acceptance_targets`，而是单列于 `unverified_capabilities`（无历史记录时呈 `coverage_unconfirmed`，有历史记录时恒降级为 `stale`，区分工具注册状态与运行期按磁盘策略即时拒绝 `write_not_enabled` / `export_disabled`）；
5. **快照过期或 iCloud 同步退化**：主机快照超过时效阈值（默认 24 小时未刷新），或检测到已知对端主机缺失、对端回执领先于本地快照（含查看端已记住的较新对端水位）、本机已观测到的未决同序不同摘要冲突（持久化于 `.observed-watermarks.json` 的 `unresolved_conflicts`，在探针暂缺或回退旧探针时仍保持降级，直至发送方产出严格更高序号的权威快照消歧）、本机水位文件损坏/回退、未下载 `.icloud` 占位符、冲突副本或损坏事件文件。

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
PYTHONDONTWRITEBYTECODE=1 "$PY" -B ops/mcp_ops.py record \
  --profile private/host-profile.local.json \
  --host-id <target-host-id> \
  --target-file <start-of-run-acceptance-targets.json> \
  --target-type repo_agent \
  --project-id <project-id> \
  --source-id <codex|antigravity|codeg|deepseek> \
  --verdict passed_real \
  --evidence-tier real_chatgpt_business \
  --verifier-role independent \
  --verified-by codex \
  --sample-summary "6 页 / 183 条公开消息，末轮与原生一致" \
  --report-path "private/l5-independent-v058/REPORT.md" \
  --evidence-ref "EVIDENCE-SHA256SUMS" \
  --render
```
