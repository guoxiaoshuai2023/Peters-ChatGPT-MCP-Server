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
| `passed_controlled`（🔵 **受控已通过**） | `real_chatgpt_controlled` | 仅当某授权组合确无真实业务会话、但使用受控样本完成真实 ChatGPT 端到端查找与末页读取时使用。**绝不可冒充 `passed_real`。** |
| `verified_no_sample`（⚪ **已核实无真实样本**） | `native_audit` 或 `real_chatgpt_business` | **严禁仅因 MCP 查询返回 0 条就标为无样本。**必须经独立只读核查对应原生存储，确认本机确实不存在属于该项目的合法历史会话。 |
| `coverage_unconfirmed`（🟣 **覆盖未确认**） | 任意合法等级 | 因 `coverage_complete=false`、`resource_exhausted`、`unverified_project_candidates > 0` 或来源不可用而无法确认时如实标记。 |
| `failed`（🔴 **验收失败**） | 任意合法等级 | 未满足上述任一条件（特别是 `failure_reason = "mcp_missing_native_session"`：本地存在合法会话但 MCP 未发现或无法读取），如实记录失败原因与私有报告路径。 |

### 2.2 非历史产品能力（主机代表性验收 + 显式项目范围）

覆盖 `project_files_read`、`candidate_markdown`、`native_file_save`、`original_file_export`、`chunked_file_export`（按各主机实际启用状态判断；未启用或只读检视态显示 ⬛ `not_authorized`）：

- 允许在已开放项目中选取代表性项目完成真实 ChatGPT 行为验收（例如文件浏览/搜索/读取校验哈希、候选 Markdown 确认新建不覆盖、受控原件导出核对 SHA-256 等）；
- **强制透明原则**：`passed_real` / `passed_controlled` 必须填写至少一个有效的 `tested_projects`（留空将被校验器直接拒绝）；看板并列展示“现网实际开放项目范围（已剔除 `exclude: ["*"]` 等全排除或未启用候选的项目）”与“本次实际测试项目”，一旦任一 `tested_projects` 被撤权，旧结论自动降级为 🟡 `stale`，**绝不把单个受控项目的通过外推为全部项目均已逐一验收**。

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
2. **权限/作用域变更**：`verified_item_scope_digest != live.item_scope_digest`（覆盖项目根目录、身份钉住、排除规则、来源启用/别名/撤权、v1 授权列表与共享安全边界；正常新增对话或 Git 提交不会触发误失效）；
3. **契约升级**：`acceptance_contract_version` 变更；
4. **运行健康异常**：服务宕机、HTTP 非 `401`、LaunchAgent plist 与活进程启动参数漂移、`runtime/` 载荷校验失败、或策略 `lint` 非空；
5. **快照过期或 iCloud 同步退化**：主机快照超过时效阈值（默认 24 小时未刷新），或 iCloud 共享目录检测到未下载 `.icloud` 占位符、冲突副本或损坏文件。

若当前版本与作用域下出现新的 `failed` 记录，状态立即翻红（🔴 `failed`），覆盖更早的通过记录。

---

## 4. iCloud 私有状态目录与冲突规避约定

共享状态目录（位于本机 iCloud Drive 下，严禁与任何已授权 MCP 项目根目录重叠）仅存放最小元数据，**严禁存放凭据、Cookie、原始配置全文、日志或对话正文**：

- `hosts/<host_id>/snapshot.json`：**单写者**（仅 `<host_id>` 原子写入，递增 `snapshot_seq` 与 `self_sha256`）。
- `acceptance/<host_id>/<YYYYMMDDTHHMMSSZ>_<8hex>.json`：**不可变事件文件**（每次回写生成唯一新文件，允许 Codex 在一台机器上同时为两台主机记录验收结论而永不覆盖冲突）。
- `sync-probes/<host_id>.json`：轻量双机连通性探针。
- 生成产物 `dashboard.html` 与 `acceptance-targets.json` **仅生成在各机本地私有输出目录**，不回写 iCloud。

### 独立验收方标准回写命令示例（强制绑定开始取证时的目标清单或冻结快照）

- 推荐做法：开始验收前先保存当次的 `acceptance-targets.json`（或快照副本），回写时传入 `--target-file <frozen-targets.json>`（或 `--snapshot-file` / `--expect-scope-digest`），确保从开始取证到回写始终引用同一份主机、目标、运行包与作用域；即使中途权限变化，也能保留原状态历史并拒绝把旧证据错绑到新作用域。
- 使用 `--from-snapshot` 时，若 `--verified-at` 早于当前快照的 `captured_at_utc`，工具会直接拒绝写入；时间戳保留微秒精度，且同微秒并发冲突时按保守优先级由 `failed` 胜出。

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
