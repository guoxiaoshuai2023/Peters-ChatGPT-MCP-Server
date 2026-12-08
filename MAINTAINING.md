# Peters ChatGPT MCP Server — 长期维护与多机标准运维指南

本文面向任意一台正式主机上的本地维护 Agent、独立验收方（Codex）与操作者，提供统一、可重复执行的版本基线、多机升级同步、权限调整、看板刷新、验收对接与安全回滚规范。

> **长期产品原则与 Agent 底层指令**：[`AGENTS.md`](AGENTS.md)（研发集中于 Mac mini、部署分散于各使用端；使用端通过 GitHub Issue 反馈真实缺陷，不卷入核心研发与中间候选循环）
> **唯一机器可读版本指针**：[`RELEASES.json`](RELEASES.json)
> **统一真实验收规范**：[`ACCEPTANCE_SPEC.md`](ACCEPTANCE_SPEC.md)
> **Gemini 接入与能力矩阵指南**：[`GEMINI_CLIENT.md`](GEMINI_CLIENT.md)（已完成正式 `v0.6.4` 27 工具主机上的 Gemini Web 与 Gemini for Mac 核心读写、受控候选交付、`2026-07-28` 二进制门控及 ChatGPT 完整 27 工具共用入口验收；复用同一套 Cloudflare Managed OAuth 远程入口、精确单条 Google 回调 URI 与权限策略，按方案 A 锁定 Gemini 正式范围并保留二进制文件能力为未来可重评需求）
> **独立只读运维工具**：[`ops/mcp_ops.py`](ops/mcp_ops.py)（不修改 `versions/` 冻结快照与现网运行包，不新增后台服务或公网端口）

---

## 1. 当前正式稳定维护基线

以 [`RELEASES.json`](RELEASES.json) 为准，当前批准的正式推荐版本为 **`v0.6.5`**：

| 项 | 权威核定值 |
| --- | --- |
| 正式版本 / Tag / Release | **`v0.6.5`**（Tag `v0.6.5` 指向已验收 `main` 代码合并提交 `86c7e366108f801905992bddffd657eb59d556d3`，其版本树与独立验收冻结提交 `380bb693ae2db369c21c5ca482613e5e575e5b6a` 逐字节一致） |
| 正式源码目录 | `versions/0.6.5/`（冻结只读） |
| `source_content_fingerprint`（源码内容指纹） | `a4e17e69979f998b76dd89f392c34d5fa45e101d447c0049a70b80964684274c` |
| `candidate_fingerprint`（66 文件，正式生产运行包） | `cccf97c4575e87972c58e7d9d5e6c5f38e66ba956eb200499bf58704b3931b5d` |
| `rollback_fingerprint`（66 文件，生成检查包） | `49d97f26a2646c6130d63ca9257024cca378109603f53506492e72a33b8aa8d6` |
| 推荐安全回滚版本 | `0.6.4`（`candidate_fingerprint = 42ab3b4b5ea130e6d3474ea8a8a5ca4f09e5d299526d065a269dd920c25cb962`） |
| 依赖锁定文件 | `versions/0.6.5/requirements.lock`（Python 3.12 / macOS arm64） |
| 历史实验线（勿用于生产） | 根目录 `peters_mcp/` 仅为早期独立实验线，保留供查阅 |

> **冻结与分离原则**：
> 1. 绝不原地修改已发布的 `versions/0.5.5/`–`0.6.5/` 及其 `BUILD_SPEC.json`，确保所有历史指纹与 Tag 永久可复现。
> 2. 独立运维层（`ops/`、`RELEASES.json`、`ACCEPTANCE_SPEC.md`、`MAINTAINING.md`）不改动 MCP 业务运行包时，无需人为派生新运行版本号；`v0.6.5` 稳定指针更新提交与 `v0.6.5` 业务代码合并提交/Tag 分开追踪，确保 Tag 始终绑定真实获验版本树。
> 3. **正式版本 ≠ 全机全项目已验收**：每台主机的实际部署指纹、生效权限及真实 ChatGPT 验收状态由本机运行态快照与独立验收账本分别追踪。

---

## 2. 本机首次接入（每台主机一次性建立本地 Profile）

每台正式主机在私有目录保存一份 `private/host-profile.local.json`（权限 `0600`，**永不提交到公开仓库**）。共享状态目录 `state_dir` 位于本机 iCloud Drive 下且**必须与所有已授权 MCP 项目根目录完全不重叠**：

```sh
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" init-profile \
  --output "$BASE/private/host-profile.local.json" \
  --host-id <mac-mini|macbook-pro> \
  --display-name "<Mac mini|MacBook Pro>" \
  --chatgpt-plugin-name "<本机 ChatGPT 插件名>" \
  --repo-dir "$REPO" \
  --runtime-dir "$BASE/runtime" \
  --python-bin "$PY" \
  --origin-plist "$HOME/Library/LaunchAgents/<origin-label>.plist" \
  --origin-label "<origin-label>" \
  --tunnel-label "<tunnel-label>" \
  --origin-port <8766> \
  --state-dir "$HOME/Library/Mobile Documents/com~apple~CloudDocs/Peters-MCP-Ops-State" \
  --output-dir "$BASE/private/ops-view" \
  --rollback-dir "$BASE/private/<rollback-candidate-dir>"
```

接入后执行一次只读同步探针与首次看板刷新：

```sh
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" probe-sync --profile "$BASE/private/host-profile.local.json"
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" refresh --profile "$BASE/private/host-profile.local.json"
```

输出产物位于本机私有目录 `$BASE/private/ops-view/`：
- `dashboard.html`：浏览器直开的离线双机权限与验收看板；
- `acceptance-targets.json`：供 Codex 与 Owner 直接对齐的待验清单。

---

## 3. 多机标准维护与版本同步 SOP（一句指令自主执行）

当 Owner 对任意一台机器的本地 Agent 发出类似 **“按仓库标准流程核对/同步最新正式版并刷新看板”** 的指令时，本机 Agent 按以下步骤自主完成，无需人工转发指纹或交接长文：

### Step 1：同步公开仓库并核对目标版本
```sh
git -C "$REPO" fetch origin main --tags
git -C "$REPO" checkout main
git -C "$REPO" merge --ff-only origin/main
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" validate-releases
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" check-release --profile "$BASE/private/host-profile.local.json" --live
```
- 若 `up_to_date == true` 且 `live_health_ok == true`：**无需重复部署或重启**，只需运行 `ops/mcp_ops.py refresh --profile ...` 刷新本机快照与看板并汇报即可。
- 注意：`check-release` 不带 `--live` 时仅核对本机缓存快照与本地状态标记；若缓存快照超过时效阈值（默认 24 小时）、本机最近一次巡检失败、或本地状态标记损坏/摘要失配，均会返回 `up_to_date: false` 并提示排查或执行 `--live` 实测。
- 若 `refresh` 巡检失败并拒绝向共享状态目录发布快照，对于已验证过边界的既有本地看板目录会自动将旧 `dashboard.html` 与 `acceptance-targets.json` 重绘为降级视图（`stale` + 失败横幅）后以非零退出码返回，避免旧绿灯误导；未经验证或存在边界疑问的目录仍严格拒写。
- 若 `up_to_date == false`（且 `action_required == "upgrade_to_current_stable"`），继续执行 Step 2–4。

### Step 2：严格保护本机私有配置（严禁跨机照搬或强迁模式）
- 保持本机既有权限模式（`v2` 保持 `v2`，`v1` 保持 `v1`，**不因升级强迁**）、已授权项目、文件保存/原件导出策略、Access 凭据、`runtime/work/` 与 Cloudflare 隧道完全不变。
- 严禁调用 `deployment/manage_services.py install/stop`（会触动隧道）；所有命令全程带 `-B` / `PYTHONDONTWRITEBYTECODE=1`。

### Step 3：从冻结 `version_dir` 干净构建并逐字节核对指纹
从 `RELEASES.json` 读取 `target_version_dir`、`target_source_content_fingerprint`、`target_candidate_fingerprint` 与 `recommended_rollback_version`：
1. 确认本机已有经过 `--verify` 核验的不可变回滚包目录（对应当前运行版或 `recommended_rollback_version`）。
2. 在新建私有隔离目录按 `<target_version_dir>/BUILD_SPEC.json` 执行 `tools/build_file_release.py` 构建并 `--verify`，确认 `source_content_fingerprint` 与 `candidate_fingerprint` 与 `RELEASES.json` 完全一致；任一字节不符立即停止。

### Step 4：预检、受控原子切流与刷新看板
1. **切流前只读预检**：
   - **`v2` 主机**（必须传入 `--policy-descriptor` 以核验新旧包均可无损解码现网策略）与 **`v1` 主机**（省略 `--policy-descriptor`）；均传入 `--plist` 核验 `-B`：
   ```sh
   # v2 主机示例（带 --policy-descriptor）
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/<target_version_dir>/tools/release_cutover.py" preflight \
     --candidate-dir "$OUT/candidate" \
     --rollback-dir "$ROLLBACK_DIR" \
     --runtime-dir "$BASE/runtime" \
     --policy-descriptor "$POLICY_DESCRIPTOR" \
     --python "$PY" \
     --plist "$ORIGIN_PLIST"

   # v1 主机示例（不传 --policy-descriptor）
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/<target_version_dir>/tools/release_cutover.py" preflight \
     --candidate-dir "$OUT/candidate" \
     --rollback-dir "$ROLLBACK_DIR" \
     --runtime-dir "$BASE/runtime" \
     --python "$PY" \
     --plist "$ORIGIN_PLIST"
   ```
   - 同时以 `$OUT/candidate/run_release.py` 附带 plist 全部原参数 + `--check` 确认零报错退出。
2. **原子切换载荷并仅重启 origin**：
   ```sh
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/<target_version_dir>/tools/release_cutover.py" deploy \
     --candidate-dir "$OUT/candidate" \
     --runtime-dir "$BASE/runtime" \
     --python "$PY" \
     --launch-label "$ORIGIN_LABEL" \
     --port "$ORIGIN_PORT" \
     --receipt "$BASE/private/deploy-receipt.json" \
     --confirm-cutover
   ```
   （切流前若 macOS Finder 在 `runtime/` 生成了 `.DS_Store`，核实为普通文件后仅清理 `.DS_Store`。）
3. **立即刷新状态快照与看板**：
   ```sh
   PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" refresh --profile "$BASE/private/host-profile.local.json"
   ```
   看板会自动反映新版本指纹，并将该主机既有旧版本绿灯自动转为 🟡 `需重验`，生成最新 `acceptance-targets.json` 交由 Codex 独立复验。

### Step 5：一键安全回滚（仅在异常且获批时执行）
```sh
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/<target_version_dir>/tools/release_cutover.py" rollback \
  --rollback-dir "$ROLLBACK_DIR" \
  --runtime-dir "$BASE/runtime" \
  --python "$PY" \
  --launch-label "$ORIGIN_LABEL" \
  --port "$ORIGIN_PORT" \
  --receipt "$BASE/private/rollback-receipt.json" \
  --confirm-rollback
```
回滚绝不触动 `runtime/work/`、既有授权/撤权状态或 Cloudflare 隧道；回滚后同样执行一次 `ops/mcp_ops.py refresh`。

---

## 4. 日常权限调整与看板刷新闭环

本产品不提供图形化写权接口，继续沿用经过安全审计的既有受控机制：

- **`v2` 主机**：使用 `peters_mcp.agent_history_admin preview` 生成预览与 `preview_sha256` -> Owner 确认 diff -> 执行 `activate` -> 立即运行 `ops/mcp_ops.py refresh`。
- **`v1` 主机**：按既有受控流程审阅并更新对应私有配置 -> 使用 `--check` 校验 -> 如变更启动参数则按需 origin-only 重启 -> 立即运行 `ops/mcp_ops.py refresh`。
- **另一台主机更新快照后**：在本机运行 `ops/mcp_ops.py render --profile "$BASE/private/host-profile.local.json"`（或 `refresh`），即可同步最新 iCloud 状态重绘双机看板。正式机器的离线写操作与跨机 `record` 必须提供执行主机的 `--profile`（或已核验的本机输出目录，跨机目标 `--host-id` 绝不充当写入机边界证明），仅有对端快照不会放行未归属本机的写入。
- **分机工具面差异（如 14 工具最小权限主机 vs 18 / 27 工具主机）与研发隔离枚举校验**：
  - 同一正式版本（同一 `candidate_fingerprint`）包含完整工具模块；各主机实际注册的工具数由本机私有部署配置显式决定——默认最小权限基线（`--file-inspection-only` 且 `original-exports` 关闭）注册 **14 个核心工具**（项目/worktree/文件、多 Agent 历史、候选 Markdown 写入及只读文件写能力查询），启用 `native_file_save` 后注册 **18 个工具**（+4），进一步挂载 `original-exports` 后注册 **27 个工具**（+9，注：即便 `chunked-exports` 处于关闭态，挂载原件导出时仍会列出全部 27 项工具定义，因此需将**工具定义注册**、**具体配置启用（含分片就绪）**与**端到端客户端实测可用**三者严格区分）。
  - **路径隔离硬约束（`validate_infrastructure_scope`）与 `sources` 精确来源固定**：启用 `native_file_save` 或原件导出/分片时，`control_directory` 与全部 `spool_roots` **不得与任何已授权项目根目录、有效 worktree 或历史目录存在包含/重叠关系**（否则触发 `private_root_overlap` 拒启且不创建目录），且应位于与授权项目相同的本地卷以支持原子只新建硬链接（例如将私有 `config`、`control`、`spool` 统一置于本机 `~/Library/Application Support/<service-private>/`，权限 `0700`/`0600`）。启用 `save_generated_file` 时，`original-files.local.json` 的 `sources` 仅配置经真实证据核验的精确 HTTPS 域名（严禁通配符）；若主机运行的代理/TUN 将外部域名解析为 `198.18.0.0/15` Fake-IP（`file_source.py` 会按设计以 `source_nonpublic` 拒绝非公网地址），可在不放宽安全检查的前提下，利用 `file_config.py` 原生支持的公网 IP 固定映射（`"<exact-host>": ["<verified-public-ipv4>", ...]`）并逐一核验直连 TLS 证书后执行 origin-only 重载。
  - **研发中心隔离启动与工具枚举校验**：核心研发主机无需放宽正式生产权限，即可在**所有已授权项目根之外且位于同一文件系统卷的解析后规范临时目录**中初始化隔离控制/暂存沙箱，对同一源码执行 `bootstrap_file_service`、文件/导出服务加载、SDK 工具枚举（核对 14 / 18 / 27 档位注册）及 `private_root_overlap` 作用域拦截校验（该项验证覆盖隔离启动、枚举与作用域检查，不等同于生产端到端业务验收）。

---

## 5. 开发、回归测试与公开仓库红线

1. **全量本地验证**：
   ```sh
   # 1) 独立运维层单元测试与 RELEASES.json 一致性校验
   PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python3.12 -B -m unittest discover -s ops/tests -v
   PYTHONDONTWRITEBYTECODE=1 python3.12 -B ops/mcp_ops.py validate-releases

   # 2) 当前稳定运行包全量合成回归测试
   cd versions/0.6.5 && PYTHONDONTWRITEBYTECODE=1 python3.12 -B -m unittest discover -s tests -v
   ```
2. **日常故障定位顺序**：先看 `dashboard.html`（区分未授权 / 无样本 / 需重验 / 健康或同步异常 / 绿灯退化）-> 再用 `ops/mcp_ops.py inspect --profile ... --no-write` 检查活进程 PID、HTTP `401`、plist 漂移与 `lint` -> 必要时查看本机私有 `remote-audit.jsonl` 与 LaunchAgent `stderr.log`。隔离复现一律在 `/private/tmp` 克隆策略副本 + `/usr/sbin/taskpolicy -b`，绝不直接拿辅助进程打开在线服务正在锁定的 `serving-v2/scratch`。
3. **公开仓库隐私红线**：严禁向 Git 提交任何本机个人绝对路径、真实业务项目 ID/标题/会话正文、真实域名/隧道 ID、凭据/Token/私钥、`__pycache__` 或主机私有验收回执；所有公开测试一律仅使用合成数据。
4. **已登记的非阻断容量边界（`v0.6.5` 现状说明，不影响当前真实业务规模）**：
   - **上游单项目元数据上限（`versions/0.6.5/peters_mcp/history.py`）**：自 `v0.6.2` 起已通过惰性逐页续扫闭合原 `v0.6.0` 登记的 P2-1（256 行 / 512 KiB 跨源聚合空查询截断）及大项目 `resource_exhausted` 截断问题；上游单项目 Codex SQLite 元数据快照仍保留 `MAX_CANDIDATES = 2048` / `MAX_METADATA_BYTES = 8 MiB` 安全边界，超过 2,048 条时诚实返回 `narrow_query_required`（显式关键词检索不受影响）。
   - **P2-2 零命中统计提示截断（`versions/0.6.5/peters_mcp/agent_history.py`）**：当单项目历史超过 256 条且定向非空查询零命中时，`total_project_threads` / `browse_hint` 统计提示上限停留在 256（提示统计偏差，不影响实际线程发现）。
   - **目录型项目前向扫描上限（`versions/0.6.5/peters_mcp/workspaces.py`）**：沿袭既有 `MAX_CONTAINED_SCAN_DIRS = 4096`、`MAX_CONTAINED_REPOS = 128`、`MAX_CONTAINED_REPO_DEPTH = 32` 边界（超限目录仍可通过自底向上历史归属核查发现）。

---

## 6. 归档参考索引

- 历史版本演进与指纹总表：[versions/README.md](versions/README.md)
- 权威版本注册表：[RELEASES.json](RELEASES.json)
- 统一验收规范：[ACCEPTANCE_SPEC.md](ACCEPTANCE_SPEC.md)
- Gemini 接入与能力矩阵指南（正式 `v0.6.4` 27 工具共用入口验收与方案 A 边界）：[GEMINI_CLIENT.md](GEMINI_CLIENT.md)（配合 [`deployment/register_gemini_oauth_client.py`](deployment/register_gemini_oauth_client.py)）
- 正式发布 Tag：`v0.6.5`（当前稳定基线，`86c7e366108f801905992bddffd657eb59d556d3`）、`v0.6.4`（推荐安全回滚基线，`797edf4a0f6ae878c6791cc20b8339603286c80f`）、`v0.6.3`（历史稳定基线，`27d5e95afd3131a2f58c1079068f80f89d9d6fc6`）、`v0.6.2`（历史稳定基线，`92f78c90f703170f8ad34e746b4823e6f965282b`）、`v0.6.1`（历史稳定基线，`60a3972dd882e81b75b5cdf64da6ad40e0c7ab5c`）、`v0.6.0`（历史稳定基线，`43086ca2f27a369e274b9b0be38d893310a02a61`）、`v0.5.9`（历史稳定基线，`3edb236e4908ac5a5488d916f6b2e600dd4b163d`）、`v0.5.8`（历史稳定基线，`5b79fc93e47df8694773b078b51c7df7ffffb257`）、`v0.5.5`（初始稳定基线，`b20a5891e3b5047cd6fc261f28223004de84fee0`）
