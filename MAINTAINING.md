# Peters ChatGPT MCP Server — 长期维护与多机标准运维指南

本文面向任意一台正式主机上的本地维护 Agent、独立验收方（Codex）与操作者，提供统一、可重复执行的版本基线、多机升级同步、权限调整、看板刷新、验收对接与安全回滚规范。

> **长期产品原则与 Agent 底层指令**：[`AGENTS.md`](AGENTS.md)（研发集中于 Mac mini、部署分散于各使用端；使用端通过 GitHub Issue 反馈真实缺陷，不卷入核心研发与中间候选循环）
> **唯一机器可读版本指针**：[`RELEASES.json`](RELEASES.json)
> **统一真实验收规范**：[`ACCEPTANCE_SPEC.md`](ACCEPTANCE_SPEC.md)
> **Gemini 接入与能力矩阵指南**：[`GEMINI_CLIENT.md`](GEMINI_CLIENT.md)（已完成正式 `v0.6.4` 27 工具主机上的 Gemini Web 与 Gemini for Mac 核心读写、受控候选交付、`2026-07-28` 二进制门控及 ChatGPT 完整 27 工具共用入口验收；复用同一套 Cloudflare Managed OAuth 远程入口、精确单条 Google 回调 URI 与权限策略，按方案 A 锁定 Gemini 正式范围并保留二进制文件能力为未来可重评需求）
> **独立只读运维工具**：[`ops/mcp_ops.py`](ops/mcp_ops.py)（对运行包、LaunchAgent 与现网策略**严格只读**，不修改 `versions/` 冻结快照，不新增后台服务或公网端口）
> **零 Agent 通用生命周期 CLI**：[`tools/mcp_lifecycle.py`](tools/mcp_lifecycle.py)（面向任意 macOS 机器的一键首次安装 `install`、原子升级 `upgrade`、只读核验 `verify`、诊断 `doctor`、状态 `status`、不可变布局迁移 `migrate-layout` 与自动/手动安全回滚 `rollback` / `rollback-legacy`，共 8 个子命令，无需 AI Agent 编排）
> **消费端 >=100× 部署优化方案**：[`docs/DEPLOYMENT_OPTIMIZATION_PLAN.md`](docs/DEPLOYMENT_OPTIMIZATION_PLAN.md)

---

## 1. 当前正式稳定维护基线

以 [`RELEASES.json`](RELEASES.json) 为准，当前批准的正式推荐版本为 **`v0.7.0`**（升级分级 **`tier2_major`**，因新增 `read_files` / `git_inspect`、演进语义化 `core`/`save`/`full` 工具契约与重构 `find_files` 无状态导出发现）：

| 项 | 权威核定值 |
| --- | --- |
| 正式版本 / Tag / Release | **`v0.7.0`**（单 PR 发布流程：正式 Tag `v0.7.0` 触发 `.github/workflows/release-asset.yml` 自动构建并附带确定性候选归档 SHA-256 `084b95403e294ecd75b32112b29bd4bd4166e00136c44bc272f931f5a55bf9fd`；独立验收冻结提交 `af3db2e49e08903a8a4441247ea1bd8265de23cd`，`versions/0.7.0` 版本树 `d1c640c5934f0931577cad56c71a6ac2937676c7` 逐字节一致） |
| 正式源码目录 | `versions/0.7.0/`（冻结只读） |
| `source_content_fingerprint`（源码内容指纹） | `4c050102fa8ffb6a55ea9bb1a292906f0eeaf3d54f1bae1480169047c60dac82` |
| `candidate_fingerprint`（72 文件，正式生产运行包） | `d4e71005f141c3e8130dfe483c769dc0a614015d84f8eefc3d11b1fc0672d1da` |
| `rollback_fingerprint`（72 文件，生成检查包） | `e99d0a532f9f8604287bb5571e013fccc70632887fdf14443f5a3fec3c321e5a` |
| 推荐安全回滚版本 | `0.6.8`（`candidate_fingerprint = 1c793f4717f23a5aa84f83f412f11b7dc46f2e4adbbbb73e53ae095e15924108`；`0.6.6`、`0.6.7` 保留为 `frozen_rollback_supported`） |
| 依赖锁定文件 | `versions/0.7.0/requirements.lock`（Python 3.12 / macOS arm64，与 `v0.6.8` 逐字节一致，零新增第三方依赖） |
| 历史实验线（勿用于生产） | 根目录 `peters_mcp/` 仅为早期独立实验线，保留供查阅 |

> **冻结与分离原则**：
> 1. 绝不原地修改已发布的 `versions/0.5.5/`–`0.7.0/` 及其 `BUILD_SPEC.json`，确保所有历史指纹与 Tag 永久可复现。
> 2. 独立运维层（`ops/`、`RELEASES.json`、`ACCEPTANCE_SPEC.md`、`MAINTAINING.md`）不改动 MCP 业务运行包时，无需人为派生新运行版本号；自 `v0.6.6` 起采用单 PR 发布流程（`RELEASES.json` 中 `git_main_commit` 为可选字段，由 `l4_frozen_commit` 与正式 Tag 精确绑定获验版本树）。
> 3. **正式版本 ≠ 全机全项目已验收**：每台主机的实际部署指纹、生效权限及真实 ChatGPT 验收状态由本机运行态快照与独立验收账本分别追踪。

---

## 2. 本机首次接入（每台主机一次性建立本地 Profile）

每台正式主机在私有目录保存一份 `private/host-profile.local.json`（权限 `0600`，**永不提交到公开仓库**）。共享状态目录 `state_dir` 位于本机 iCloud Drive 下且**必须与所有已授权 MCP 项目根目录完全不重叠**：

```sh
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" init-profile \
  --output "$BASE/private/host-profile.local.json" \
  --host-id <mac-mini|macbook-pro> \
  --host-role <producer|consumer> \
  --display-name "<Mac mini|MacBook Pro>" \
  --chatgpt-plugin-name "<本机 ChatGPT 插件名>" \
  --repo-dir "$REPO" \
  --runtime-dir "$BASE/runtime/current" \
  --python-bin "$PY" \
  --origin-plist "$HOME/Library/LaunchAgents/<origin-label>.plist" \
  --origin-label "<origin-label>" \
  --tunnel-label "<tunnel-label>" \
  --origin-port <8766> \
  --state-dir "$HOME/Library/Mobile Documents/com~apple~CloudDocs/Peters-MCP-Ops-State" \
  --output-dir "$BASE/private/ops-view" \
  --rollback-dir "$BASE/private/<rollback-candidate-dir>"
```

> 说明：`--host-role` 缺省时按 fail-closed 默认为 `producer`；消费主机显式设置为 `consumer` 以启用 `ACCEPTANCE_SPEC v2` 分层金丝雀与 `consumer_verified` 状态。`--runtime-dir` 保留规范路径与软链本身（不会提前解引用 `$BASE/runtime/current`）。新机器首次安装可直接运行下方 `tools/mcp_lifecycle.py install` 一键完成全部初始化。

接入后执行一次只读同步探针与首次看板刷新：

```sh
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" probe-sync --profile "$BASE/private/host-profile.local.json"
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/ops/mcp_ops.py" refresh --profile "$BASE/private/host-profile.local.json"
```

输出产物位于本机私有目录 `$BASE/private/ops-view/`：
- `dashboard.html`：浏览器直开的离线双机权限与验收看板；
- `acceptance-targets.json`：供 Codex 与 Owner 直接对齐的待验清单。

---

## 3. 一键安装、标准升级与安全回滚（零 AI Agent 通用主路径）

任意用户或维护者在任意一台 macOS 机器上均可直接使用 **`tools/mcp_lifecycle.py`** 完成首次安装、日常升级、健康诊断与安全回滚，**无需依赖 AI Agent 执行多步手工命令**，且全程严格遵守只读 `ops/` 隔离边界、origin-only 重启（绝不触动 Cloudflare 隧道）与本地私有策略零改动红线。

### 3.1 新机器首次安装（`install`）

```sh
git clone https://github.com/guoxiaoshuai2023/Peters-ChatGPT-MCP-Server.git
cd Peters-ChatGPT-MCP-Server

# 交互引导安装，或非交互式一键初始化（支持 --no-launchd / --offline / --json）
PYTHONDONTWRITEBYTECODE=1 python3.12 -B tools/mcp_lifecycle.py install \
  --base-dir "/Users/<operator>/Peters-MCP" \
  --project "/Users/<operator>/path/to/my-project" \
  --host-role consumer
```

`install` 会先检测本机是否已初始化（已初始化主机在修改任何配置文件或软链前 fail-closed 拒绝重复覆盖），再自动完成：Python `>= 3.12` 检查、基于 `requirements.lock`（支持 `--wheel-dir` 离线包目录）在源码构建/Schema 探测前先创建隔离 `.venv`、在所有授权项目根目录之外初始化 `0700` 私有策略目录、部署不可变 `releases/<ver>-<fp12>/` 与 `runtime/current` 软链及独立 `runtime/work/`（`PETERS_MCP_WORK_DIR`）、生成 `0600` `host-profile.local.json` 与 `ProcessType=Background` `-B` LaunchAgent plist、执行无锁竞争 Split Layer B 自检（Probe B1 + Probe B2），并输出本地机械耗时与外部等待耗时的分项统计及 Cloudflare Tunnel / ChatGPT / Gemini 接入指引。

### 3.2 单命令幂等原子升级（`upgrade`，自动分层与失败自动回滚）

```sh
# 先只读预演升级级别（Tier 0/1/2）与影响域
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/tools/mcp_lifecycle.py" upgrade \
  --profile "$BASE/private/host-profile.local.json" --dry-run

# 单命令执行预检、拉包验签、原子切流、origin-only 重启、Layer B 自检与只读 ops 刷新
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/tools/mcp_lifecycle.py" upgrade \
  --profile "$BASE/private/host-profile.local.json" --yes
```

- **双通道零新增设施拉包与完整元信息鉴权**：标准模式下先将干净的 `main` 精确同步至 `origin/main`（要求同步后 `HEAD == origin/main`，否则 fail-closed 拒绝并提示 `--skip-git-sync`）；优先从 GitHub Release 以有界分块流式读取预构建的确定性 `candidate.tar.gz`（并在解压前限制总字节与条目数），网络/代理不可达或传入 `--offline` 时自动无缝回退至本机源码构建；无论哪种来源均执行 `manifest.json` 载荷与 v2 域/Schema 摘要实盘验真。
- **自动分层与跨多跳基线最小验收**：
  - 有效升级级别始终相对最近一次独立 `passed_real` 基线结转（后续 Tier 0 不会清除既有未履约的 Tier 1/2 金丝雀义务）；
  - **Tier 0（隔离内部修补）**：依赖/Schema/核心发现与安全边界均未变，仅当 Layer B（含公网 MCP `401` 与 OAuth 发现双项通过；若传 `--skip-external-https` 则不宣称自动核验）全部通过后，消费主机进入 `consumer_verified`（`0` 条阻塞 Web 验收）；
  - **Tier 1（核心逻辑变更）**：Layer B 自动核验后仅输出 **1 条 `release_canary`** 代表性待验目标；
  - **Tier 2（`requirements.lock` / `tool_schema_digests` / `core_auth` / `export_protocol_digest` / plist 变更）**：自动预建隔离 `.venv-<req_sha12>`（复用同一 Python 3.12 framework 以保持 macOS TCC 权限），以 origin-only `bootout`+`bootstrap` 重载，并持久化回滚单元（含代码包 + `.venv` 解释器 + plist 启动参数）以支持一键整体回滚。
- **全事务自动与手动回滚保护**：`upgrade` 在第一次磁盘写操作前建立事务回滚保护，任何写失败、旧 PID 排空、HTTP `401`、活进程 `lsof` 绑定、隧道 PID 不变性、`host_security_boundary_digest` 不变性、公网 HTTPS `401`/OAuth 或 Split Layer B 失败均立即整体恢复至上一已知健康状态（含 `previous` 指针、解释器、plist、profile 与 origin 服务，在 `ThrottleInterval` 窗口内自动使用 origin-only `bootout`+`bootstrap`），记录 `0600` 回滚回执、清理陈旧 `.local-host-probe.json`、刷新降级看板并返回非零退出码；手动 `rollback` 同样整体恢复代码包 + 解释器/venv + plist 并完成 `--check` 与 origin 复验。
- **既有主机过渡布局迁移（`v0.6.5 → v0.6.6 → v0.6.7+`）**：
  - 既有主机从 `v0.6.5` 升至 `v0.6.6` 时保持原可写 `runtime/` 布局（100% 兼容冻结 `v0.6.5` 回滚）；
  - `v0.6.6` 稳定运行后，一次性执行 `tools/mcp_lifecycle.py migrate-layout --profile ...`（先以 `O_NOFOLLOW`/`lstat` 校验原始 `work_dir` 与全部祖先非软链、同属主后通过描述符 `os.fchmod(fd, 0o700)` 收紧权限，且全过程具备失败自动回滚）启用 `releases/<ver>-<fp12>/`（`0500`/`0400`）+ `runtime/current` & `runtime/previous` 原子软链与 `PETERS_MCP_WORK_DIR=$BASE/runtime/work`，此后所有 `v0.6.7+` 升级与回滚均享受 `<1 ms` 原子软链切换（如需紧急跨界回退至 `<= v0.6.5`，可使用 `tools/mcp_lifecycle.py rollback-legacy`）。

### 3.3 状态查看、只读核验、全面体检与手动安全回滚

```sh
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/tools/mcp_lifecycle.py" status --profile "$BASE/private/host-profile.local.json"
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/tools/mcp_lifecycle.py" verify --profile "$BASE/private/host-profile.local.json"
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/tools/mcp_lifecycle.py" doctor --profile "$BASE/private/host-profile.local.json"
PYTHONDONTWRITEBYTECODE=1 "$PY" -B "$REPO/tools/mcp_lifecycle.py" rollback --profile "$BASE/private/host-profile.local.json" --yes
```

---

## 3B. 传统手工多步 SOP（`<= v0.6.5` 兼容与离线排障参考）

> 日常请优先使用上方第 3 节单命令 `tools/mcp_lifecycle.py`。以下传统手工分步流程保留供 `<= v0.6.5` 主机或底层排障对照：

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
- **分机工具面差异（语义化 `core` / `save` / `full` 档位：`v0.7.0+` 为 16 / 20 / 29 工具；历史 `v0.6.4`–`v0.6.8` 为 14 / 18 / 27 工具）与研发隔离枚举校验**：
  - 同一正式版本（同一 `candidate_fingerprint`）包含完整工具模块；各主机实际注册的工具数由本机私有部署配置显式决定——在 `v0.7.0+` 中，默认最小权限基线（`core`：`--file-inspection-only` 且 `original-exports` 关闭）注册 **16 个核心工具**（较 `v0.6.8` 的 14 工具新增只读 `read_files` 与 `git_inspect`），启用 `native_file_save` 后为 **`save` 档 20 个工具**（+4），进一步挂载 `original-exports` 后为 **`full` 档 29 个工具**（+9；历史 `v0.6.4–v0.6.8` 对应 `14 / 18 / 27`。注：即便 `chunked-exports` 处于关闭态，挂载原件导出时仍会列出全部 `full` 工具定义，因此需将**工具定义注册**、**具体配置启用（含分片就绪）**与**端到端客户端实测可用**三者严格区分）。
  - **路径隔离硬约束（`validate_infrastructure_scope`）与 `sources` 精确来源固定**：启用 `native_file_save` 或原件导出/分片时，`control_directory` 与全部 `spool_roots` **不得与任何已授权项目根目录、有效 worktree 或历史目录存在包含/重叠关系**（否则触发 `private_root_overlap` 拒启且不创建目录），且应位于与授权项目相同的本地卷以支持原子只新建硬链接（例如将私有 `config`、`control`、`spool` 统一置于本机 `~/Library/Application Support/<service-private>/`，权限 `0700`/`0600`）。启用 `save_generated_file` 时，`original-files.local.json` 的 `sources` 仅配置经真实证据核验的精确 HTTPS 域名（严禁通配符）；若主机运行的代理/TUN 将外部域名解析为 `198.18.0.0/15` Fake-IP（`file_source.py` 会按设计以 `source_nonpublic` 拒绝非公网地址），可在不放宽安全检查的前提下，利用 `file_config.py` 原生支持的公网 IP 固定映射（`"<exact-host>": ["<verified-public-ipv4>", ...]`）并逐一核验直连 TLS 证书后执行 origin-only 重载。
  - **研发中心隔离启动与工具枚举校验**：核心研发主机无需放宽正式生产权限，即可在**所有已授权项目根之外且位于同一文件系统卷的解析后规范临时目录**中初始化隔离控制/暂存沙箱，对同一源码执行 `bootstrap_file_service`、文件/导出服务加载、SDK 工具枚举（核对语义化 `core`/`save`/`full` 即 `16 / 20 / 29` 档位或历史 `14 / 18 / 27` 档位注册）及 `private_root_overlap` 作用域拦截校验（该项验证覆盖隔离启动、枚举与作用域检查，不等同于生产端到端业务验收）。

---

## 5. 开发、回归测试与公开仓库红线

1. **全量本地验证**：
   ```sh
   # 1) 独立运维层与通用生命周期 CLI 单元测试 + RELEASES.json 一致性校验
   PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python3.12 -B -m unittest discover -s ops/tests -v
   PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python3.12 -B -m unittest discover -s tools/tests -v
   PYTHONDONTWRITEBYTECODE=1 python3.12 -B ops/mcp_ops.py validate-releases

   # 2) 当前稳定运行包全量合成回归测试（注意：5 个 bare-metal 微时序/RSS 模块应在普通前台父进程下运行，
   #    其中 test_v055_background_qos_and_timeout_recovery 内部自行以 taskpolicy -b 启动后台子进程）
   cd versions/0.7.0 && PYTHONDONTWRITEBYTECODE=1 python3.12 -B -m unittest discover -s tests -v
   ```
2. **日常故障定位顺序**：先看 `dashboard.html`（区分未授权 / 无样本 / 需重验 / 健康或同步异常 / 绿灯退化）-> 再用 `ops/mcp_ops.py inspect --profile ... --no-write` 检查活进程 PID、HTTP `401`、plist 漂移与 `lint` -> 必要时查看本机私有 `remote-audit.jsonl` 与 LaunchAgent `stderr.log`。隔离复现一律在 `/private/tmp` 克隆策略副本 + `/usr/sbin/taskpolicy -b`，绝不直接拿辅助进程打开在线服务正在锁定的 `serving-v2/scratch`。
3. **公开仓库隐私红线**：严禁向 Git 提交任何本机个人绝对路径、真实业务项目 ID/标题/会话正文、真实域名/隧道 ID、凭据/Token/私钥、`__pycache__` 或主机私有验收回执；所有公开测试一律仅使用合成数据。
4. **已登记的非阻断容量与行为边界（`v0.7.0` 现状说明）**：
   - **无状态分页与超大平铺目录重复枚举（`versions/0.7.0/peters_mcp/catalog.py`、`file_discovery.py`）**：`list_files`、`search` 与 `find_files` 统一采用无状态 Order-2 HMAC 游标以杜绝无界内存占用与陈旧授权风险；因此当单个平铺目录下包含数千上万直接子项并执行多页翻页时，每一页需重新枚举并跳过前缀条目，且冷进程首次发现/读取仍受实际磁盘与 Git 拓扑扫描延迟约束（仅对热态同覆盖路径或批量取证具显著收益，不宣称普遍 100× 提速）。
   - **上游单项目元数据上限（`versions/0.7.0/peters_mcp/history.py`）**：自 `v0.6.2` 起已通过惰性逐页续扫闭合原 `v0.6.0` 登记的 P2-1（256 行 / 512 KiB 跨源聚合空查询截断）及大项目 `resource_exhausted` 截断问题；上游单项目 Codex SQLite 元数据快照仍保留 `MAX_CANDIDATES = 2048` / `MAX_METADATA_BYTES = 8 MiB` 安全边界，超过 2,048 条时诚实返回 `narrow_query_required`（显式关键词检索不受影响）。
   - **P2-2 零命中统计提示截断（`versions/0.7.0/peters_mcp/agent_history.py`）**：当单项目历史超过 256 条且定向非空查询零命中时，`total_project_threads` / `browse_hint` 统计提示上限停留在 256（提示统计偏差，不影响实际线程发现）。
   - **目录型项目前向扫描上限（`versions/0.7.0/peters_mcp/workspaces.py`）**：沿袭既有 `MAX_CONTAINED_SCAN_DIRS = 4096`、`MAX_CONTAINED_REPOS = 128`、`MAX_CONTAINED_REPO_DEPTH = 32` 边界（超限目录仍可通过自底向上历史归属核查发现）。

---

## 6. 归档参考索引

- 历史版本演进与指纹总表：[versions/README.md](versions/README.md)
- 权威版本注册表：[RELEASES.json](RELEASES.json)
- 统一验收规范（`ACCEPTANCE_SPEC v2`）：[ACCEPTANCE_SPEC.md](ACCEPTANCE_SPEC.md)
- 消费端部署与 >=100× 生命周期优化方案：[docs/DEPLOYMENT_OPTIMIZATION_PLAN.md](docs/DEPLOYMENT_OPTIMIZATION_PLAN.md)
- 零 Agent 通用安装与升级 CLI：[tools/mcp_lifecycle.py](tools/mcp_lifecycle.py)
- Gemini 接入与能力矩阵指南（正式 `v0.6.4` 27 工具共用入口验收与方案 A 边界）：[GEMINI_CLIENT.md](GEMINI_CLIENT.md)（配合 [`deployment/register_gemini_oauth_client.py`](deployment/register_gemini_oauth_client.py)）
- 正式发布 Tag：`v0.7.0`（当前稳定基线，单 PR 发布，`tier2_major`，`l4_frozen_commit` `af3db2e49e08903a8a4441247ea1bd8265de23cd`）、`v0.6.8`（推荐安全回滚基线，`1a0dbe9f727b3e7ec62f132731f08f5108e1259b`）、`v0.6.7`（历史稳定基线，`f298d41c8cc9e7f8f196df37f32643f6be036662`）、`v0.6.6`（历史稳定基线，`444ff8e672213a6a39a4f52deca04521f714deb7`）、`v0.6.5`（历史稳定基线，`86c7e366108f801905992bddffd657eb59d556d3`）、`v0.6.4`（历史稳定基线，`797edf4a0f6ae878c6791cc20b8339603286c80f`）、`v0.6.3`（历史稳定基线，`27d5e95afd3131a2f58c1079068f80f89d9d6fc6`）、`v0.6.2`（历史稳定基线，`92f78c90f703170f8ad34e746b4823e6f965282b`）、`v0.6.1`（历史稳定基线，`60a3972dd882e81b75b5cdf64da6ad40e0c7ab5c`）、`v0.6.0`（历史稳定基线，`43086ca2f27a369e274b9b0be38d893310a02a61`）、`v0.5.9`（历史稳定基线，`3edb236e4908ac5a5488d916f6b2e600dd4b163d`）、`v0.5.8`（历史稳定基线，`5b79fc93e47df8694773b078b51c7df7ffffb257`）、`v0.5.5`（初始稳定基线，`b20a5891e3b5047cd6fc261f28223004de84fee0`）
