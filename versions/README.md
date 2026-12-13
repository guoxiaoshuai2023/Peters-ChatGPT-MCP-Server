# 独立发布源码快照

**当前正式稳定基线：[`v0.7.1`](0.7.1/RELEASE_NOTES.md)**（单 PR 发布流程：`tier2_major`，正式 Tag `v0.7.1`，独立验收冻结提交 `774821ec060173b5a2dda2a2f35dc9495ae13356`；权威版本指针见 [RELEASES.json](../RELEASES.json)，维护入口见 [MAINTAINING.md](../MAINTAINING.md)）

**当前正式版本快照：[`0.7.1`](0.7.1/RELEASE_NOTES.md)**（从冻结的 `0.7.0` 派生，按 **`tier2_major`** 根治 [Issue #46](https://github.com/guoxiaoshuai2023/Peters-ChatGPT-MCP-Server/issues/46) 远程 HTTP 无状态 `GET /mcp` 无限 SSE 流与空闲 keep-alive 连接占满 Uvicorn `limit_concurrency=16`（HTTP `503`）缺陷，并补齐 Probe B2 远程传输契约核验与分层可用性诊断，完整保留 `v0.7.0` 全部 11 项能力/安全域摘要、语义化 `core`/`save`/`full`（16/20/29）工具 Schema、`ProcessType: Background` 与零新增第三方依赖，源码保持冻结不变）：
- **无状态 POST-Only 传输与即时连接回收（`http_transport.py`、`cloudflare.py`、`__main__.py`）**：新增全惰性导入叶模块 `http_transport.py`：`StatelessPostOnlyMiddleware` 在 `AccessMiddleware`（`401`）与 DNS 重绑定校验（`421`/`403`）之后对 `/mcp` 与 `/mcp/` 全协议版本非 `POST` 请求返回 `405 Method Not Allowed` + `Allow: POST` + `Cache-Control: no-store`，阻断 `mcp==2.2.0` 旧无状态路径打开无限 `: ping` SSE 流；`ConnectionLifecycleMiddleware` 为每条回环响应附带 hop-by-hop `Connection: close`（即时释放 Uvicorn 并发槽位，消除空闲 keep-alive 占槽）并对入站请求体施加 `15.0s` 边界（返回 `408` 且兼容 `BaseExceptionGroup` 包装，不影响长工具调用）；统一 `cloudflare.py` 与 `__main__.py` 配置 `limit_concurrency=16`、`timeout_keep_alive=5`、`timeout_graceful_shutdown=5`。
- **Probe B2 远程契约核验与分层可用性诊断（`tools/mcp_lifecycle.py`、`ops/inspect_host.py`、`ops/releases.py`）**：将 `peters_mcp/http_transport.py` 纳入 `TIER2_UNMAPPED_ENTRYPOINTS`；升级 `Probe B2` 进程内零网络 ASGI 契约核验（验证未认证 `401`、无状态 `GET`/`DELETE -> 405 + Allow: POST + Connection: close`、以及已认证 `initialize`/`tools/list`/只读 `tools/call` `list_projects` 与 `read_file` 严格 JSON-RPC 语义，拒绝 HTTP `200` 携 RPC `error` 或 `isError` 假通过）；将高活跃连接压力与瞬时 `503` 恢复（`transient_busy`）从持续 `503` 饱和故障（`persistent_saturated`）分离，并在 `health.availability` 中严格分层 `current_live` 与历史 `last_probe_attestation`。
- **正式验收与发布状态**：已完成 `versions/0.7.1` 全量测试（77 并行模块 + 10 串行 QoS/裸机模块共 137 用例，含新增 9 项 `test_v071_remote_transport_lifecycle`）、`ops/tests`（51/51）、`tools/tests`（47/47）、16 版本 `RELEASES.json` 一致性校验（`0.5.5`–`0.7.1`）、双次确定性 tarball 复构校验（`457,462 B`，SHA-256 `3447601e829c5747f288c8a99a9590d5db5b118c678cb49c2a2fc05d40533c7c`）、可复用 Normal + Background QoS 压测 [`tools/benchmark_transport_soak.py`](../tools/benchmark_transport_soak.py) 及 Mini Codex 原责任线程独立工程验收 **PASS**（`774821ec060173b5a2dda2a2f35dc9495ae13356`，版本树 `4cfe1daf93e0e8b690d92569bb7d593e575f2a43`，含 841 秒后台耐久 1,455 次 HTTP / 423 次工具调用 0 错误 0 次 503 与 R1 三项诊断复验闭合），按单 PR `tier2_major` 发布流程正式确立为当前稳定基线（推荐安全回滚版本 `v0.7.0`）。[构建清单](0.7.1/BUILD_SPEC.json)

| `v0.7.1` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `f9dae843fbca3247804305bf692fa633614c7cc6cf51c60985cee53989e5982c` |
| `candidate_fingerprint`（73 文件，正式生产运行包） | `8299d52689e1506f44f5a18e148b2c7bd084930e238b5334e4665666a563e728` |
| `rollback_fingerprint`（73 文件，生成检查包） | `01b985c16840aa15bab4fa8b97ab467050b49674d45987a6817a095bf6e6d8da` |
| `code_fingerprint` | `6cd23db31ebc46cb4790918d9afe7de9518ac2362878f4beddb02a218cc4c129` |
| `requirements_sha256` | `211a7842c586149c1545c3669138bd1f84b570ef98802e384ac11290723fceae` |
| `server_wiring_digest` | `2f03f65824f022631048d57959e61a9a78556b6a97d69591f9f7ed5af85da3d1` |
| `history_core_digest` | `3d50579dff2eb9d99495dd976cc2a5260580ee04d91b1920bcf25c1f6970305e` |
| `export_protocol_digest` | `72a2a61fa1f64a3923313933f62f075c9d22f1f767446edb0325956027125876` |
| `peters-mcp-v0.7.1-candidate.tar.gz`（`457,462 B`） | `3447601e829c5747f288c8a99a9590d5db5b118c678cb49c2a2fc05d40533c7c` |

**冻结推荐回滚快照：[`0.7.0`](0.7.0/RELEASE_NOTES.md)**（从冻结的 `0.6.8` 派生，按 **`tier2_major`** 交付通用文本证据读取与统一安全边界加固、无损发现/搜索性能重构、以及 `list_files(view="map")` / `read_files` / `git_inspect` 端到端 AI 取证增强与语义化 `core`/`save`/`full`（16 / 20 / 29 工具）能力契约，现作为 `v0.7.1` 推荐安全回滚基线，源码保持冻结不变）：
- **通用文本/源码读取与统一安全防护（`file_security.py`、`catalog.py`、`file_discovery.py`、`file_targets.py`）**：将敏感路径、文件名、NFKC 归一化、`.envrc`/`.direnv`/`*.env`（保留安全模板）、密钥/云凭据/Agent 认证库 sidecar 及结构化 Chrome/Chromium/Firefox 浏览器配置目录防护收口至共享叶模块 `file_security.py`；以三层混合文本/二进制识别与 5 阶段确定性编码管线（不默认猜测 GB18030，缺失可靠依据时诚实返回 `unsupported_encoding`，支持显式编码与明确标记 `lossy=true`/`exact_source=false` 的 `utf-8-replace`）替代僵硬后缀白名单，解锁 `.mjs`/`.cjs`/`.liquid`/`.svg`/`.prisma`/`.graphql` 及无扩展脚本；`read_file` 升级为双层流式（`<=8 MiB` 全量 SHA-256 + `lines`/`head`/`tail`/`bytes`/`outline`；`8–512 MiB` 有界 `O(256 KiB)` `pread` 窗口读取 + 字节 0 嗅探 + `head_8k`+`tail_8k` TOCTOU）。
- **无损发现、检索与并发边界重构（`workspaces.py`、`catalog.py`、`file_discovery.py`、`file_export.py`、`file_export_tools.py`）**：新增单项目无损 `ScopedTopologyReceipt`（`discover_for_project`）、统一 `O_NOFOLLOW` `dir_fd` Order-2 遍历器（惰性 `stat`、默认剪枝虚拟环境/依赖缓存并保留直读与 `include_caches=true`）、Unicode 无损 C 速字节预筛搜索（`literal`/`word`/`any_literal` + `path_glob`/`extensions`/`context_lines`/`output_mode`）及无状态 Order-2 HMAC `find_files` 分页（有界 per-actor 撤权墓碑，导出只读并发 `4/actor, 8 global`）；明确披露无状态分页在大平铺目录翻页时会重枚举目录项、首次冷启动仍受实际磁盘/Git 扫描耗时约束。
- **端到端 AI 取证工具与语义化能力契约（`catalog.py`、`git_inspect.py`、`server.py`、`tools/build_file_release.py`）**：增强 `list_files(view="map")` BFS 客观结构图与递归 `entries` 分页；新增核心工具 **`read_files`**（1–20 批量切片/大纲，`16 MiB` 实测 `pread` 字节预算，`atomic_snapshot=false`）与 **`git_inspect`**（严格只读当前检出 `HEAD` `overview`/`status`/`log`/`diff`，安全配置预检、流式管道上限、零任意历史对象访问）；将 `tool_schema_digests` 演进为 `{"core","save","full"}`（16 / 20 / 29 工具）并保持 `ops/` 与 `tools/mcp_lifecycle.py` 100% 向后兼容旧版 `{"14","18","27"}` 清单。
- **正式验收与发布状态**：已完成 `versions/0.7.0` 全量单元测试（80 并行模块 + 6 串行 bare-metal/QoS 模块）、`ops/tests`（50/50）、`tools/tests`（46/46）、15 版本 `RELEASES.json` 一致性校验（`0.5.5`–`0.7.0`）、双次确定性 tarball 逐字节复构校验（`452,913 B`，SHA-256 `084b95403e294ecd75b32112b29bd4bd4166e00136c44bc272f931f5a55bf9fd`）、可复用基准工具 [`tools/benchmark_project_evidence.py`](../tools/benchmark_project_evidence.py) 及 Mini Codex 原责任线程独立工程验收 **PASS**（`af3db2e49e08903a8a4441247ea1bd8265de23cd`，版本树 `d1c640c5934f0931577cad56c71a6ac2937676c7`），按单 PR `tier2_major` 发布流程正式确立为当前稳定基线（推荐安全回滚版本 `v0.6.8`）。[构建清单](0.7.0/BUILD_SPEC.json)

| `v0.7.0` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `4c050102fa8ffb6a55ea9bb1a292906f0eeaf3d54f1bae1480169047c60dac82` |
| `candidate_fingerprint`（72 文件，正式生产运行包） | `d4e71005f141c3e8130dfe483c769dc0a614015d84f8eefc3d11b1fc0672d1da` |
| `rollback_fingerprint`（72 文件，生成检查包） | `e99d0a532f9f8604287bb5571e013fccc70632887fdf14443f5a3fec3c321e5a` |
| `code_fingerprint` | `c84ddef76c446223d8c0fa748481fdd783559bff939f15a96f6d98ebeeea7824` |
| `requirements_sha256` | `211a7842c586149c1545c3669138bd1f84b570ef98802e384ac11290723fceae` |
| `server_wiring_digest` | `2f03f65824f022631048d57959e61a9a78556b6a97d69591f9f7ed5af85da3d1` |
| `history_core_digest` | `3d50579dff2eb9d99495dd976cc2a5260580ee04d91b1920bcf25c1f6970305e` |
| `export_protocol_digest` | `72a2a61fa1f64a3923313933f62f075c9d22f1f767446edb0325956027125876` |
| `peters-mcp-v0.7.0-candidate.tar.gz`（`452,913 B`） | `084b95403e294ecd75b32112b29bd4bd4166e00136c44bc272f931f5a55bf9fd` |

**冻结历史版本快照：[`0.6.8`](0.6.8/RELEASE_NOTES.md)**（从冻结的 `0.6.7` 派生，闭合 [Issue #43](https://github.com/guoxiaoshuai2023/Peters-ChatGPT-MCP-Server/issues/43) 逐候选全局 Git 戳重校验退化、`[include]` 子进程放大及多样活目录无让出 `step_timeout` 缺陷，并补齐长期 MBP 规模性能与活跃运行包 `Probe B1` 回归门禁，完整保留 Issue #33/#38/#39/PR #42 及 `v0.6.6` 8/11 非历史能力域隔离与工具 Schema 契约，源码保持冻结不变）：
- **请求代次绑定与否定专用快速外仓过滤（`git_continuity.py`）**：以单调 `_request_gen`/`_loaded_gen`/`_pending_revalidation` 将全项目工作树戳与 `[include]` 元数据复核严格收敛至请求边界与最终交付复验边界（`4,840` 次连续性匹配下全局复核由 `4,852` 降至 `2`，`posix.stat` 降至 ~`4.3k`），保持中途取消不封印与交付前实时突变 fail-closed；新增反向 `_cdir_to_projects` 索引、按 `common_dir` 聚合去重的 `store_repos`、有界请求级 `cwd` 缓存与 `lru_cache` URL 归一化；纯 Python 父目录查找仅用于明确外仓的快速否定筛选（要求 `HEAD`/`objects`/`refs`|`reftable` 三元组、同挂载点、非软链），对任何潜在授权命中一律回退真实 `git rev-parse --path-format=absolute --git-common-dir`。
- **协作式逐 `associate()` 让出（`history.py`）**：移除 `_metadata_iter` 预扫中无 `yield` 的同步 `associate()`，改为纯词法前缀预判与周期性 `yield`；在 `filter_eligible`、`_find_codex_threads_iter` 及多 `cwd` `_warm_git_continuity_iter` 中每次未缓存 `associate()` 后立即让出执行权（单步至多 `1` 次新归属判断，144 活子目录后台最长单步 `0.445s < 3.0s`），同时保持单 `cwd` `revalidate_result_iter` 既有产出序列与真实授权边界。
- **正式验收与发布状态**：已完成 `versions/0.6.8` 完整单元测试（73 并行模块 + 135 串行 QoS/裸机测试，含新增 `test_v068_git_continuity_performance` 6/6）、`ops/tests`（49/49）、`tools/tests`（45/45，含活跃运行包 MBP 规模默认预算 `Probe B1` 与 `v0.6.5 -> v0.6.8` `cmd_upgrade` 事务测试）、14 版本 `RELEASES.json` 一致性校验（`0.5.5`–`0.6.8`）、双次确定性 tarball 复构校验（SHA-256 `90e01a32c974ff72fe09db8ffe61bcc83b2f4ca8286a3be8de8ce7114513e1b6`）及 Mini Codex 独立工程验收 **PASS**（`1a0dbe9f727b3e7ec62f132731f08f5108e1259b`），按单 PR 发布流程正式确立为当前稳定维护基线（推荐安全回滚版本 `v0.6.6`；`v0.6.7` 保留为冻结支持回滚版本）。[构建清单](0.6.8/BUILD_SPEC.json)

| `v0.6.8` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `a5a5a2e90349ee701011e7b18522030d56b8c480a7ef0d0b1187938b17ba4238` |
| `candidate_fingerprint`（70 文件，正式生产运行包） | `1c793f4717f23a5aa84f83f412f11b7dc46f2e4adbbbb73e53ae095e15924108` |
| `rollback_fingerprint`（70 文件，生成检查包） | `5cde9e62490f01d6468ca66edb4ac4a48d669a7f0c28761ff01085c2a2670728` |
| `code_fingerprint` | `6033d557e1342c274d285fc3fdb16622f258bebcac27b56fd935f8fb2dd7fe00` |
| `requirements_sha256` | `211a7842c586149c1545c3669138bd1f84b570ef98802e384ac11290723fceae` |
| `server_wiring_digest` | `644a0d26a9a371502b50f57ff9b8a7896dbe38702aa811d0ba44192ac6adc553` |
| `history_core_digest` | `9982f323dd1bb436b4fc592ebff972c77f4cee009cf65ef1f9d2ebe8d7cb22e8` |
| `export_protocol_digest` | `c2d43d9098f9aa4d24bbfb37b65e7b044056795bef06152e1dcfcf8f3ec87e0d` |

**冻结历史版本快照：[`0.6.7`](0.6.7/RELEASE_NOTES.md)**（从冻结的 `0.6.6` 派生，闭合 [Issue #39](https://github.com/guoxiaoshuai2023/Peters-ChatGPT-MCP-Server/issues/39) 局部克隆/浅克隆引发的 Git promisor lazy-fetch 阻塞、无界串行回退风暴与 `processing -> restart_required` 循环，并配合已合入 `main` 的 [Issue #38](https://github.com/guoxiaoshuai2023/Peters-ChatGPT-MCP-Server/issues/38) / PR #40 Probe B1 架构与 QoS 预算修复，完整保留全部授权、撤权、`exclude`、`v0.6.6` 8/11 非历史能力域隔离及工具 Schema 契约，源码保持冻结不变）：
- **严格纯本地、协作式、三值语义 Git 连续性（`git_continuity.py`）**：全部子进程强制 `--no-pager --no-lazy-fetch --no-optional-locks` 与非交互无全局配置环境；以 `selectors` 非阻塞轮询（`0.15s` 心跳、`1.8s` 硬上限、块大小 64）和零串行回退替换同步阻塞调用；以三值语义（`True`/`False`/`None`）防故障误归属；新增纯 Python 有界句柄读取（4 KiB 指针 / 1 MiB 配置）、结构化 `git-config` 词法分析、严格网络远程 URL 规范化（`local`/`file://`/helper/畸形远程 fail-closed，按需逐工作树盘点 `worktreeConfig`/`[include]`/`[includeIf]`）、符号链接解析目标戳与 `pre_stamp == post_stamp` 扫描一致性锁，彻底根治 promisor 网络拉取与并发/缓存陈旧缺陷。
- **传统与统一 Codex 历史协作式发现、冷读预热与诚实覆盖率传播（`history.py`、`agent_history.py`）**：将 `_find_codex_threads_iter` 改为协作式 `yield from _metadata_iter`，在冷读 `_legacy_record`/`_read_codex_thread_iter`/分叉祖先校验前预热 Git 连续性，跳过已拒/排除/现存/词法命中行的无谓预取，并将 `continuity_evidence_unavailable` 如实传播为 `coverage_unverified`（`coverage_complete=False`）；服务端通告版本升至 `0.6.7`，8/11 非历史能力域、`server_wiring_digest`、`export_protocol_digest`、`requirements_sha256` 与三档 `tool_schema_digests`（`14`/`18`/`27`）与 `v0.6.6` 逐字节一致。
- **正式验收与发布状态**：已完成 `versions/0.6.7` 完整单元测试（含 8 项 Issue #39 专项 + 15 项消费端生命周期 + 17 项 `v0.6.2` 耐久分页 + 31 项 `v0.6.0`/`v0.6.5` 回归，共 71/71 通过）、`tools/tests` Issue #38 专项（PR #40 已合入 `0c95ff6`，CI Run `#94` 12/12 绿灯）、13 版本 `RELEASES.json` 一致性校验（`0.5.5`–`0.6.7`）、双次确定性 tarball 逐字节复构校验（`393,827 B`，SHA-256 `207b3d1e5f66cc8ad463f87948eff15c101b72740a8a2ab87daf54f4e32994ad`）及 Mini Codex R1–R12 独立工程与安全验收 **PASS**（`f298d41c8cc9e7f8f196df37f32643f6be036662`，0 P0 / 0 P1 / 0 P2 遗留），按单 PR 发布流程正式确立为当前稳定维护基线（推荐安全回滚版本 `v0.6.6`）。[构建清单](0.6.7/BUILD_SPEC.json)

| `v0.6.7` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `e32465fdeae5c4162287639cf7a5fbd25990be53b94945b5d388d676584b1a80` |
| `candidate_fingerprint`（70 文件，正式生产运行包） | `1ba26ea2c20529dd67d994ab333f078f0c76a5824d52bfe44ba5adbfbf5b110c` |
| `rollback_fingerprint`（70 文件，生成检查包） | `31590eb1dfb230ac51983c0cd976a1c123846d1987311962c248574a6e8f5b2e` |
| `code_fingerprint` | `ce398666385de4857de44eadde102f3e0b150641f61fff63495111545b8b92a6` |
| `requirements_sha256` | `211a7842c586149c1545c3669138bd1f84b570ef98802e384ac11290723fceae` |
| `server_wiring_digest` | `644a0d26a9a371502b50f57ff9b8a7896dbe38702aa811d0ba44192ac6adc553` |
| `history_core_digest` | `fd06c2b74155f69e5bef6b3f5932b1311efa35230c7fcb2b53dd3db186f8241c` |
| `export_protocol_digest` | `c2d43d9098f9aa4d24bbfb37b65e7b044056795bef06152e1dcfcf8f3ec87e0d` |

**冻结推荐回滚快照：[`0.6.6`](0.6.6/RELEASE_NOTES.md)**（从冻结的 `0.6.5` 派生，引入核心包 AST 解耦、外部 `PETERS_MCP_WORK_DIR` 不可变发布布局支持、`manifest.json` v2 密码学域/Schema 摘要与确定性 tarball 打包，配合零 Agent 通用生命周期 CLI [`tools/mcp_lifecycle.py`](../tools/mcp_lifecycle.py)、只读 [`ops/`](../ops/mcp_ops.py) `ACCEPTANCE_SPEC v2` 分级金丝雀与单 PR Tag 资产发布，现作为 `v0.6.7` 推荐安全回滚基线，源码保持冻结不变）：
- **AST 验证外科手术式包解耦与按需延迟导入（`_canonical.py`、`_version.py`、`history_redaction.py`、`cloudflare_auth.py`、`server.py`、`project_guard.py` 等）**：抽离零依赖公共叶子 `_canonical.py`、`VERSION = "0.6.6"` 独立模块 `_version.py`、纯公开正文脱敏模块 `history_redaction.py` 及 `cloudflare_auth.py`，消除全部跨能力传递导入污染（`core_auth` 收敛为 3 个叶子模块，五类文件能力 AST 闭包零历史/无关候选依赖），并在 `cloudflare.py`/`cloudflare_auth.py`/`project_guard.py` 延迟导入重型 ASGI/MCP 依赖以降低 `--check` 预检耗时。
- **外部化 `PETERS_MCP_WORK_DIR` 不可变目录隔离（`cloudflare.py`）**：支持经严格校验的 `PETERS_MCP_WORK_DIR`（要求规范非软链、本用户属主 `0700` 目录且严格位于全部授权项目/worktree/历史/控制/spool 根之外），统一接入 `audit_dir` 与导出 `protected_paths`，未设置时默认回退至 `base / "work"` 保持与既有可写 `runtime/` 及 `v0.6.5` 回滚 100% 兼容。
- **扩展 `manifest.json` v2 与确定性 tarball 打包（`tools/build_file_release.py`、`BUILD_SPEC.json`）**：在保持 `format_version: 1` 与 `content_fingerprint` 向后兼容的基础上新增 `manifest_schema_version: 2`、`code_fingerprint`、`requirements_sha256`、`server_wiring_digest`、`history_core_digest`、`export_protocol_digest`、三档沙箱 `tool_schema_digests`（`14`/`18`/`27`）及 11 个能力/安全域 `domain_code_digests` / `domain_code_modules`，并支持 `tarfile` + `gzip.GzipFile(mtime=0)` 逐字节确定性归档与校验。
- **正式验收与发布状态**：已完成 `versions/0.6.6` 完整单元测试（15 项消费端生命周期专项 + 79 项 CI 后台 QoS 套件 + 89 项 bare-metal 5 模块前台套件）、独立运维层 `ops/tests`（49/49 前台与 `taskpolicy -b` 后台 QoS 通过）、通用生命周期 CLI `tools/tests`（39/39 前台与 `taskpolicy -b` 后台 QoS 通过）、12 版本 `RELEASES.json` 一致性校验（`0.5.5`–`0.6.6`）、双次确定性 tarball 逐字节复构校验（`380,090 B`，SHA-256 `e68a980f3156797cf7029139cecb869a2494a3554062700d9cac074d32cfcb38`）及 Mini Codex R1–R4 独立工程与安全验收 **UNCONDITIONAL PASS**（`444ff8e672213a6a39a4f52deca04521f714deb7`，0 P0 / 0 P1 / 0 P2 遗留），按单 PR 发布流程正式确立为当前稳定维护基线（推荐安全回滚版本 `v0.6.5`）。[构建清单](0.6.6/BUILD_SPEC.json)

| `v0.6.6` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `d1489b4b873dfbecf3ba119000042b8a779ed900717a65ac275e6d27de2e9d65` |
| `candidate_fingerprint`（70 文件，正式生产运行包） | `f7454a84d934d290c04601469f9167eb20a48b8a359d05b2ced4518701ee541c` |
| `rollback_fingerprint`（70 文件，生成检查包） | `248812d977a84b8f8a57237b21aa61b5b4b4519a041a9dee831cfd7ff999491d` |
| `code_fingerprint` | `0ddd6d42c0fa58546fcc498f83e7e96b5776779b023960743161cea084e1c978` |
| `requirements_sha256` | `211a7842c586149c1545c3669138bd1f84b570ef98802e384ac11290723fceae` |
| `server_wiring_digest` | `644a0d26a9a371502b50f57ff9b8a7896dbe38702aa811d0ba44192ac6adc553` |
| `history_core_digest` | `2efe2fec9af6c3fac6dec4a2b2f13e20df1387dba0bce41d32c5ecc71c165e69` |
| `export_protocol_digest` | `c2d43d9098f9aa4d24bbfb37b65e7b044056795bef06152e1dcfcf8f3ec87e0d` |

**冻结推荐回滚快照：[`0.6.5`](0.6.5/RELEASE_NOTES.md)**（从冻结的 `0.6.4` 派生，闭合 [Issue #33](https://github.com/guoxiaoshuai2023/Peters-ChatGPT-MCP-Server/issues/33) 正常目录项目增长、热 `v2` 授权激活及 Worktree 增减在后台 QoS 下引发的跨项目工作区校验超时与 `processing -> restart_required` 循环，现作为 `v0.6.6` 推荐安全回滚基线，源码保持冻结不变）：
- **零 TTL 实时物理戳验证、交付目录成员回执与协作式工作区发现（`workspaces.py`）**：将 `_contained_primary_repos_iter` 改为父目录分组的相对 `dir_fd` 无符号链接遍历（常规路径至多 4 个、持久身份 inode 碰撞校验至多 5 个文件描述符，均处于 10-FD 辅助预算内；规范 `_open_relative_dir` 所有权转交并传播 `identity_cleanup_pending`）、每项目一次性预过滤策略与兄弟项目重叠前缀（`_dir_guard_rules`），并按 128 目录、按内含仓库、按关联 Worktree 协作式让出 `authorization_check` 检查点；新增零 TTL 实时 `lstat` 目录见证与局部普通文件写入刷新（`exclude` 显式放行子项按无符号链接 `lstat` 核实缺省/非目录状态避免空转，转目录立即失效；`scandir` 单项瞬时 `OSError` 保留其余项并标为不完整，下次调用无需重启或写父目录即可自动恢复）；在 `TopologyReceipt` 补齐目录成员见证与受保护根剪枝规则并在交付前复核（普通文件写入与有界空子目录创建可局部通过，新出现受保护目录零枚举回退至全量发现，新增内含仓库或重叠立即触发锁外重发现并按 `scope_revoked` 闭环阻断）；新增按仓库粒度实时戳与主/关联 Worktree `<gitdir>/HEAD` 完整无损选择器/OID 及 `reftable` 一致校验缓存（`_repo_discovery_cache`）及 `scope_policy` 进程内 `WeakKeyDictionary` 共享发现缓存，保留全部授权、撤权、`exclude`、跨项目重叠及 FD 预算安全边界。
- **热 `v2` 策略激活视图缓存、父进程拓扑复核解耦与单项目 Codex 游标隔离（`catalog.py`、`history_process.py`、`history.py`、`agent_history.py`、`server.py`）**：修复 `Catalog._current_view` 在热 `v2` 激活后停滞在启动代次导致每次请求重建空缓存视图的问题（按代次摘要 `snapshot[1]` 有界缓存）；将父进程 `_verify_delivery_topology` 的全拓扑冷复核预算显式命名为 `topology_seconds` 并与 Worker 单步 3 秒心跳解耦；将 `v2` 单项目 Codex 游标（含 `find_codex_threads`、`read_codex_thread`、`read_codex_thread_item` 已签发非空游标与 `item_id`）绑定至线程归属单项目已解重叠指纹，同时按全项目完整拓扑摘要（`_git_index_scope`）索引跨项目 `ProjectGitIndex` 连续性缓存并将跨项目连续性归属依赖贯穿传统与统一 Codex 终验及父子进程交付拓扑复核；服务端通告版本升至 `0.6.5`。
- **正式验收与发布状态**：已完成完整 bare-metal 单元测试（`versions/0.6.5` 1,028 项 + 独立运维层 29 项）、11 版本可复构校验（`0.5.5`–`0.6.5`，33/33 指纹一致）、Mini Codex R1–R5 独立工程与安全验收 PASS（`380bb693ae2db369c21c5ca482613e5e575e5b6a`，PR #34 CI Run `#83` 11/11 通过）、标准合并 `main`（`86c7e366108f801905992bddffd657eb59d556d3`）与正式 Tag / Release `v0.6.5`，正式确立为当前稳定维护基线（推荐安全回滚版本 `v0.6.4`）。[构建清单](0.6.5/BUILD_SPEC.json)

| `v0.6.5` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `a4e17e69979f998b76dd89f392c34d5fa45e101d447c0049a70b80964684274c` |
| `candidate_fingerprint`（66 文件，正式生产运行包） | `cccf97c4575e87972c58e7d9d5e6c5f38e66ba956eb200499bf58704b3931b5d` |
| `rollback_fingerprint`（66 文件，生成检查包） | `49d97f26a2646c6130d63ca9257024cca378109603f53506492e72a33b8aa8d6` |

**冻结推荐回滚快照：[`0.6.4`](0.6.4/RELEASE_NOTES.md)**（从冻结的 `0.6.3` 派生，闭合 Issue #22 后续家目录简写路径 `~/...` 脱敏与相邻 shell 控制符/引号语义边界问题，并沉淀受测主机正式 `v0.6.3` 上的 Gemini Web / Gemini for Mac 代表性核心读写证据与隔离探针观察边界，曾作为 `v0.6.5` 推荐安全回滚基线，源码保持冻结不变）：
- **家目录简写路径（`~/...`）统一线性时间脱敏与相邻 shell 控制符保真（`agent_history.py`）**：将 `~/...`（含 `~/.codex/...`、`~/Library/Application Support/...`、`~/Documents/...`、中英文紧贴、行内代码 `` `~/...` ``、成对定界符、CLI/环境变量赋值与 POSIX `PATH` 列表分量）统一并入既有 `ABS_PATH`、`_PATH_LIST_PRIVATE_MEMBER`、`_SAFE_LOCAL_PATH_SCAN*` 与 `_extend_spaced_local_path` 管线，并收紧 `_LOCAL_PATH_BODY` 在未引用/未转义的 `;`、`|`、`||`、`&&`、尾随 `&` 与 `&>` 处的停止边界，同时完整遮蔽 shell 转义字面字符（`\;`、`\|`、`\&`、`\ `、`\\` 且不误吞 `\\;`）、直接引用的路径参数（含带空格与 `;`/`|`/`&` 的无扩展名目录，如 `cd "~/Documents/Notes; Archive"`）及路径段内单 `&`（如 `R&D`），并依据显式 `sh -c`/`eval` 前缀保留命令字符串尾部；严格 $O(n)$ 线性时间，完整保真非路径波浪号（`10~20`、`~50%`、`~1/2`、`com~apple~CloudDocs`）、孤立 `~/` 接空白/标点、相对路径与网页链接；服务端通告版本升至 `0.6.4`。
- **Gemini Web & Gemini for Mac 实测证据分层归档与隔离工具枚举规程（`GEMINI_CLIENT.md`、`MAINTAINING.md`）**：归档受测主机正式 `v0.6.3` 上 Gemini for Mac（`1.150.3.1601`）的代表性核心读写证据（Codex 3 页各 20 条发现含 `coverage_unverified` 告警与 27 条公开正文多页读取、AntiGravity 25/25 完整分页读取与旧窗口 1 user + 18 assistant = 19 原生核查、Codeg/DeepSeek 受测窗口无正样本、原生确认卡下候选 Markdown 代表性受控交付）；分层归档隔离 Dev 文件探针观察（102 条 HTTP 中 `resources/*` 为 0、无 OpenAI 文件参数调用、594B 合成 PDF 文本对照、受测模式/载荷下未形成可信二进制导出或回存闭环，`file_export_tools.py` 维持与 `v0.6.3` 逐字节一致的 `2026-07-28` fail-closed 门控，域 4/5 取舍留待 Owner 拍板）；在 `MAINTAINING.md` 固化 14 / 18 / 27 分机配置差异与研发中心隔离启动/枚举/作用域校验规程。
- **正式验收与发布状态**：已完成完整 bare-metal 单元测试（`versions/0.6.4` 1,012 项 + 独立运维层 29 项）、10 版本可复构校验（`0.5.5`–`0.6.4`）、Mini Codex R1–R4 独立工程与安全验收 PASS（`84961dff6d61c2a9c689bb147b62e73c8c1a0182`，PR #30 CI Run `#73` 11/11 通过）、标准合并 `main`（`797edf4a0f6ae878c6791cc20b8339603286c80f`）与合并后 `main` CI Run `#74` 11/11 绿灯，正式确立为当前稳定维护基线（正式 Tag / Release `v0.6.4`，推荐安全回滚版本 `v0.6.3`）。[构建清单](0.6.4/BUILD_SPEC.json)

| `v0.6.4` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `41e84f4ab907cd914e40460c207e91405cf0cbb08e96821cdd7653ee39133f2e` |
| `candidate_fingerprint`（66 文件，正式生产运行包） | `42ab3b4b5ea130e6d3474ea8a8a5ca4f09e5d299526d065a269dd920c25cb962` |
| `rollback_fingerprint`（66 文件，生成检查包） | `7f5cc8edf60a7336298a3da8bf9af663a1d0b5052025e096eca7b8eea2a541ce` |

**冻结推荐回滚快照：[`0.6.3`](0.6.3/AGENT_HISTORY.md)**（从冻结的 `0.6.2` 派生，通用闭合 Issue #22 后续行内代码赋值与 `PATH` 列表本机路径脱敏遗漏，并新增面向多客户端的 Gemini Web 正式接入支持，源码保持冻结不变）：
- **行内代码赋值、中英文成对定界符与前向 POSIX `PATH` 列表本机路径脱敏（`agent_history.py`）**：收窄 `_SAFE_LOCAL_PATH_SCAN` 的 `relcode` 分支至单个不含空格的相对路径片段并统一由 `_redact_local_paths_plain` / `_redact_path_list_assignment` 在严格 $O(n)$ 时间内处理；完整脱敏反引号环境/参数赋值（如 `` `HOME=...` ``、`` `--root=...` ``）、中英文成对定界符包裹的含空格私有路径以及包含长公有前缀、多段含空格私有目录、shell 复合表达式（`${...}` / `$(...)` 任意嵌套）与相对/空分量的 `PATH` 列表，同时完整保真真实相对路径、公有 `PATH` 分量、网页 `http://`/`https://` 链接、非 `file://` URI（如 `s3://`）及行号/时间戳。
- **多客户端支持（Gemini Web 已端到端实测通过，Gemini for Mac 原生入口已核实、远程调用待端侧恢复后验证；`server.py`、`candidates.py`、`deployment/register_gemini_oauth_client.py`、`GEMINI_CLIENT.md`）**：新增可选环境变量 `PETERS_MCP_SERVER_NAME`（默认 `"Peters ChatGPT MCP Server"`，不改 `ProgramArguments` / `access.local.json` 且向下回滚兼容）；将候选 Markdown 落盘来源与写操作确认提示泛化为客户端中性表达（保留 `readOnlyHint=false` 与预览票据绑定，并明确建议在 Gemini 保持 `始终询问 / 允许一次` 而非 `始终允许`）；提供零依赖 Cloudflare Managed OAuth 探测与 RFC 7591 注册助手及五类能力矩阵文档，不触动既有 ChatGPT 入口与权限模型。
- **正式验收与发布状态**：已完成完整 bare-metal 单元测试（1,036 项全通过，其中 `versions/0.6.3` 1,007 项及独立运维层 29 项）、9 版本可复构校验（`0.5.5`–`0.6.3`）、隔离 Mini Dev 双客户端（Gemini Web 与 ChatGPT Web 同进程）端到端实测、Mini Codex R1–R7 独立工程与安全验收 PASS（`a8270ee89e6aa8eb839252ea2e32f8468a4b9441`）、合并 `main`（`27d5e95afd3131a2f58c1079068f80f89d9d6fc6`）、合并后 CI 11/11 绿灯与正式生产 ChatGPT Web 复验，正式确立为当前稳定维护基线（正式 Tag / Release `v0.6.3`，推荐安全回滚版本 `v0.6.2`）。[构建清单](0.6.3/BUILD_SPEC.json)

| `v0.6.3` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `a8e099ca9ed3918fc677b555987538de39c13e16dc90eccfb2b4a8b2dc4cf301` |
| `candidate_fingerprint`（66 文件，正式生产运行包） | `1b92944f923bf86fb812cb47103987f78994bc04d4bbb0fcd4c58634640e162e` |
| `rollback_fingerprint`（66 文件，生成检查包） | `54fa6a85845c3e69167b250cf29157ec88fd3cb63012dce752ab14d0aac151f7` |

**冻结推荐回滚快照：[`0.6.2`](0.6.2/AGENT_HISTORY.md)**（从冻结的 `0.6.1` 派生，闭合中大型压缩 Codex 项目浏览截断、中文紧贴路径脱敏边界及后台 QoS Git 连续性预热问题，并沉淀仓库长期原则 [`AGENTS.md`](../AGENTS.md)，现作为 `v0.6.3` 推荐安全回滚基线，源码保持冻结不变）：
- **显式单源与跨源聚合惰性逐页续扫（`agent_history.py`、`agent_history_aggregate.py`）**：将空查询（`query=""`）由首屏全量解压投影改造为按页惰性核验（`_BrowseSession`）与跨源 k-路惰性补批（64 行 / 512 KiB 有界分块），支持跨源关联会话 canonical 解析、单调覆盖告警累计与中途撤权即时阻断，彻底消除 250+ 压缩 Codex 线程在 macOS 后台 QoS 下的 `resource_exhausted` 截断及原 256 行跨源聚合浏览截断（保留单项目 2,048 条 / 8 MiB 上游元数据安全上限）。
- **中文/Unicode 紧贴本机路径脱敏与正常链接保真（`agent_history.py`）**：收紧 `ABS_PATH` 前瞻至 ASCII 边界并排除尾部中文标点，同时通过 `_SAFE_LOCAL_PATH_SCAN` 原子保留 `http://`/`https://` 网页链接（含 IDN 域名与中文目录段）及反引号中文相对路径。
- **可重试协作式 Git 连续性预热与缓存（`git_continuity.py`、`history.py`）**：按仓库让出 `ensure_git_metadata_loaded_iter`、同 `common_dir` 远端探测去重、批量提交校验与跨单线程读取共享 `scope` 绑定 `ProjectGitIndex` 缓存，消除旧工作树单线程读取在后台 QoS 下的步骤超时。
- **正式验收与发布状态**：已完成完整 bare-metal 单元测试（994 项全通过，含 `v0.6.2` 14 项专项回归及独立运维层 29 项）、8 版本可复构校验（`0.5.5`–`0.6.2`）、Mini Codex R1–R3 独立工程与产品原则验收 PASS（`eff3221adaa29fcabf2610a58b77940a407d7122`）、合并 `main`（`92f78c90f703170f8ad34e746b4823e6f965282b`）、合并后 CI 绿灯与正式生产 ChatGPT Web 复验，正式确立为当前稳定维护基线（正式 Tag / Release `v0.6.2`，推荐安全回滚版本 `v0.6.1`）。[构建清单](0.6.2/BUILD_SPEC.json)

| `v0.6.2` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `b7fd26d671569dfeab27863ce299af4591dbebdb918a0bcd292cec7197f930a5` |
| `candidate_fingerprint`（66 文件，正式生产运行包） | `982e376d53f248c85c52d94b71eda3b9b0d5266210eebb5961a412b93366c7d9` |
| `rollback_fingerprint`（66 文件，生成检查包） | `724c85a6d259b9b5778be7d84d1877a23c51785e6a2c843b056b4f3ebbe2386a` |

**冻结推荐回滚快照：[`0.6.1`](0.6.1/AGENT_HISTORY.md)**（从冻结的 `0.6.0` 最小派生，定向闭合公开历史正文中的 `file:///` 与 `file://localhost/` 本机私有路径 URI 脱敏遗漏，现作为 `v0.6.2` 推荐安全回滚基线，源码保持冻结不变）：
- **本机私有路径 URI 脱敏补齐（`agent_history.py`）**：将 `ABS_PATH` 规则扩展至支持 `file:///` 与 `file://localhost/` 前缀的本机私有路径（含多斜杠与大小写协议头），在统一公开文本脱敏中稳定替换为 `[REDACTED LOCAL PATH]`；不误伤正常 `http://`/`https://` 公网链接、相对路径或小写路由，不删除任何正常界面可见消息/通知，也不重新引入脆弱的原生执行生命周期阻断。
- **正式验收与发布状态**：已完成完整 bare-metal 单元测试（980 项全通过，含 `v0.6.1` 5 项脱敏回归及独立运维层 29 项）、7 版本可复构校验（`0.5.5`–`0.6.1`）、独立验收 PASS（`2ca76c5ee844338924e13ed9083775692d467c32`）、合并 `main`（`60a3972dd882e81b75b5cdf64da6ad40e0c7ab5c`）、合并后 CI 绿灯与正式生产 ChatGPT Web 定向复验，正式确立为当前稳定维护基线（正式 Tag / Release `v0.6.1`，推荐安全回滚版本 `v0.6.0`）。[构建清单](0.6.1/BUILD_SPEC.json)

| `v0.6.1` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `3870b9d299cbe38a7f45718f1dba20af919093d0f91aad8407f0fa81e26c88d1` |
| `candidate_fingerprint`（66 文件，正式生产运行包） | `83bbd45a5878064750a0c6e3cc298d616ea523ba8a3a92da9808c5a4da88b94e` |
| `rollback_fingerprint`（66 文件，生成检查包） | `283cd883b51d9e61756b6ae80f60998d7e3e80ebca21d4bb5eb220e0dca7db14` |

**冻结推荐回滚快照：[`0.6.0`](0.6.0/AGENT_HISTORY.md)**（极简架构与持续可用性核心重构，已完成独立多轮复验、三层全量正文对账、五场景组合变化压力测试、macOS 后台 QoS 专项复验、合并 `main`、通过合并后 CI 及正式生产 ChatGPT Web 复验，现作为 `v0.6.1` 推荐安全回滚基线，源码保持冻结不变）：
- **AntiGravity 极简公开投影与局部降级**：解除原生执行生命周期强校验对公开正文读取的整条阻断，容忍客户端升级、`/compact`、附件、内部系统消息与局部异常记录，不泄露私有推理与凭据，并消除长会话游标失效。
- **Codex 客观 Git 连续性与后台 QoS 鲁棒性**：支持合法 `git worktree move` / 清理后基于客观 Git 提交与远端身份的历史归属延续（严格尊重 `exclude` 与项目边界）；将 SQLite 元数据读取与 Python 资格/Git 批量校验彻底解耦，升级事件驱动 `select` 监督通信与 512 行 / 2 MiB 跨进程聚合载荷上限，消除 macOS `launchd ProcessType=Background` 下的 SQLite 与 IPC 超时。
- **正式验收与发布状态**：已完成完整 bare-metal 单元测试（975 项全通过，含 `v0.6.0` 专项回归及独立运维层 29 项）、6 版本可复构校验（`0.5.5`–`0.6.0`）、独立多轮复验与后台 QoS 专项 PASS（`0a9891744a371637f288167b66fccec9fd819f88`）、合并 `main`（`43086ca2f27a369e274b9b0be38d893310a02a61`）、合并后 CI 绿灯与正式生产 ChatGPT Web 复验，正式确立为当前稳定维护基线（正式 Tag / Release `v0.6.0`，推荐安全回滚版本 `v0.5.9`）；后续超过 256 条单源聚合浏览的容量边界已登记于 [`MAINTAINING.md`](../MAINTAINING.md)。[构建清单](0.6.0/BUILD_SPEC.json)

| `v0.6.0` 正式固定包 | SHA-256 |
| --- | --- |
| `source_content_fingerprint` | `81221df24aa91d2c236e17e1c95c6f6e6b8a94f99a21de8cb3cb789c280eca05` |
| `candidate_fingerprint`（66 文件，正式生产运行包） | `69a165e22d63f733802317da04e887b9e62c245c2ab525d1c4a7c26662b94a3f` |
| `rollback_fingerprint`（66 文件，生成检查包） | `7799980d4def77f8b1fcbcda0adc3be022e3aa90b369fc244225479e539b5a6b` |

**冻结推荐回滚快照：[`0.5.9`](0.5.9/AGENT_HISTORY.md)**（从冻结的 `0.5.8` 派生，已完成独立 L4 复验、合并 `main`、通过合并后 CI 及单机真实 ChatGPT Web L5 验收，现作为 `v0.6.0` 推荐安全回滚基线，源码保持冻结不变）：

- **Antigravity 结构化 `USER_INPUT` 与上下文压缩健壮性（`agent_history_antigravity_native.py` / `agent_history_antigravity.py`）**：系统性补齐 `CortexStepUserInput.items` 结构化公开输入校验与正文一致性匹配（有界非递归 `_items_match_body` 配合资源上限），支持正常上下文压缩后出现的 `status=5` 项、受验 `type=2` 技能项（要求规范本地技能根路径来源证明与 `<SKILL>` 模板绑定）、`PathScopeItem` 与公开正文规范目标路径一一对应以及 `CortexStepUserInput.7` 文档审批批注，避免正常 `/compact` 或合法结构化交互导致整条会话失读；同时保留默认 `include_attachment_placeholders=False` 及既有静态路径例外与敏感/私有路径拦截红线，对来源不可证实的原生系统消息步骤（如未知生产者步骤）继续保持严格 fail-closed，不以降低归属证明换取读取成功率。
- **DeepSeek Harness v4 历史发现与子 Agent 归属增强（`agent_history_deepseek.py`）**：兼容新创建或标题为空字符串（`""`）的 `session/title` 记录，不因空标题中断索引解析；完善同项目子 Agent 会话的父归属继承校验与只读覆盖表达，保持跨项目隔离与撤权即时生效。
- **本机只读诊断与诚实失败分类（`agent_history_admin.py` / `agent_history_source.py`）**：新增只读、有界且路径安全的 `diagnose_project` 诊断能力与清晰的结构化原因分类，辅助运维快速区分权限未覆盖、迁移后路径归属未闭环、不可验证原生步骤与资源/格式边界；对外 MCP 仍保持不透明错误码与零私有路径泄露。
- **正式验收与发布状态**：已完成全部历史健壮性与对抗边界回归测试（完整 bare-metal 套件 1,159 项全通过，含 `v0.5.9` 专项 13 项及独立运维层 29 项）、5 版本可复构校验（`0.5.5`–`0.5.9`）、独立 L4 PASS（`23e4ef2f8d663e2185a212e648a598013306052a`）、合并 `main`（`3edb236e4908ac5a5488d916f6b2e600dd4b163d`）、合并后 CI 绿灯与单机真实 ChatGPT Web L5 验收，正式确立为当前稳定维护基线（正式 Tag / Release `v0.5.9`，推荐安全回滚版本 `v0.5.8`）；各主机的实际部署状态与分项目验收覆盖由独立只读运维层 [`ops/mcp_ops.py`](../ops/mcp_ops.py) 分机追踪。[构建清单](0.5.9/BUILD_SPEC.json)

| `v0.5.9` 正式固定包 | SHA-256 |
| --- | --- |
| source content | `86df0545518031fb4859d89dbb340ca2353ce8cf5781235a9639a8c0c0547aca` |
| candidate（正式生产运行包） | `3d73116a99a4a080c1bfd23121b903179ed88617344e53babcd8566a8c498f01` |
| generated inspection rollback | `cb29da61e5217daad9445ec2035188450ac37ace2d1205e5c3988616581943ad` |

**冻结推荐回滚快照：[`0.5.8`](0.5.8/AGENT_HISTORY.md)**（从冻结的 `0.5.7` 派生，已完成独立 L4 R3 复验、合并 `main`、通过合并后 CI 及真实 ChatGPT L5 验收，现作为 `v0.5.9` 推荐安全回滚基线，源码保持冻结不变）：

- **项目最外层目录一次授权覆盖全工作区（`workspaces.py` / `catalog.py` / `file_targets.py` / `file_discovery.py` / `file_jobs.py` / `agent_history_admin.py` / `agent_history_generation.py` / `history.py` / `agent_history.py` / `agent_history_antigravity.py` / `agent_history_codeg.py` / `agent_history_deepseek.py`）**：结合前置有界无符号链接发现（`MAX_CONTAINED_REPO_DEPTH = 32`、`MAX_CONTAINED_SCAN_DIRS = 4096`、`MAX_CONTAINED_REPOS = 128`，仅跳过重型依赖/缓存目录，不再跳过 `build`/`dist` 或普通隐藏目录）与面向全部四来源历史的**顺序无关候选驱动自底向上反向核验**（`associate()` + `linked_worktree_roots_for_paths_detailed()`，历史归属不受前置深度/兄弟目录数/仓库数限制；外部 worktree 向上回溯上限 `512` 且仅在到达终态后提交节点缓存，杜绝深层截断污染浅层兄弟路径；任意反向预筛预算截断包括 `4096` 去重路径或 DeepSeek `256` 子条目 / `256` slug 抽检上限均如实上报 `coverage_complete=false` 与 `resource_exhausted`），并通过按项目协作式 `discover_all_iter()` 让出、Codex 复用当次 `scope.worktrees` 快照及零 TTL 实时物理戳校验（`locations`/`controls`/`registrations`/`head_refs` 与 `_contained_primary_repos` 任一变化即失效重扫）消除多项目后台 QoS（`taskpolicy -b`）重复步骤超时与校验重跑活锁；自动覆盖项目根、普通子目录、任意深度自有主仓库、外层仓库内嵌套独立主仓库、自有 Git submodule（含外部 worktree 内初始化的 submodule）、工作区内 bare 仓库及其外部关联 worktree、激活后任意分支新建外部关联 worktree 以及可证实同项目分叉/子 Agent 子线程，同时保留 `main` 目录身份与创建时间连续性；支持精确非通配符 `!relative/path` `exclude` 豁免项（如 `["private", "!private/repo-main"]`）默认隔离全部私有兄弟目录及已删除私有子目录并精准放行源码仓；对嵌套在最外层目录内的自托管 `v2` 授权库要求 `store.path` 与 `store.anchor_path` 均显式落入 `exclude` 且运行时保持硬拦截；对目录内植入的外部 `.git` 指针文件、外部伪造 submodule 指针、符号链接、跨项目 worktree 重叠与热撤权保持严格 fail-closed。
- **Antigravity Desktop 2.36 `USER_INPUT` 轨迹不变式补齐与长会话 SQLite 快照上限（`agent_history_antigravity_native.py` / `agent_history_source.py` / `agent_history_antigravity_relations.py`）**：在严格单调时间窗（`birth <= created_at <= started_at <= completed_at` 且 `step_completed >= max(last_created, last_commit)`）与默认桌面 Agent 不变式下支持跨执行排队的 `USER_INPUT`；严格校验 `CortexStepUserInput.7`（`.exa.codeium_common_pb.ArtifactComment`）文档审批（"Proceed"）与批注输入（覆盖空/非空 `user_response` 与压缩步骤），核对 `file:///` URI、`Comments on artifact URI:` 外壳及 `invocations` 提示摘要，公开正文不泄露本机 `file:///` 路径；伪造/回溯变体严格 fail-closed；同时将流式落盘 SQLite 快照字节上限（`_MAX_SQLITE`）由 96 MiB 提升至 256 MiB（子轨迹总上限 512 MiB），确保超 96 MiB 的长周期活跃 `.db` + `-wal` 会话在既有 256 MiB 工作进程 RSS 约束下仍可稳定核验与读取。
- **正式验收与发布状态**：已完成新增最外层单次授权、深层/隐藏/`build`/嵌套仓库/submodule/bare 仓库/超前置上限回退、顺序无关反向预筛与诚实覆盖截断、实时物理戳发现缓存与协作让出、动态 worktree、跨 worktree 分叉/子 Agent 子线程、私有排除与对抗边界、Antigravity 2.36 排队/文档审批测试、完整 bare-metal 回归套件（1,146 项全通过）、双次干净构建校验、独立 L4 R3 PASS、合并 `main`（`5b79fc93e47df8694773b078b51c7df7ffffb257`）、合并后 CI 绿灯与真实 ChatGPT L5 验收，曾作为上一代稳定维护基线（正式 Tag / Release `v0.5.8`），现保留为 `v0.5.9` 推荐安全回滚基线。[构建清单](0.5.8/BUILD_SPEC.json)

| `v0.5.8` 正式固定包 | SHA-256 |
| --- | --- |
| source content | `f8b39ee4640a9ac5ecf552a77455723dab69d2c2c3c4185b3cb528b69bd2d01d` |
| candidate（正式生产运行包） | `e0372d94bc3d0fabdabecfa1809bd064c8bbd5fb159a7c34984b262b483386a8` |
| generated inspection rollback | `fb5bc06b7bf1c70c4e944105c1dd0230591b12ed66a8c066a22aa7cef11cf78b` |

**冻结历史修复快照：[`0.5.7`](0.5.7/AGENT_HISTORY.md)**（从冻结的 `0.5.6` 派生，已完成独立 L4 复验、合并 `main` 并完成单机真实 ChatGPT L5 终验与收口，源码保持冻结不变）：

- **Antigravity Desktop 2.33–2.36 原生轨迹全量字段安全分级审计与统一生命周期不变式**：对 2.33.0–2.36.0 已发布的 `CascadeConfig`、`CascadePlannerConfig`、`DeclarativeComponentConfig`、`CustomizationDiscoveryConfig`、`CascadeToolConfig`、`ExecutorMetadata` 完成一次性全量安全分级；凡可能影响工作区路径、系统提示词、自定义 Agent、工具描述覆盖或外部定制注入的红线字段（如 `CascadeConfig.12`、`CascadePlannerConfig.{2,26,27,36,39,40,41,42,44,54,56}`、`DeclarativeComponentConfig.{1,12}`、`CustomizationDiscoveryConfig.{3..11}`、`CascadeToolConfig.{22,37,47}`、`ExecutorMetadata.{8,14,15}` 及未知未来字段）继续严格 fail-closed；对可证明无安全影响的标量/开关/闭集枚举字段按完整 protobuf 类型名、oneof 互斥与取值边界严格放行：包括 `46.9` `ComponentResolutionPolicy` 闭集 `{1,2}`（取值 `{0,1,2}`）、`61` `response_language`（拒绝所有 Unicode `C*`/`Zl`/`Zp` 及控制/格式字符）、`15` `ModelOrAlias`（强制 oneof `{1,2}` 互斥）、`57.14` `.exa.cortex_pb.CustomizationInheritanceMode` 仅允许 `{0=UNSPECIFIED, 2=NONE}`（`1=ALL`/`3=REPO_AND_ORG` 继续 fail-closed）、`ExecutorMetadata.19` `.exa.cortex_pb.SensitivityLevel` 仅允许 `{0=UNSPECIFIED, 1=STANDARD}`（`2=REDACTED`/`3=RESTRICTED` 及未知值严格 fail-closed）以及 `ExecutorMetadata.{4,5,13}`。统一 `ExecutorTerminationReason` 生命周期不变式（`4=NO_TOOL_CALL` 维持终态回复校验；`{1,2,3,6,7,8,11}` 合法非正常终态仍执行全部安全边界校验并强制 `gen_metadata` 严格调用计数核对，无 field 12 时零未核对跳过，其中 `{3,6,7,8,11}` 要求 `exp_count >= 1`；`{0,9,10,12}` 及未知枚举值严格 fail-closed）；支持带显式单调 `started_at`/`completed_at`（要求 `step_completed >= max(last_created, last_commit)` 且 `meta.33` 为合法布尔值）且不改变 `CustomAgentSpec` 的运行中插队/打断 `USER_INPUT`；将活跃写入索引滞后（`index_step_count < db_steps_count`）归类为可重试 `waiting_source_stable`；仅在本地只读运维诊断 `inspect_native` 输出精确拒绝字段/位置（对外 MCP 保持固定不透明错误码、零泄露），并允许 `IDLE` 已验会话复用既有四组物理戳 `_CAPTURE_CACHE`。
- **统一入口 `find_agent_threads` 两阶段检索、全四来源精确标题优先排序、`v1`/`v2` 对齐与单槽 `busy` 消除**：将 `AgentHistoryCore._search` 重构为 `v1`/`v2` 一致的两阶段检索——在独立标题预算（`MAX_TITLE_SEARCH = 256`）内按 **4 级优先级（归一化精确标题 `0` > 标题子串 `1` > 标题多词 `2` > 正文候选 `3`）** 优先完成标题/元数据命中候选的完整授权核验，并在发现期引入协作式让出；同步更新 `agent_history_deepseek.Adapter._describe_at` 在发现期提取明文 `session.v4.jsonl` 与压缩 `session.v4.jsonl.zstd` 的最新已提交原生 `session/title`（忽略未落盘尾行/残缺帧、非目标项目直接跳过正文扫描、仅按物理戳缓存无授权态标题提示），使 Codex、Antigravity、Codeg 与 DeepSeek Harness 全部四来源在单源及跨源聚合排序（`_search_rank_key` / `AggregateFind._merge`）中均保证**精确标题命中始终排在相似后缀标题与正文命中之前（第 1 页首位）**；与按 `updated_at DESC` 排序的有界正文深扫（`MAX_SEARCH = 256` / `64 MiB` / 有标题命中时 `4.0 s`、无标题命中时 `12.0 s`）解耦；移除 `v1` 专属 25 秒墙钟硬截断与未过滤索引截断，消除 Codex `_legacy_record` 双次文件扫描，并将 `AgentHistoryService` 单来源工作进程并发槽位提升至 `3` 且在 `_abandon` 时按精确游标释放单任务（`IsolatedHistory.forget_cursor`），在 300+ 线程及 256+ 相似后缀冲突大项目下稳定于首页首位命中精确标题并保持诚实 `coverage_complete`/`resource_exhausted` 报告与翻页中途撤权 fail-closed。
- **当前验收状态**：已完成合成安全边界/对抗测试、`.exa.cortex_pb.SensitivityLevel` v2 HTTP `STANDARD`/`REDACTED`/`RESTRICTED` 端到端校验、320 线程含 280 条相似后缀冲突的 Codex 与 DeepSeek Harness v4（明文/压缩/改名/同进程增长）`v1`/`v2`/聚合精确标题检索与并发/撤权测试、完整 bare-metal 回归套件（1,135 项全通过）及双次干净构建校验；候选包暂不放行生产，待独立 L4 复验与正式审批后决定切流。[候选构建清单](0.5.7/BUILD_SPEC.json)

| `0.5.7` 候选固定包 | SHA-256 |
| --- | --- |
| source content | `2ff66ebdb05ff9a07c93e4b93fe54caac75e28f1d3a6e1c1d264789f32e63c66` |
| candidate（待 L4 复验） | `7ac3d3270f38c12c67d0a7837696dbcfefbc24471a8e64ad0cecfe14a149701c` |
| generated inspection rollback | `ff655fd00753ccda28e47678c70a94acf142359e4f20f8f83692c355720ad064` |

**冻结历史修复快照：[`0.5.6`](0.5.6/AGENT_HISTORY.md)**（从冻结的 `0.5.5` 派生并已完成 L4 独立复验与双机部署，源码保持冻结不变）：

- **Antigravity 非公开旧步骤逐字节原样重放去重**：当 Antigravity 在后续日志行中逐字节原样重写先前已提交且**来源可识别**的非公开状态记录（`USER_INPUT`/`PLANNER_RESPONSE` 仅限 `SYSTEM`/`SYSTEM_SDK`/`USER_IMPLICIT`，其余非公开类型仅限 `MODEL`/`SYSTEM`/`SYSTEM_SDK`/`USER_IMPLICIT`）时，`_Transcript.__iter__` 通过该步骤的精确原始行 SHA-256 摘要识别并跳过重复行，使已授权会话不再在 `find_agent_threads` 标题搜索中因 `unsupported_format` 消失；同时不推进 `prior_index`，完整保留真实向前跳号 `missing_steps`、`unfinished_messages_omitted`、全文件原始字节 `revision` 指纹、单文件追加 `prefix` 校验与 `MAX_RECORDS` 资源上限。任何同编号但状态/内容/来源/时间戳/字节编码不同的修改、任何公开角色（`USER_INPUT`/`USER_EXPLICIT`、`PLANNER_RESPONSE`/`MODEL`）或未知来源重放、以及首次出现即落入旧编号范围的记录，均保持 fail-closed 拒读（`unsupported_format`）。
- **双日志重放双向对称交叉核验**：只要伴生 `transcript_full.jsonl` 存在，`_snapshot_iter` 即对精简日志与完整日志执行双向对称重放核验（`_recover_iter`），要求两份日志各自内部逐字节原样重放且在完全相同行位记录一致的 `[line_index, step_index, type, source, status, created_at]` 摘要（允许非公开记录正文在精简/完整日志间存在压缩差异）；任一侧缺失重放（无论精简日志是否截断）、行位错位、或双日志重放场景下任一侧存在未提交残缺尾行均 fail-closed（`v1` 报 `unsupported_format`，`v2` 报 `association_unverified`），无伴生日志的单文件追加语义保持不变。
- **当前验收状态**：已完成合成单元测试、安全边界测试、`v1`/`v2` MCP 标题搜索与 `next_cursor` 分页读取回归及双次独立复构校验；候选包暂不放行生产，待独立 L4 复验与现场复查完成后另行评审。[候选构建清单](0.5.6/BUILD_SPEC.json)

| `0.5.6` 候选固定包 | SHA-256 |
| --- | --- |
| source content | `14a5a66ce9d9ea476bf8c4c62c5c2a496ec7e9929c4bfe6df7576753fb127757` |
| candidate（待 L4 复验） | `01201a5122564e34e6f5dedf36104fc1c3751f0c9facd3f9c8c745d25fd2497a` |
| generated inspection rollback | `3e0afc3e7229ce1e5084ab2fa029d19d1897aa11ff2f05994e6907bdd474a85a` |

[`0.5.5`](0.5.5/AGENT_HISTORY.md) 从 [`0.5.4`](0.5.4/AGENT_HISTORY.md) 派生，定向闭合 macOS `ProcessType=Background`（`taskpolicy -b`）后台调度下大型 Antigravity Desktop 轨迹冷启动步骤超时，以及统一 `v2` 工作进程超时状态报告与撤权保护：

- **Antigravity 协作式有界步骤让出（后台 QoS 冷启动稳定收敛）**：将 `Adapter._snapshot`、`_recover`、`capture`、`_steps`、`_generations`、关联子 Agent `verify_senders` 与公开消息脱敏 `_record` 拆分为协作式生成器让出点（`capture_iter`、`snapshot_iter`、`snapshot_for_inheritance_iter`、`_record_iter`），完整保留全部 TOCTOU 复采样、SQLite WAL/SHM 一致性校验与 `_CAPTURE_CACHE` 四组物理戳绑定；在正式后台 QoS 下冷启动查找、等待续页、全量分页读取与 `view="latest_turn"` 均在单步监管预算内稳定完成。
- **统一 `v2` 工作进程超时诚实报告与撤权即时阻断**：在 `IsolatedHistory._call` 中区分无数据控制应答（`control_only`：`processing_timeout`、`resource_exhausted`、`restart_required`、`snapshot_expired`），真实步骤超时如实返回结构化 `processing_timeout` / `restart_required`（聚合检索仅将该来源标记为 `warnings=["processing_timeout"]` 并正常返回健康来源命中），不再误报物理拓扑校验异常；同时在入口与控制应答路径复核实时 `v2` 项目、来源及 `denied_threads` 权限，读取途中或超时后撤权立即停止交付。
- **正式验收与发布状态**：本快照在 macOS arm64 / Python 3.12.14 上完成全部回归测试、独立技术复验（L4 PASS）、两次干净 `git archive` 逐字节复构校验、受控生产切换与真实 ChatGPT 外部端复验（L5 PASS），正式转为当前唯一稳定维护基线；`versions/0.5.5/` 源码保持冻结不变以确保下方构建指纹恒定。实际主机私有配置与验收证据保留在操作者本机私有目录，未收入公开仓库历史。[构建清单](0.5.5/BUILD_SPEC.json)

| `v0.5.5` 正式固定包 | SHA-256 |
| --- | --- |
| source content | `4e3c3373183594de9599035c128198a96d6899b252bef060f9d534e1b39e56c3` |
| candidate（正式生产运行包） | `66d641052da882a1aa96f4b4dcbf476322336298416e0cbbd0cfc35d60f9ca9b` |
| generated inspection rollback | `b20c3b5ff288d795f042a3ccab02839afe89a3182386ceefec0a25f56b17e739` |

[`0.5.4`](0.5.4/AGENT_HISTORY.md) 从冻结的 `0.4.4-progressive.12` 派生，面向产品化修复四来源（Codex、Antigravity Desktop 2.32.1 / 2.33+、Codeg、DeepSeek Harness）的历史发现、归属核验、完整性恢复、官方公开视图对齐与双向搜索归属：

- **项目物理身份、墓碑与 Codex 分叉/附属/子 Agent 精确归属**：废除 macOS APFS 父目录 `st_ctime_ns` 误拒机制（仅当 `st_ctime_ns > st_mtime_ns` 视为路径拓扑变更），新增独立持久化路径墓碑 `.path-tombstones.json`（`0600`，`active.json` 保持与 `.12` 回滚兼容）。普通稀疏 `paginated` 分叉按原生 `history_base` 重建截断点前的已授权同项目父前文（排除分叉后父追加，缺截断证据显式报 `inherited_prefix_unverified`）；附属会话（`attached_thread=true` 或 `attached_thread_parent_id`）与原生派生子 Agent 会话（`source` 声明 `subagent`）继续强制完整父血缘授权、同项目隔离与翻页中途撤权校验（`parent_context_inlined=false`），默认全文与检索仅交付该子会话自身的已核验公开消息；无条件过滤 `auto-compact-*` 内部压缩桥接记录与非 `"user"` 来源（`provenance.type != "user"` 或 `multi_agent.*` `content_item_kinds`，如 `wait_agent` 工具产生的多 Agent 完成通知）注入块以消除父子会话双向误命中，同时不在四来源公共 `sanitize()` 中按纯文本标签剥离 `<subagent_notification>`，原样保留用户或助手在公开会话中输入的字面 `<subagent_notification>` 文本、标题与后续段落；剥离图文附件外层合成 `<image ...>...</image>` 包装以对齐官方镜像去重，同时保留真实连续重复发送与字面 `<image>` 文本；统一与兼容入口 `view="latest_turn"` 对齐可靠 `latest_turn_id`。
- **Antigravity 双轨验证、提交边界保护与全依赖物理戳缓存**：支持 Checkpoint 压缩步骤双轨恢复（`compacted_steps_from_transcript`）、子 Agent 同源隔离校验、活跃进行中线程（`thread_in_progress`）、稳定 `turn_id` 及通用内建工具提交边界保护；`_CAPTURE_CACHE` 端到端绑定 `INDEX`（+WAL/SHM）、主轨迹 DB（+WAL/SHM）、两份 transcript 及全部关联子 Agent DB（+WAL/SHM）四组物理戳，闭合验证后入缓存前的并发窗口。
- **四来源诚实覆盖、并发性能与损坏清单标准回滚**：Codeg 诚实报告 `unsupported_agent_types`，统一输出零泄露 `unverified_project_candidates` 计数并提供 `agent_history_admin lint` / `preview-coverage`；工作进程池调整为 4 槽，配合纯物理戳绑定、无授权态的 Codex 证明/投影/前缀缓存及批处理范围复核满足温态查询延迟目标；`tools/release_cutover.py` 对载荷与最终 `manifest.json` 采用同目录临时文件 + `fsync` + `os.replace` 原子提交，支持从 0 字节、半截截断、非法 UTF-8 或缺清单现场执行标准 `rollback --confirm-rollback` 恢复 `.12` 并保持已撤权状态生效，重启探针严格要求存活 PID 与认证门 HTTP `401`。
- 本快照在 macOS arm64 / Python 3.12.14 上完成完整单元与安全回归套件全部通过（含分片导出到期测试对并发文件描述符整数复用的原快照 inode 关闭校验，以及四来源字面 `<subagent_notification>` 公开正文保留回归），两次独立干净 `git archive` 重建逐字节一致；实际主机私有验收证据保留在操作者本机隔离目录，未收入公开仓库历史。当前仍处于隔离冻结状态，待独立技术复验及真实外部连接验收后决定生产切换。[候选构建清单](0.5.4/BUILD_SPEC.json)

| `0.5.4` 固定包 | SHA-256 |
| --- | --- |
| source content | `c07578965eab82bd5ff69ca34e33a246c6bb2cab9f58f39dd0c4e28e9d59cbc0` |
| candidate | `71cdd6e3cd14630f20ab5a8bcb044f9e82c276153945bcbe9fb8e240f86e9b83` |
| generated inspection rollback | `4561333f752627a61447e8a67971580e622773d816039afb6d7936f4b3340054` |

[`0.4.4-progressive.11`](0.4.4-progressive.11/AGENT_HISTORY.md) 从冻结的 .9 派生。同一 ChatGPT 连接使用一份项目白名单获得已启用的文件能力和经核实的多来源会话。隔离源站已读回六个项目中四种真实来源的会话，包括 Antigravity Desktop 2.33.0 自动归属的记录。正式启用仍需通过真实 ChatGPT 连接的查读与原生文件交付验收。[候选构建清单](0.4.4-progressive.11/BUILD_SPEC.json)

统一项目白名单的隔离候选为 [`0.4.4-progressive.9`](0.4.4-progressive.9/AGENT_HISTORY.md)。它预览迁移，统一各已启用来源的项目授权，并将旧 Codex 工具纳入同一授权检查。Antigravity 自动归属仍待验收。构建清单和固定包指纹见 [BUILD_SPEC](0.4.4-progressive.9/BUILD_SPEC.json)。

Antigravity 版本兼容修复快照为 [`0.4.4-progressive.8`](0.4.4-progressive.8/AGENT_HISTORY.md)。Antigravity 来源可以省略 `format`，读取器校验 v3 会话索引、原生日志结构与消息来源，按现有账号、项目和逐线程授权读取。显式配置 `2.32.1` 和 `2.33.0` 仍可用。按[构建清单](0.4.4-progressive.8/BUILD_SPEC.json)可复构以下发布包。

| progressive.8 固定包 | SHA-256 |
| --- | --- |
| candidate | `e452737fd9788ce605bab542837b5aa9df410d58698e2aa75c9ee182ccf170c2` |
| inspection rollback | `7782089432dc782717c58b53477d954344aaa8d6fe2a69fe6d5b4c6e9df99962` |

Antigravity 步骤缺口修复快照为 [`0.4.4-progressive.7`](0.4.4-progressive.7/AGENT_HISTORY.md)。完整日志与精简日志的现存步骤逐条对应且缺口相同，仍恢复已验证的公开正文并标记覆盖不完整。构建清单见 [BUILD_SPEC](0.4.4-progressive.7/BUILD_SPEC.json)。

Antigravity 完整回复修复快照为 [`0.4.4-progressive.6`](0.4.4-progressive.6/AGENT_HISTORY.md)。它在核对同线程精简日志与完整日志后恢复截断的可见正文，继续使用逐线程授权和既有过滤。构建清单见 [BUILD_SPEC](0.4.4-progressive.6/BUILD_SPEC.json)。

多 Agent 历史候选版 [`0.4.4-progressive.5`](0.4.4-progressive.5/AGENT_HISTORY.md) 以冻结 `.4` 为基线。它增加 Codeg、DeepSeek Harness 和 Antigravity 的只读会话工具及单独授权配置。候选构建清单见 [BUILD_SPEC](0.4.4-progressive.5/BUILD_SPEC.json)。真实应用历史与 ChatGPT 连接器的对照验收尚待执行。

最新项目会话修复快照为 [`0.4.4-progressive.4`](0.4.4-progressive.4/README.md)，由冻结 `.3` 派生。`inherit_projects=true` 覆盖所有已配置目录项目及身份校验通过的仓库项目，现有／未来线程无需单独授权；目录项目覆盖真实子树，仓库项目覆盖有效登记 worktree。每条线程的索引 cwd、全部记录 cwd 和 fork 身份仍须通过验证，撤权及目录身份变化使旧游标失效。默认配置不开放历史，迁移时逐一核对项目范围并移除已由项目继承覆盖的冗余显式线程例外。

`public-jsonl-stream-v4` 支持分块读取 `.jsonl.zst`，兼容索引仍指向未压缩旧路径；12–64 MiB 记录完整校验 JSON 并只保留归属／轮次字段。缺失、损坏和资源限制明确报错或标记覆盖不足。已公开异步消息保留原位，注入的 harness／AGENTS 用户块继续过滤。工具证据独立授权，搜索 `limit` 在 MCP schema 中限制为 1–20。

本快照在 macOS arm64 / Python 3.12.14 上完成 **811 项完整回归测试，全部通过**。按本版 BUILD_SPEC 构建的 candidate 与 inspection rollback 均通过逐文件校验，各含 48 个载荷文件。完整套件包含项目继承、撤权、压缩历史、公开消息、文件保存、分片导出及持久身份回归；没有以本次测试冒充新的原生附件收件或容量验收。

修复来源此前在一台 macOS arm64 部署通过 **221 项定向测试**及真实认证 MCP 验收：5 个已授权项目、77 条可发现线程，含 43 条压缩来源；关键线程分页和公开原文对照、越权及游标边界通过。本冻结版的运行 Python 代码与该已验证来源逐文件相同，另行冻结发布文档及快照标识。各主机实际部署以本机 manifest 和验收记录为准；另一台尚未开机的主机仍待部署验收。真实路径、线程 ID、凭据和原文未收入仓库。

| progressive.4 固定包 | SHA-256 |
| --- | --- |
| candidate | `5e2dd661382d9fb95ff7aecc86c115f5ab4d92bee7bb4bd6c7e0fc757faf805f` |
| generated inspection rollback | `de9e3f65b47c8ee36fe1576471a9bd454735d5c5e8a2f1cf903b59a2d9e4b6b4` |

本版按自身 `BUILD_SPEC.json` 构建。旧快照及文件保存、分片导出、receiver/loader 的源码保持冻结；本次同步不启用原件写入／导出，不迁移持久任务或复用其他机器的私有配置。Python 3.12 环境新增锁定的 `backports.zstd==1.8.0`，Python 3.14 及以上使用标准库。

以下保留 `.3` 的历史验收。该快照从冻结 `.2` 修复分片父任务的到期计时：原单调期限和固定 Unix 截止任一达到即进入不可复活的过期状态，覆盖准备、查询、同键重试、领取、资源读取、发送及后台回收。唤醒后不会仅因单调时钟未计睡眠而继续保留已过截止的父任务。资源仍沿原所有权流程关闭；实际准备/响应所有者、SDK/ASGI、pin 和 FD 未退出时继续保留占位。legacy 的计时/grace、不可变计划、接收器/加载器、权限和容量配置保持。

本轮先在未修代码上确认核心回归失败，再完成 **11 项新增＋59 项继承，共 70 项不同的定向检查**和独立代码审阅。独立墙钟/单调时钟配合真实临时文件、FD 及在途 owner 验证睡眠失配、各入口、整数截止、回拨及实际释放；没有重复真机睡眠或重跑全部历史测试。新包完成一次认证 SDK 的 **100,000,000 字节、13 段**真实传输、SHA/CRC、重复段/恢复、释放、legacy、重启及已有 inspection 回退演练，沿用获批的额外 RSS 256 MiB 目标；本轮定时采样额外 RSS 约190 MiB，累计高水位相对当前基线的保守差约200 MiB，两者均低于该门。

正式 origin 已切换并以真实认证 MCP 响应、审计及进程身份完成健康签收；私有配置、仓库 PIN、锚点、旧行事实、schema 和账本连续。

上线后原生小门首轮 **Pro / Work 调用面**未取得 helper，已取消并确认真实释放；保留失败后，有界复验 **Chrome / High / 原生 Python**实际接收 helper 和唯一数据段，固定 loader pin、根绑定、独立调用 A 的8192字节/SHA测量先于 B 接收、发布后整件 SHA、ZIP CRC/安全解包、8×8 RGBA PNG 实际显示和源端释放通过，随后恢复原 Pro 档位。完整报告的部分 MCP 响应是公开返回的转录，实际 Python 代码/输出、源审计和独立释放核验另行保全，不冒充逐字原始回执。本机未确认取得完整原生 JSON 下载；本机保存的公开执行投影有长源代码行截断限制。平台选择不同调用路径的原因仍未定位；本修复不宣称解决普通原生附件未收件的问题。

本轮只新增8 KiB原生回归，不将其称为新的100 MB原生大件验收；100 MB原生历史资格见下文 `.2`。新 `.3` 按自身 BUILD_SPEC 的45项白名单重构，helper/loader 原字节不改。`.2` 及其他旧快照保持原字节；正式维护计划绑定新 candidate 和已有 `.2` inspection fallback，新构建出的 `.3` rollback 指纹仅为可复构产物，不混称本次实际 fallback。

| progressive.3 固定包/资产 | SHA-256 |
| --- | --- |
| candidate | `3b61805a3557e646281d8a897f1b24c96cdf1de0e9a9a2bccacf4222ad59fce6` |
| generated inspection rollback | `9efffcf916eb8a8488862be4cb28da729733a9e7228d1cd99249b6e367ea5277` |
| 本次绑定的既有 inspection fallback | `9386edb6d13ceefd33f644c3ac0c2c3c555dd9aeee71fe0f132139c8d333c852` |
| helper / 57,452 bytes | `fbe30b9e3ed604e246f9fa559524780ea7c03eec254fcae6e34faecc1d1662f7` |
| 唯一 loader / 10,050 bytes | `5a539432ae8796ee880ae8a3c128e18718991233a239e8133eec7b55091150cc` |

此前 [`0.4.4-progressive.2`](0.4.4-progressive.2/README.md) 在 [`0.4.4-progressive.1`](0.4.4-progressive.1/README.md) 的 `raw-parts-v1` 基础上，将宿主交付的只读 helper/分片与当前用户的私有可写状态分开校验，并用唯一固定加载器在校验、关闭输入后执行同一源码缓冲。`.1` 保留为历史协议与旧附件归属检查的复现对照，不是推荐部署版本；`.2` 的快照内文和 BUILD_SPEC 保持冻结原字节。以下为既有验收事实。

**2026-10-31 的 100 MB 容量验收**复用同一 `.2` candidate、helper、loader 和 `raw-parts-v1`，只通过新建私有配置及受审运行计划将容量调整到 **100,000,000 字节**，分为 12×8,000,000＋4,000,000 字节共13段。在上述 ChatGPT Web profile 中，13段均实际原生收件；每段先独立测量、持久化和公开，再在后一次调用接收，重复段追加0、新对象恢复、最终整件 SHA、ZIP CRC、安全解包及8×8 RGBA PNG实际显示通过。源端14个资源槽（helper＋13段）各完成一次实际读取，取消后实际快照关闭；旧任务、账本、schema、仓库PIN及身份保持。核心冻结快照内文不回填，当前容量状态由本索引记录。

本次只补 **13项定向检查和23项既有工具回归**，没有重跑763项全套或逐档重测30/50/70 MB。认证SDK的100 MB新资格按获批的额外RSS上限 **256 MiB** 通过，实测额外峰值约180.7 MiB；此前两个128 MiB失败及一次无效采样保留，没有改写为通过。原生期间30秒离散观察到的额外RSS最高约73.2 MiB，不据此声称捕获所有瞬时峰值。该资源目标是验收阈值，并非OS强制内存限制，也不宣称已解决原内存现象。核验窗口内另有两条无法归属的历史读取权限拒绝和3条并发上限WARNING，调用者与因果未确定；本轮14个文件资源槽的匹配完成记录均成功，不承诺全局零错误。

根目录 [`rehearse_progressive_release.py`](../tools/rehearse_progressive_release.py) 新增 `--tier-bytes`，默认仍为30,000,000；`--rss-profile capacity100-256m` 仅允许精确100,000,000及 `--allocator-profile system-default`。后者只对子进程环境副本移除 `MallocNanoZone`，应与实际目标运行环境一致，默认仍继承环境并使用128 MiB门。新 [`render_capacity_acceptance.py`](../tools/render_capacity_acceptance.py) 校验独立源哈希与分片几何，复用固定loader和一次公开的A/B控制源码；生成提示本身不构成原生收件证明。

此前30 MB基线的 `.2` 完整套件 **763 项通过**，并完成真实 Linux UID0→非 root UID 的隔离接收、认证 SDK/重启/inspection 回退演练。在一个独立配置的 **ChatGPT Web / GPT-5.6 Sol / Chat / High** 环境中，实际接收并重组 30,000,000 字节合成 ZIP，四段为 8,000,000 / 8,000,000 / 8,000,000 / 6,000,000 字节；独立验证各段和整件 SHA、重复段追加0、新对象恢复、ZIP CRC、安全解包及 PNG 实际显示。每段先单独完成测量、持久化和公开，再由另一次调用接收；不使用只在接收后汇总打印的早期运行作为严格验收证明。

随后完成一次受控 origin 服务冷启、新认证健康、旧读取回归及全新小件原生验收，旧任务事实、schema、账本和身份配置保持。三阶段实际 metrics 在健康签收后 22.545 / 356.053 / 727.515 秒采集，首末跨 704.970 秒；不是 exact 0/5/10 分钟。小件源端在中间采样点后约24秒关闭，末点前已确认释放。正式三阶段未见新增审计或服务日志错误；额外尾查的未归属拒绝和一次重试后恢复的工具错误及其原错误体保全缺口仍保留，不据此承诺长期或全局零错误。

上述结果分别签收同一已验 profile 的30 MB基线和新增 **100 MB 原件导出**。旧单次出口仍为12,659,780字节；50/70 MB未单独做原生验收，其他host/client/profile及实际整机重启不由这些结果证明。新通道默认关闭，原模板容量仍为30 MB；启用100 MB须create-only新私有配置并重新绑定运行计划，不能原地改写已绑定配置。视频/PSD等作为不透明字节传输，不据ZIP样本声明其内容解析能力。合成样本可用快照中的 [`generate_progressive_fixture.py`](0.4.4-progressive.2/tools/generate_progressive_fixture.py) 重建；实际样本、原始回执、机器目录、身份、账号授权和审计留在操作者私有环境。

| progressive.2 固定包/资产 | SHA-256 |
| --- | --- |
| candidate | `9875f50d20aef72e39cf90c10c28d82fa433d9cddcdfcfaaa1f0efa4e303b9db` |
| inspection rollback | `9386edb6d13ceefd33f644c3ac0c2c3c555dd9aeee71fe0f132139c8d333c852` |
| helper / 57,452 bytes | `fbe30b9e3ed604e246f9fa559524780ea7c03eec254fcae6e34faecc1d1662f7` |
| 唯一 loader / 10,050 bytes | `5a539432ae8796ee880ae8a3c128e18718991233a239e8133eec7b55091150cc` |

以下保留兼容基线。`0.4.3-context.4` 在 macOS 上完成 563 项测试，增加受限的已完成任务历史回执匹配：同一调用者/请求键、相同目标与已绑定哈希和长度，且完成、发布、持久性、验证、写者退出、epoch及目标权限均通过时，可返回明确嵌套的原任务回执；不重新接收、验证或批准第二个来源引用，不创建任务或改写旧事实。

[`0.4.3-context.3`](0.4.3-context.3/README.md)是该兼容变更的基线，540 项测试通过。私有保护和仓库 pin 使用卷 UUID、文件 ID 与整数创建时间作长期身份，保留运行时设备号和 inode 检查；历史记录严格解析上限为 12 MiB，worker 的 256 MiB 与缓存的 128 MiB 限制保持。现有任务保留原事实，不自动重绑失败授权。

[`0.4.3-context.2`](0.4.3-context.2/README.md)是上述身份修复的基线，532 项测试通过；`.3`仅增加历史记录大小兼容及对应测试。两版均包含 plan/SHA 绑定的显式本地迁移和 origin 切换工具，需按本机已批准计划执行，不能以构建或 clone 代替身份采纳、运行状态、原生文件消费及实际整机重启验收。当前验证平台为 macOS，未据此声明其他平台通过。

| 修复包 | 完整内容指纹 SHA-256 |
| --- | --- |
| context.4 candidate | `8cc577bca45113bc3eaf5bd3010fa32981f6013a4e1684e8c30808449c248340` |
| context.4 compatible rollback | `cd4dd058e7f101ab452358046fa90c66dd4ce07223742620298bb31fcec86727` |
| context.3 candidate | `7d0c35081e2065ef66ee02fb30d87f64055e75ec5a46da63a433ce3bae141b15` |
| context.3 compatible rollback | `c4e88a7940e40b50ba3fcd11aebbda14e376aeab219f2a9a48dfc3013fb7087a` |
| context.2 candidate | `cb6b1d6f18b045559ec63b2f71587686610c8d957de635332774eb9d8c6cc3a5` |
| context.2 compatible rollback | `1f4ad161d41d319ac12f7e79335a799db885a7db124d921d7b3011935e83d28a` |

每版使用各自 BUILD_SPEC.json 的明确白名单构建并核对指纹。以下保留 `0.4.3-context.1` 原件读取基线的说明及验收范围，不能把其历史客户端结果自动算作新版本验收。

`0.4.3-context.1/` 在固定的 `0.4.2-files.1` 上增加默认关闭的原件读取。新增 `find_files`、`export_file`、`get_file_export_status`，沿用明确授权的 repo/worktree、敏感保护和既有16工具。归档不等于自动部署；clone 不继承本机目录、仓库身份、账号、会话授权或云端连接。

仅实现认证 MCP ResourceLink / resources/read 这一条交付路线。实测 ChatGPT Web / GPT-5.6 Sol / Chat / High：小 ZIP、12,659,780 字节 ZIP 的实际接收、原生哈希、解包和看图通过；未知扩展名合成样本也通过。Pro、视频和交互浏览没有据此获得已验证结论。原件上限12,659,780字节，默认一次完整资源响应；详细配置与失效恢复见 [原件读取说明](0.4.3-context.1/ORIGINAL_FILE_EXPORT.md)。

源码83文件包含原25个测试文件及11个新增回归文件，共448项合成测试通过。测试只在临时合成目录中运行，仓库不保存验收原件、真实配置、凭据、个人目录或原始对话。源码 development marker 用于本地测试；构建器另生成 candidate / rollback marker，不要直接运行归档目录来代替发行包。

## 本地验证

需要 Python 3.12 和按快照 requirements.lock 准备的隔离环境；当前验收平台是 macOS arm64。

```sh
cd versions/0.4.4-progressive.4
python -B -m unittest discover -s tests -v
```

## 复现固定包

在快照目录使用尚不存在的输出路径。构建不运行服务，也不修改机器授权：

```sh
python -B - /absolute/path/to/new-release-pair <<'PY_BUILD'
import json
from pathlib import Path
import subprocess
import sys
spec = json.loads(Path('BUILD_SPEC.json').read_text())
command = [sys.executable, '-B', 'tools/build_file_release.py',
           '--source', '.', '--output', sys.argv[1],
           '--snapshot-id', spec['snapshot_id']]
for path in spec['include']:
    command.extend(['--include', path])
subprocess.run(command, check=True)
PY_BUILD
```

| 包 | 完整内容指纹 SHA-256 |
| --- | --- |
| candidate | `4ffb382ef797dbe6bbe1cb1eab3f8e5ce5cf12e6166d256aeb41ecb8dd1849a9` |
| compatible rollback | `d6bfb55d2fbaa53fc25da83406fa29ee9b30961b7be41651ec4102398ed9fafc` |

执行 `python -B tools/build_file_release.py --verify /absolute/path/to/package` 并独立比较完整指纹。两包只包含38个明确选择文件，加生成的 marker / launcher；manifest 与上述摘要不是数字签名。

## 部署与回滚边界

使用全新、经过核对的运行副本，保留不可变归档包。配置留在私有位置，现有 Cloudflare 入口的审计写在运行副本 `work/`，运行产物与载荷指纹分开核对。不得用 `deployment/manage_services.py install/stop` 进行 origin-only 切换，它会同时操作源和隧道。

原件出口独立显式配置，复用已初始化的私有保护及暂存根；不迁移保存数据库，不自动开启写回，不扩大项目或历史范围。发布前确认旧源和相关子进程真实退出，再启动候选并刷新原连接定义。未确认退出时隔离，不盲目接管。

本兼容回滚包关闭新原件出口和新文件写入，保留私有保护、历史/文本读取及已有任务和发布事实的只读检查。实际执行回滚须遵循当次明确授权，不由归档或构建自动触发。

## 历史快照

`0.4.2-files.1/` 保留原字节，含原件后台保存与兼容检查回滚，其 candidate 指纹为 `5a9ee7e1ed2c1c811384b79e374133b52a6e33e64db80f59d6cb212bfa835982`、rollback 为 `2af308177c4b85c8df6a2e8290624575fa962cd9fbede740ff8c50ccd6faddc4`。历史事实不用于推定当前机器已运行该版本。
