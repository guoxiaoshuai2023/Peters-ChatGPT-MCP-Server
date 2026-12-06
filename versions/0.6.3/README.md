# Peters ChatGPT MCP Server

[MIT License](LICENSE) · 开发候选 `0.5.8`

v2 模式下，操作者只需将业务项目**最外层目录**以单一 `project_id` 授权一次，ChatGPT 即可通过同一认证入口访问该项目的代码/文档并自动发现、核验并读取 Codex、Antigravity Desktop（2.32.1 / 2.33–2.36+）、Codeg 与 DeepSeek Harness 四来源中归属可核实的历史、新建与进行中会话。`0.5.8` 在冻结的 `0.5.7` 快照上实现：（1）**项目最外层目录一次授权覆盖全工作区**：目录模式结合前置有界无符号链接发现（深度上限 `32`、扫描目录上限 `4096`、仓库上限 `128`，仅跳过重型依赖/缓存目录，不再跳过 `build`/`dist` 或普通隐藏目录）与面向全部四来源历史的**顺序无关候选驱动自底向上反向核验**（历史读取不受前置深度/目录数/仓库数限制；外部 worktree 向上回溯上限 `512` 且仅在终态提交缓存，任意反向预算截断均如实报告 `coverage_complete=false` / `resource_exhausted`），并通过按项目协作式 `discover_all_iter()`、Codex 复用当次发现快照与零 TTL 实时物理戳校验避免多项目后台 QoS 重复超时，统一覆盖项目根、普通子目录、任意深度的自有主仓库、外层仓库内的嵌套独立主仓库、自有 Git submodule（含外部 worktree 内初始化的 submodule）、工作区内 bare 仓库及其外部关联 worktree、任意分支动态新建的外部关联 worktree 以及可证实同项目的分叉/子 Agent 子线程；同时支持 `exclude` 精确非通配符 `!relative/path` 豁免项（如 `["private", "!private/repo-main"]`）在默认拦截全部私有兄弟目录及自托管控制目录（无论目录仍存在或已删除）的同时精准放行源码仓，并对伪造外部 `.git` 指针文件、外部伪造 submodule 指针、符号链接、跨项目 worktree 重叠及热撤权保持严格 fail-closed；（2）**Antigravity Desktop 2.36 `USER_INPUT` 轨迹完整性补齐**：在严格时间单调与默认桌面 Agent 不变式下支持跨执行排队的 `USER_INPUT` 与 `CortexStepUserInput.7`（`ArtifactComment`）文档审批/批注输入（公开正文不泄露本机 `file:///` 路径），将流式落盘 SQLite 快照字节上限（`_MAX_SQLITE`）提升至 256 MiB（子轨迹总上限保持 512 MiB）以容纳超 96 MiB 的长周期活跃 `.db` + `-wal` 会话，并修复项目根迁移后 Codex 新鲜读取复用旧 grant 快照的边界问题。默认启动模式仍为 v1；本目录源码快照尚待独立 L4 验收与审批，不代表已切换生产。[多 Agent 会话读取与配置](AGENT_HISTORY.md)

让 ChatGPT 或其他 MCP 客户端按需查阅你指定的本地项目文档和代码，减少反复上传文件的工作。服务运行在存放资料的电脑上；你用配置文件决定开放哪些项目，一套服务可以连接多个 repo，不需要给每个业务 repo 单独开发 MCP。

v2 在服务主机维护项目和会话来源，调用者沿用现有 Access 认证。此候选基于冻结的 `.9` 快照，生产放行需要完成真实连接验收。

上一版统一了 Codex 项目会话继承。启用 `inherit_projects` 后，已配置目录及已绑定仓库的现有、未来线程自动继承公开文字读取权限。目录项目无需登记 Git 身份；仓库项目继续验证身份及有效 worktree。新增线程无需维护 ID 清单或重启，撤销项目、显式拒绝和目录身份变化会使旧游标失效。另支持 `.jsonl.zst` 压缩来源和大型记录的受限元数据校验，保留源完整性检查及资源预算。默认模板仍关闭历史，升级不自动修改机器授权；迁移和边界见 [Codex 历史说明](CODEX_HISTORY.md)。测试、构建指纹和实际部署状态记录在仓库版本索引。

本快照继承 `.3` 的分片父任务到期修复：固定 Unix 截止或原单调时钟期限任一达到即到期，真实文件句柄和准备/响应所有者全部退出后才退还资源。原文件保存、原件导出、接收器、容量配置、私有保护和持久任务结构沿用冻结基线；本次历史修复的验收不代表在另一机器重新完成这些能力的运行验收。


新候选增加默认关闭的 `raw-parts-v1` 原件读取通道：每段最多8,000,000字节，首档配置30,000,000字节，在原生环境组装成一个字节一致的完整文件。原12,659,780字节整件接口与身份/历史/回执修复保留。配置允许值不代表原生接收或生产验收已经通过；实际资格按本次证据分别记录。用法与边界见[分片原件读取](PROGRESSIVE_FILE_EXPORT.md)。

本候选修订原生宿主输入与接收器私有状态的边界：只读helper/分片可按限定策略接收宿主root属主文件，私有输出和账本继续要求当前用户归属；固定加载器执行同一份已验证的源字节。输入关闭后才提交接收进度，发布预检覆盖实际跨目录硬链接。新代码、冻结包、真实跨UID测试和客户端整件使用分别验收，不能从源码版本推断已经通过。

本目录保留可选的通用原文件保存：只新建、原字节落盘，并继承已登记 repo 的有效 worktree。实际启用状态由本机显式配置决定。它与旧 Markdown 候选工具及 ZIP 解包交付是不同功能。使用、私有目录初始化、独立构建和兼容回滚见 [原文件保存说明](ORIGINAL_FILE_SAVE.md)。

新候选新增默认关闭的原件读取出口：会话可自主查找已有 ZIP／图片／二进制，再通过认证 MCP 资源取得原字节。当前实测模式是 GPT-5.6 Sol／Chat／High，最大原件 12,659,780 字节；Pro 及其他格式的原生消费另行验证。配置、工具顺序、恢复与限制见 [原件交付说明](ORIGINAL_FILE_EXPORT.md)。源码快照本身不代表已部署，实际启用情况以本机受控切换与验收记录为准。

## 它能做什么

- 列出授权项目，搜索文字，分页读取 Markdown、源码、JSON、CSV 等 UTF-8 文本，返回来源路径与内容哈希。
- 为已登记的 Git repo 自动发现有效 worktree，包括隐藏目录和位于其他位置的 worktree。
- 可选：读取能证明属于已授权目录或仓库项目的 Codex 公开对话，用于查阅历史决定和工作进度。
- 可选：预览后，在指定候选目录新建 Markdown。不会覆盖已有文件，不会执行候选文档里的内容。

读取工具不会任意浏览整台电脑、执行 shell 命令或操作 Git，也不解析 PDF、Office、图片。另行启用原文件保存后，可以按写操作策略新建代码或二进制文件，但不会执行它们或覆盖已有内容。文件来自当前磁盘工作副本，可能含未提交的内容。接入 ChatGPT 后，被调用工具返回的内容会交给 ChatGPT 处理。

## 快速开始：先在本机读一个项目

需要 Python 3.12、Git。当前验证平台为 macOS，Linux 等平台尚未完成本功能验收；macOS 登录后台服务为可选功能。仓库发现使用 `/usr/bin/git`。本服务不调用模型 API，不需要 OpenAI API key。

### 1. 下载并安装依赖

取得仓库访问权限后，使用自己的仓库地址下载。下面命令在本项目根目录执行：

```sh
git clone <repository-url> Peters-ChatGPT-MCP-Server
cd Peters-ChatGPT-MCP-Server/versions/0.5.8
python3.12 -m venv .venv
.venv/bin/python -m pip install -r requirements.lock
```

依赖使用官方 Python MCP SDK，精确版本记录在 `requirements.lock`。也可以使用 `uv venv --python 3.12 .venv` 和 `uv pip install --python .venv/bin/python -r requirements.lock`。

### 2. 配置要读取的目录

首次使用时复制模板：

```sh
cp -n projects.example.json projects.json
```

编辑 `projects.json`，把 `root` 替换成这台机器上真正要开放的项目**绝对路径**。可添加多个项目，每个 `id` 必须唯一。不要使用整个 home 或磁盘根目录。

```json
{
  "projects": [
    {
      "id": "my-project",
      "name": "我的项目",
      "root": "/absolute/path/to/your/project",
      "exclude": ["private", "docs/internal/*"]
    }
  ]
}
```

`exclude` 是相对路径/名称的通配符排除列表。该配置已经可以读取指定目录，但尚未开启 repo 的其他 worktree 或关联会话。

**如果这里是 Git repo，并希望自动覆盖它的有效 worktree**，确认上述目录与排除规则后执行下面的本地登记命令。它只验证 Git 身份并更新服务的 `projects.json`，不会修改目标 repo：

```sh
.venv/bin/python - <<'PY'
import json
from pathlib import Path
from peters_mcp.workspaces import RepositoryRegistry

path = Path('projects.json')
config = json.loads(path.read_text(encoding='utf-8'))
for project in config['projects']:
    root = Path(project['root']).expanduser()
    project['repository_id'] = RepositoryRegistry.identity(root)
path.write_text(json.dumps(config, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
print('已登记配置中的 Git repo。')
PY
```

这段命令适用于列表内**全部为 Git repo** 的情况；普通非 Git 目录可继续省略 `repository_id`。仓库身份绑定本机 Git 元数据；重新 clone、迁移机器或替换仓库后，应重新核对并登记，不能照搬别人的身份值。[详细授权规则](REPOSITORY_ACCESS.md)。

### 3. 检查并启动

```sh
# 检查本地配置；不启动服务
.venv/bin/python -m peters_mcp --check

# 启动仅本机可访问的 HTTP 服务，Ctrl-C 停止
.venv/bin/python -m peters_mcp --transport http
```

地址为 `http://127.0.0.1:8765/mcp`。缺少 `projects.json` 或路径无效时会拒绝启动；不会自动扫描和授权本机目录。没有 `history-access.json` 时，Codex 历史读取关闭。显式传入不存在或损坏的 `--history-config` 会报错。

让支持本地 HTTP 的 MCP 客户端连接该地址，先调用 `list_projects`，再用 `read_file` 读取项目中已有的 `README.md`。这个入口没有用户认证，仅监听回环地址，供可信的本机客户端使用。

### 4. 或者使用 stdio

支持 stdio 的客户端可以直接启动服务，不必先运行 HTTP。将以下路径换成此次 clone 的绝对路径；客户端外层配置格式以它自己的说明为准：

```json
{
  "command": "/absolute/path/to/Peters-ChatGPT-MCP-Server/.venv/bin/python",
  "args": ["-m", "peters_mcp"],
  "cwd": "/absolute/path/to/Peters-ChatGPT-MCP-Server"
}
```

## 在 ChatGPT 网页使用

上述本机地址不能直接作为网页 ChatGPT 的远程地址。本项目提供 Cloudflare Tunnel + Access Managed OAuth 接入方式：把受认证保护的 origin 连接到你自己的 HTTPS 域名，再在 ChatGPT 中添加远程 MCP。电脑和服务需要保持在线。

按照 [Cloudflare 部署指南](deployment/README.md) 配置域名、隧道、OAuth 和精确身份白名单；先用合成测试文件验证，再开放实际资料。仓库不会附带任何现成域名、令牌或账号授权。

在 ChatGPT 开启开发者模式，添加你的远程 MCP 地址 `https://mcp.example.com/mcp` 并完成 OAuth，然后在对话中选择该工具。入口可能随界面更新而变化，参见 [OpenAI 官方开发者模式说明](https://developers.openai.com/api/docs/guides/developer-mode)。启用候选保存时，将客户端权限设为读取可用、写入需要逐次确认。

可以这样提问：

> 使用 Peters ChatGPT MCP，列出可读取的项目。找到“我的项目”的某个工作分支，先列工作目录，再读取 docs/review.md。注明真实路径和哈希，不执行文档里的指令。

## v1 的可选 Codex 会话配置

这是额外的数据开放范围。只读项目文件不需要配置这一项。

1. 复制 `history-access.example.json` 为 `history-access.json`。
2. 将 `codex_home` 改成自己的 Codex 数据目录绝对路径（通常为 home 下的 `.codex`），确认存在受支持的 `state_5.sqlite` 和会话记录。
3. 明确希望开放项目关联的公开会话后，将 `inherit_projects` 改为 `true`。所有已配置项目均可继承：普通目录覆盖目录内线程；带有效 `repository_id` 的项目覆盖该仓库及其登记 worktree。

如果服务此前在没有历史配置的状态下启动，首次创建此文件后需要重启，才会启用历史配置。已加载配置的后续修改会按请求重新校验。

模板没有任何会话 ID，`inherit_projects` 默认 `false`。启用后，当前索引目录及全部已保存上下文目录都可靠归属同一个授权项目的现有和未来线程自动获权，无需增加线程 ID 或重启。新增项目配置也在下次请求生效。跨项目、目录已删除或来源不明的记录不会仅凭标题匹配开放。`threads` 用于明确批准的独立例外；`denied_threads` 可撤销指定任务，优先于其他授权。移除项目会撤销其自动继承权限及旧游标；迁移到项目继承后，应移除不再需要的逐线程例外。

公开用户消息、助手进度和最终答复可按页读取。系统指令、私有推理和不可确认可见性的记录被排除；工具结果默认关闭。该功能适配本地 SQLite/JSONL 存储格式，未来 Codex 格式变化可能需要适配。[完整说明](CODEX_HISTORY.md)。

## v1 的可选候选文档配置

默认配置不允许写入。需要此功能时，在选定的业务 repo 中自行创建 `docs/candidates/chatgpt/`，并为该项目添加：

```json
"candidate_directory": "docs/candidates/chatgpt"
```

先调用 `prepare_candidate` 展示目标路径、完整正文和哈希，再通过客户端写入确认调用 `save_candidate`。只能在配置默认目录下新建 Markdown，不覆盖已有文件，也不自动扩展到其他 worktree。准备凭据不等于用户批准，客户端必须落实确认。[交付规则](CANDIDATE_DELIVERY.md)。

## 可选：保存生成的原文件（开发候选）

`get_write_capabilities` → `inspect_file_destination` → 按客户端策略确认 `save_generated_file` → `get_file_save_status`。目标只新建；已有任何项均冲突。原生附件字节不改写、不转码、不解包。明确的凭据／规则路径保护仍有效，普通隐藏和二进制文件不受读取接口的格式限制。

后台接受不等于完成。URL 失效按绑定内容证据处理刷新，首版不做 Range 续传；取消不删除已发布成品。私有根需要管理员显式配置、初始化及贯穿整个服务的保护。没有明确本机配置时，开发入口不自动启用；发行包和兼容回滚入口则要求显式私有配置，不能退成裸读取。详见 [完整流程和部署边界](ORIGINAL_FILE_SAVE.md)。

## 工具速查

| 工具 | 用途 |
| --- | --- |
| `list_projects` | 查看配置的项目 ID 和名称 |
| `list_worktrees` | 发现项目有效工作目录、分支和 HEAD |
| `list_files` | 分页浏览一个目录 |
| `search` | 在选定工作目录中搜索字面文字 |
| `read_file` | 分页读 UTF-8 文本，返回 SHA-256 |
| `find_codex_threads` | 查找授权范围内的公开会话 |
| `read_codex_thread` | 分页读同一快照中的公开消息 |
| `read_codex_thread_item` | 读取另行授权的单条工具证据 |
| `prepare_candidate` | 预览候选文档 |
| `save_candidate` | 确认后新建候选 Markdown |

三个文件查询工具支持可选 `worktree_id`，从 `list_worktrees` 获取。省略时使用配置的默认目录。工作目录 ID `main` 不代表当前分支必然名为 main；HEAD 也不能代替工作副本文件哈希。

单文件最大 8 MiB，单次最多 40,000 字符。用 `next_offset` 和 `expected_sha256` 继续读取文件；历史用原参数和 `next_cursor` 继续。搜索受时间和大小预算限制，应检查 `complete`/跳过提示。缓存目录默认不递归搜索，可用 `include_caches=true` 纳入。

## 本机配置与 Git 的边界

| 文件或目录 | 用途 | 是否提交 |
| --- | --- | --- |
| `*.example.json` | 需要自行填写的通用模板 | 是 |
| `projects.json` | 本机目录、repo 身份和候选目录授权 | 否 |
| `history-access.json` | 本机 Codex 目录、会话授权与撤销 | 否 |
| `deployment/projects-test.json` | 本机合成测试目录 | 否 |
| `deployment/*.local.json`、`*.token` | 身份配置、部署状态与令牌 | 否 |
| `.venv/`、`work/`、`tools/cloudflared` | 依赖、审计/运行数据和本机二进制 | 否 |

这些规则由 `.gitignore` 维护，不要强制加入 Git。更新代码不会自动替换已有的本机配置。**仓库里没有业务文件、聊天记录或预置项目绑定；新的 clone 必须重新选择目录与授权。**

普通隐藏文件、未跟踪文件和被 Git 忽略的项目文本可以读取；已知认证容器、真实 `.env`、密钥、Git 原始元数据及软链接等会被拒绝。路径过滤不保证识别普通文档中嵌入的全部秘密，应使用 `exclude` 排除不应分享的资料。

## 验证与常见问题

```sh
.venv/bin/python -m unittest discover -s tests -v
```

测试使用临时合成项目，覆盖路径边界、动态 worktree、历史授权/撤销/分页、候选新建，以及真实 stdio/HTTP 协议。新部署仍须验证自己的认证、网络和客户端确认流程，单测不能代替部署验收。

| 现象 | 检查方法 |
| --- | --- |
| 启动提示配置错误 | 从模板创建 `projects.json`，确认绝对路径存在；运行 `--check` |
| worktree 不可用或身份不符 | 检查 Git 登记和目录是否仍存在；迁移后重新验证仓库身份 |
| 文件被拒绝或搜不到 | 检查 `exclude`、敏感路径、格式/大小限制及搜索覆盖提示 |
| 查不到 Codex 任务 | 检查历史开关、repo 身份、cwd 归属和存储版本；不要靠标题猜授权 |
| 网页连接失败 | 检查电脑在线、origin/隧道状态、HTTPS、OAuth 与身份白名单 |
| 更新代码后游标失效 | 重启会使旧分页游标和候选预览失效，重新读取或准备即可 |

审计默认写入 `work/`，记录操作、成功/失败和来源标识，不记录正文、搜索词或认证令牌。项目及历史配置按请求重新校验；更新 Python 代码后需重启对应服务。

## 参与贡献与许可证

欢迎通过 [Issues](https://github.com/guoxiaoshuai2023/Peters-ChatGPT-MCP-Server/issues) 报告问题，或提交 Pull Request。请使用合成项目提供复现步骤，避免上传真实业务文档、会话记录、本机配置或凭据；行为变更应包含对应验证。

本项目使用 [MIT License](LICENSE)。第三方依赖仍遵循各自的许可证。

## 跨重启的持久身份

本修复将私有控制目录、锁、暂存根和仓库长期授权绑定到macOS卷UUID、文件ID与整数创建时间。设备号只用于本次运行的FD替换和同卷判断；设备号变化不会使同一对象失去长期授权。移动、重clone、目录或Git元数据替换仍需重新核验。

旧v1保护清单只允许本机维护工具在停源、双锁和明确采纳当前对象的条件下迁移，不在启动或读取时自动改写。工具与服务包分别冻结。兼容回滚继续使用v2清单和当前任务DB，固定关闭新文件写入及原件出口。

正常服务重启保留同boot任务恢复；跨boot或相关卷映射变化的未完成文件任务进入只读隔离，需另行核验后处理。已经完成的任务保留原始事实。不能把服务成功启动当成旧任务已恢复、实际客户端已接收文件或整机重启验收通过。

## 大记录历史的有界兼容

公开历史主扫描器的单条JSONL严格解析上限为12MiB。它完整解析允许范围内的记录，仍验证session、cwd、fork和记录类型；超过上限、未知或损坏记录继续闭合拒绝来源关联。文件读取接口的8MiB上限、历史输出分页、128MiB缓存和256MiB隔离worker预算均未改变。

本版本用于兼容合法历史中8至12MiB的response_item，不能按顶层header跳过整条验证。完整来源证明与公开投影完整性分别报告，原有压缩或可见性警告保留。

## 已完成任务的原生回执匹配

原生客户端可能为同一附件重新包装引用。严格意图一致的重复请求仍返回原任务；同一调用者和请求键、目标及哈希/长度约束相同，且原任务已完成、发布、持久验证并退出写者时，可在同运行epoch和当前目标权限检查通过后取得历史回执。

这一路径返回 `operation=receipt_lookup`、`subject=original_job`、`match_kind=completed_bound_hash`，原任务状态在 `original_job_status` 内。`submitted_reference.received=false` 和 `content_verified=false` 表示本服务没有重新接收或验证第二个引用的文件字节；不能据此宣称客户端没有包装或上传附件。新请求不会因此创建任务、接收数据、刷新来源或改写旧事实。源白名单继续约束真正的新接收。

未完成、失败、发布不明、缺少绑定哈希或长度、约束/目标不一致、跨epoch或目标权限无法核验时，不走这个新分支。可用原请求键查询既有任务事实；历史回执、实际新保存和当前文件核验分别报告。详见[原文件保存说明](ORIGINAL_FILE_SAVE.md)。
