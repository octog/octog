# octog 配置参考

简体中文 | [English](CONFIGURATION.md)

本文汇总当前二进制真实读取的配置入口。它不扩展能力，也不把 HTTP 不可达模块写成用户入口；
安全语义以 [PROJECT_SPEC.md](PROJECT_SPEC.md) 为准，生产 HTTP 行为见 [API.zh-CN.md](API.zh-CN.md)。

## 配置入口

| 配置面 | 入口 | 说明 |
| --- | --- | --- |
| 主服务环境变量 | `OCTOG_*` | 由 `src/bootstrap/config.rs` 的 `Config::from_env` 加载 |
| Signal / Notification Policy / Evolution / agent defaults | `OCTOG_SIGNAL_SOURCES_FILE` 指向的 YAML | 按单个严格 YAML 文档解析；未知键、缺失键或类型错误在启动前拒绝 |
| Supervisor | `octog-supervisor run|anchor --config <file>` | 一份严格 YAML 文档：顶层为 `supervisor` 映射，可选 `probe` 子映射；不提供 TOML 兼容层 |

示例模板见 [config/octog.example.env](../config/octog.example.env)。仓库不提供完整生产配置；
没有认证和 TLS，不要把服务暴露到公网。

## 环境变量

### 基础服务与 Agent 校验

| 变量 | 默认 | 语义 |
| --- | --- | --- |
| `OCTOG_DATA_DIR` | `~/.octog/workspace` | 运行数据目录。建议使用绝对路径。显式设置的相对路径按进程当前工作目录解析。需要使用默认值时，如果找不到绝对路径形式的用户主目录，服务启动失败。 |
| `OCTOG_HOME` | `~/.octog` | `octog agents validate` 在 `$OCTOG_HOME/plugins` 中查找用户插件。未设置或值为空时使用默认值。相对路径按进程当前工作目录解析。此设置不影响 `OCTOG_DATA_DIR`。 |
| `OCTOG_SERVICE_BIND` | `127.0.0.1:8080` | HTTP 监听地址。默认是 loopback；代码不拒绝非 loopback 值，部署必须显式保证 loopback-only |
| `OCTOG_SERVICE_SHUTDOWN_TIMEOUT_MS` | `10000` | 优雅停机预算，必须大于 0。完整停机最长约为该值的 3 倍 |
| `OCTOG_BOOT_ID` | 随机生成 | 32 位十六进制 boot identity。Supervisor 可注入；普通部署无需设置 |
| `OCTOG_COMMIT` | 编译期注入，缺省 `unknown` | `/healthz` 报告的构建提交。Supervisor 的预期身份检查要求它是 40 位小写十六进制 |

**仅限开发（debug 构建）：`OCTOG_DEV_UNATTESTED_BRAIN=1`** 允许一次 `octog run` 在 brain 因
`attestation-failed`（pinned bridge 未应答 `_meta.octog` manifest 契约）被拒绝时继续执行
（RFC 0057 2027-01-02 修正案）。该变量只存在于 `cfg(debug_assertions)` 构建；release 二进制既不读取
它，也不包含这个字符串。被跳过的只有 manifest 应答：pinned 版本、artifact 身份、isolation claim
校验以及 `DenyAllTools` + PEP 限制仍然生效；运行报告打印 `"brain_readiness": "unattested-dev"`
（绝不打印 `true`），每条根 Task 事件和 admission snapshot hash 都带
`admission = "unattested-dev"`，且这样的运行永远不是 Phase 23 验收证据。此路径没有配置文件键。

上述两个默认值中的 `~` 取第一个可用的用户主目录绝对路径。Windows 先检查 `USERPROFILE`，再检查
`HOME`。POSIX 先检查 `HOME`，再检查 `USERPROFILE`。如果找不到绝对路径，校验命令会跳过默认用户插件目录。

### 双引擎与模型提供方

引擎 ID 必须是 `<acp|llm>:<name>`。默认路由由 `OCTOG_ENGINE_CHAT` 与 `OCTOG_ENGINE_TASK` 决定；
未设置时使用内置默认值。模型提供方是可选的：只给 endpoint 或只给 model 都会在启动前拒绝。

| 变量 | 语义 |
| --- | --- |
| `OCTOG_ENGINE_CHAT` | Interactive Track 首选 Engine |
| `OCTOG_ENGINE_TASK` | Background Track 首选 Engine |
| `OCTOG_ENGINE_FALLBACK_CHAT` | Interactive Track fallback |
| `OCTOG_ENGINE_FALLBACK_TASK` | Background Track fallback |
| `OCTOG_LLM_BASE_URL` / `OCTOG_LLM_MODEL` | Interactive Track 模型提供方，两者必须一起设置 |
| `OCTOG_LLM_TASK_BASE_URL` / `OCTOG_LLM_TASK_MODEL` | Background Track 模型提供方，两者必须一起设置 |
| `OCTOG_LLM_PROVIDER` / `OCTOG_LLM_TASK_PROVIDER` | 只允许 `openai` 或 `openai-compatible` |
| `OCTOG_LLM_API_KEY_ENV` / `OCTOG_LLM_TASK_API_KEY_ENV` | 存放 API key 的变量名；不能在 octog 配置里放 key 值 |

被 `OCTOG_LLM_API_KEY_ENV` 或 `OCTOG_LLM_TASK_API_KEY_ENV` 命名的变量必须真实存在于进程环境中。
在 Supervisor 下运行时，它们和这些选择器本身都必须显式列入 `child_env`；漏掉会导致子进程没有
模型 Engine，而不是静默使用空 key。

## Signal、Notification Policy 与 Evolution 文件

设置 `OCTOG_SIGNAL_SOURCES_FILE` 后，octog 从一个 UTF-8 YAML 文件读取三个严格配置面。文件可以只包含
其中一部分；`evolution` 映射存在时，对应能力才会装配到 Composition，但仍然没有 HTTP 入口。

### `signal_sources`

| 字段 | 适用 kind | 语义 |
| --- | --- | --- |
| `id` | 全部 | 必填、唯一、经过验证的 source 标识 |
| `kind` | 全部 | 只允许 `directory` 或 `feed` |
| `root` | `directory` | 必填目录根 |
| `feed_url` | `feed` | 必填 HTTPS feed URL |
| `urgency` | 全部 | 可选 `normal`（默认）或 `urgent` |
| 目录限额 | `directory` | 见源码常量；轮询、文件数、大小、深度和总字节数都有上限 |

未知字段不会被视为扩展点；跨 kind 使用错误字段也会拒绝启动。

目录源的 `max_files_per_poll` 只统计成功计算哈希的文件，包括空文件（RFC 0229 §2）。
跳过的文件不占用这一额度，但计入目录枚举上限 `max_dir_entries_per_poll`，跳过前已读取的字节也计入
`max_total_bytes`。超过枚举上限时，本轮轮询返回 `TooLarge`，不提交任何状态。

目录扫描跳过候选文件后，断点会越过该路径，本轮清单不记录该文件，也不发送信号。
若文件可在新一轮预算内读完、仅本轮剩余预算不足，则留待续扫。续扫完成后的下一次全量扫描
会重新检查跳过的路径。可通过跳过计数排查文件持续超过单文件限额等问题。
轮询取消或读取不可靠时，保留上一次成功轮询的计数和断点。

### `notification_policy`

所有字段可选，但一旦出现就按 RFC 0246 校验：`threshold`、`min_delta`、`normal_delta`、
`urgent_delta`、`dismiss_penalty`、`cooldown_secs`、`daily_quota`、`priority_cap`，以及
`notification_policy.quiet_hours` 的 `start`、`end`、`utc_offset`。时间和 UTC 偏移必须是规定格式，偏移范围
有限制。畸形 quiet gate 在 watcher 启动前失败。

### `evolution`

`evolution`、`evolution.tool` 和 `evolution.core` 的完整契约由 RFC 0268 固定。关键运行规则：

- 四个根路径都必须相对 `OCTOG_DATA_DIR` 且解析后仍严格位于数据目录内。
- `worktree_root` 额外要求向上找不到任何 `.git`；因此 data directory 不能放在源代码仓库内。
- `evolution.core.stable_commit` 必填且是 40 位十六进制；`allowed_paths` 必填、非空且禁止覆盖
  Supervisor 路径。
- Skill 写入 `skills_dir`；Tool 注册表写入 `tools_registry`；Core 使用 `worktree_root`。
- 这些能力只通过 Composition 专用访问器使用，没有 HTTP 入口或自动触发器。

完整字段、默认值、失败语义和审计边界见
[docs/rfcs/0268-phase21-controlled-evolution.md](rfcs/0268-phase21-controlled-evolution.md)。

### `agent_defaults`

`agent_defaults` 配置声明式 agent 及其派生的子会话。已有键为 `agent_dir`、`workspace_plugin_paths`、
`standing_authorization_purpose`、`standing_authorization_tools` 和 `standing_authorization_ttl_secs`；
下列四个 `worker_provider_*` 键把模型提供方绑定到子会话 bridge
（[octog/octog#156](https://github.com/octog/octog/issues/156)，RFC 0006 §2.6 第 4 条修订）。

| 字段 | 语义 |
| --- | --- |
| `worker_provider_codex_api_key_env` | 存放 `acp:codex` bridge worker API key 的宿主变量名 |
| `worker_provider_codex_base_url_env` | 存放 `acp:codex` bridge worker base URL 的宿主变量名 |
| `worker_provider_claude_code_api_key_env` | 存放 `acp:claude-code` bridge worker API key 的宿主变量名 |
| `worker_provider_claude_code_base_url_env` | 存放 `acp:claude-code` bridge worker base URL 的宿主变量名 |

```yaml
agent_defaults:
  worker_provider_codex_api_key_env: OCTOG_PROVIDER_CODEX_KEY
  worker_provider_codex_base_url_env: OCTOG_PROVIDER_CODEX_URL
```

每个值都是宿主环境变量的**名称**，绝不是 key 或 URL 本身。

- **作用域**：仅限子会话。brain 会话保留自己的提供方路径；这些键永远不会到达 brain。绑定按 bridge
  生效：同一 bridge 上的所有 worker 共用同一绑定。plugin harness 不在覆盖范围内。
- **目标映射**由 octog 固定、不可配置：`codex` → `OPENAI_API_KEY` + `OPENAI_BASE_URL`
  （URL 写入隔离的 `CODEX_HOME/config.toml`，从不写入子进程环境）；`claude_code` → `ANTHROPIC_API_KEY` +
  `ANTHROPIC_BASE_URL`。目标白名单不变。
- **fail-closed 校验**：已声明的绑定必须在启动时解析成功，且早于任何 bridge 进程启动（含 brain
  probe）。key 与 URL 必须成对声明；每个名称必须位于 `OCTOG_PROVIDER_*` 命名空间；被引用的宿主变量
  必须已设置且非空；URL 必须是带 host 的绝对 `http(s)` 地址，不含 userinfo、query 或 fragment，且除非
  host 是字面 loopback 地址（`127.0.0.1`、`localhost`、`[::1]`），否则必须是 `https`。启动失败时返回
  指明 bridge 与字段的配置错误；错误信息绝不包含 key 或解析后的 URL。
- **未声明**保持现有行为：子进程启动时不带 key 或 endpoint，要求认证的 bridge 会拒绝会话。这是
  #156 之前的行为，不是启动错误。
- **授权独立**：提供方可解析不等于授予派发授权。派发子会话仍需要 `purpose: implement` 的常设授权。

### `mcp.servers`

`mcp.servers` 声明 brain 可以调用的外部 stdio MCP 服务器（D-T8，
[octog/octog#173](https://github.com/octog/octog/issues/173)；RFC 0006 §2.5）。列表默认为空，现有部署不受影响。
拉起一个可执行文件属于部署信任决策，因此该配置只存在于设置文件，永远不会出现在 agent 声明中。

```yaml
mcp:
  servers:
    - name: docs
      command: node
      args:
        - /opt/docs-mcp/server.mjs
      env:
        DOCS_ROOT: /srv/docs
```

| 字段 | 语义 |
| --- | --- |
| `name` | 必填、唯一、合法的 MCP 标识符；`brain`、`octog`、`sys` 为保留名 |
| `command` | 必填可执行文件；由宿主按工具调用同样的方式解析 |
| `args` | 可选参数列表 |
| `env` | 可选显式环境变量；其余变量一律清空，仅保留宿主允许列表 |

- **发现（D1）**：组装时 octog 对每个服务器枚举一次（`initialize` + `tools/list`，在时间、分页数、
  工具数、schema 大小和描述大小上都有界），校验每个工具名与 schema，并在进程生命周期内冻结目录。
  brain relay 的 `tools/list` 随后提供六个 `sys_*` 工具加上 `mcp__<server>__<tool>` 条目；两个固定版本的
  bridge 均按需惰性发现。无法枚举的服务器（不可达、停滞、超限、格式错误）会让启动以指明该服务器的
  配置错误失败；不会在后台重试。
- **执行**：每次 `mcp__*` 调用仍然经过唯一的受治理边界（授权 → `Executing` → 上游 → 终态回写）。
  上游服务器按调用拉起，使用与枚举相同的清空环境，调用结束后停止。
- **直接挂载已关闭（D3）**：Phase 23-D 中没有任何外部服务器有资格直接挂载。任何
  `SessionOptions.mcp_servers` 条目（包括 `ReadOnlyLocal`）都会在 `session/new` 之前被拒绝，原因指明
  该延后决定；`readOnlyHint` 等服务器注解只是自述，不能证明任何事。只读直接挂载在有证明机制之前
  保持延后。
- **不可信文本**：上游的名称、描述和 schema 都是不可信输入。描述只作为工具描述传给 brain，绝不会当作
  指令执行；schema 原样提供，仅由上游服务器解释。
- **无动态刷新**：目录按进程冻结；不处理 `tools/list_changed`。
## Supervisor 配置

`run` 和 `anchor` 共用同一份配置文件。生产示例与逐字段说明见
[DEPLOYMENT.zh-CN.md](DEPLOYMENT.zh-CN.md)「进程 Supervisor」。摘要：

- 必填：`managed_root`、`checkout`、`child_command`、`bind`；`run` 还需要可执行的
  `rebuild_command`。
- `bind` 必须等于转发给子进程的 `OCTOG_SERVICE_BIND`。
- `child_env` 是子进程唯一白名单。Windows 默认额外注入 `SystemRoot`；`OCTOG_SUPERVISOR_*` 永不转发。
- 被选择器命名的 key 变量必须与选择器一起列出；否则对应配置不会到达子进程。
- 路径不得包含空格；Windows 上 `.cmd` / `.bat` 不会被解析，需要写完整可执行文件路径。
- 在受管检出内并发编辑不受支持。

## 错误定位

配置错误只输出键名、字段名和脱敏原因，不输出路径值、凭据或请求体。常见退出码与处理步骤见
[TROUBLESHOOTING.zh-CN.md](TROUBLESHOOTING.zh-CN.md)。主服务退出码 `2` 表示配置加载或校验失败。
