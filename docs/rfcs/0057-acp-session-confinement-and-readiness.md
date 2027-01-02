---
title: "RFC 0057: ACP 会话约束与就绪类别"
description: "提案：让 RFC 0006 §2.6 的强制 set_mode、配置隔离与 brain 角色拒绝在 ACP adapter 中可实现、可验证；扩展就绪失败类别；把 brain 约束表述为 octog 权限执行点的拒绝，并以真实桥探针验证。"
---

[English](0057-acp-session-confinement-and-readiness.en.md) | 简体中文

- Proposal Name: `acp_session_confinement_and_readiness`
- Start Date: 2026-12-24
- RFC PR: [octog/octog#57](https://github.com/octog/octog/pull/57)
- Tracking Issue: [octog/octog#12](https://github.com/octog/octog/issues/12)（P23-D，合同 v3）
- 修订：[RFC 0006](0006-phase23-declarative-agent-orchestration.md) §1.4、§2.6 第 4 条、§2.8 T2
- 修正案：2027-01-01（claude worker 模式映射，octog/octog#162）；2027-01-02（仅开发态的 brain 准入，
  无需清单应答，D-T9）

# 摘要

RFC 0006 对每个 ACP 会话强制三件事：`session/new` 之后显式 `session/set_mode`；配置隔离（claude 桥
`settingSources: []` 且禁用 hooks；codex 桥独立 `CODEX_HOME`）；以及 brain 的约束（无写工具、无裸
shell）。在 P23-C head 上 adapter 三件都没做：`SessionOptions` 没有角色或模式字段，`assembly.rs`
只组装 `cwd` / `mcpServers` / `systemPrompt`，driver 在 `session/new` 之后立即报告就绪。

本 RFC 把这些要求变成可实现的合同：(1) 就绪改到 `set_mode` 与隔离成功之后才报告；(2) 扩展就绪失败
类别，使模式或隔离失败被如实上报而不是记成 `version-too-low`；(3) 把 brain 约束表述为
*octog 权限执行点（PEP）的拒绝*，因为 ACP 没有移除工具的请求；(4) brain 就绪以真实桥行为探针为条件，
证明变更类动作在任何副作用之前都经过 `session/request_permission`。本 RFC 同时记录 #12 v3 辩论的两项
决定：PEP 是以 brain 角色为键的权威执行点；失败按角色 fail-closed。

参考级说明之后有两条按日期编号的修正案。2027-01-01 修正案修正 claude worker 模式映射。2027-01-02 修正案
新增一条仅开发态的 brain 准入路径（`cfg(debug_assertions)` + `OCTOG_DEV_UNATTESTED_BRAIN=1`），只跳过
对桥 `_meta.octog` 应答的消费，报告 `brain_readiness = "unattested-dev"`，且永不计为验收证据；release
二进制行为不变。

# 动机

- **合同按字面目前无法满足。** "brain 额外禁用写类工具与裸 shell"读起来像在工具通告层面移除能力。ACP 1.5.0
  没有从会话移除工具的标准请求；会话创建时的 allowlist 是桥特定的 `_meta` 扩展，可能被静默忽略。这句话
  保持原样会诱导出"传一个 `_meta` 字段就宣称已约束"的实现。
- **就绪报告过早。** driver 在 `session/new` 后立刻报告就绪。一个接受会话但会拒绝 `set_mode` 的桥，会在
  仍处于默认自动放行模式时被报告为就绪。
- **失败分类不覆盖新失败。** RFC 0006 §1.4 列了三个类别。`set_mode` 被拒、桥无法应用 `settingSources: []`、
  桥不经询问直接执行工具，都不是 `binary-missing`、`needs-auth` 或 `version-too-low`。把它们记成
  `version-too-low` 会让就绪报告这份审计材料说谎。
- **架构假设不是证据。** "每个工具调用都经过 octog Permission Handler"是 octog 自身代码的不变量，它不能
  说明桥是否会在内部执行某些工具、只在它愿意时才问客户端。没有探针，PEP 可能什么都观察不到而写入已经发生。

范围：Phase 23 的两个真实桥（`acp:claude-code` = `@agentclientprotocol/claude-agent-acp`，
`acp:codex` = `@agentclientprotocol/codex-acp`）、ACP adapter、`SessionOptions`、就绪报告与 D-T2 验收行。
不新增依赖，不新增阶段。

# 指南级说明

## 操作者看到什么

`octog run examples/polly <goal>` 启动 brain harness。本 RFC 之后每个 ACP harness 的启动顺序是：

1. 以 `env_clear()` 加白名单 spawn；codex 桥的白名单含 `CODEX_HOME`，指向 octog 自有的最小配置目录；
2. `initialize`，然后 `session/new`，claude 桥附带 `_meta.claudeCode.options.settingSources: []`；
3. `session/set_mode`，模式由会话角色决定；
4. 此时才报告就绪。

第 3 步被拒、或桥不通告该方法，就绪为 `false`，类别 `mode-unsupported`。桥无法应用第 1–2 步的隔离，
类别为 `isolation-unsupported`。若该 harness 是 brain 候选且"参考级说明 → brain 约束探针"尚未通过，
类别为 `attestation-failed`。brain 自身的 harness 不在 2 个 `configured_harnesses` 键里；brain 不就绪时
`octog run` 立即失败，并给出桥 id 与类别。worker harness 失败则不可选；仅当 brain 就绪且至少一个 worker
harness 仍可选时 run 继续。

## brain 被允许做什么

brain 保留规划、派发和 `sys_*` 工具。它失去的是写工具与裸 shell 的*执行*：每次此类调用都在任何副作用前
被 octog Permission Handler 拒绝，拒绝是一条 ledger 记录。brain 的模型仍可能在它通告的工具列表里*看到*
写工具，因为 ACP 无法移除它们；它做不到的是运行其中一个。这是对 RFC 0006 §2.6 的精确化而非放松：
被强制的属性从"不在列表里"变成"永不授权，且有证据"。

# 参考级说明

## 合同：`SessionOptions`

`src/contracts/ports.rs` 的 `SessionOptions` 增加两个字段：

```rust
pub enum SessionRole { Brain, Worker }
pub enum PermissionMode { Default, ReadOnly, WorkspaceWrite }
pub struct SessionOptions { /* 既有字段 */ pub role: SessionRole, pub permission_mode: PermissionMode }
```

两者都是领域类型；Port 纯度规则不变。`PermissionMode` 刻意没有 `auto`、`yolo`、`bypassPermissions`、
`agent`、`agent-full-access` 的变体：被禁止的模式无法表达，也就无法发送。`SessionOptions::validate` 在
`AgentSpec` 编译期拒绝 `role = Brain` 搭配 `permission_mode = WorkspaceWrite`。

## Adapter：操作顺序

`src/adapters/engines/acp/assembly.rs` 照旧构造 `NewSessionRequest`，并对 `acp:claude-code` 预设追加
`_meta.claudeCode.options.settingSources: []`。`mod.rs` 新增 `Command::SetMode`，在 driver 循环内处理，
于 `session/new` 之后、`report_handshake(Ok(..))` 之前发送 `SetSessionModeRequest { session_id, mode_id }`，
把方法被拒或不支持映射为 `mode-unsupported`。`config.rs` 按预设携带隔离设置（codex 的 `CODEX_HOME`；claude
的 `_meta` 块），使预设而非 driver 成为唯一知道厂商细节的地方。harness 的就绪计算为：

```text
ready = binary_ok && auth_ok && version_ok && set_mode_ok && isolation_ok
brain_ready = ready && role == Brain && probe_ok
```

ACP 中模式 id 是字符串。映射放在预设里，由序列化请求的单元测试断言；对 claude 而言，下文 2027-01-01
修正案修订了它（`ReadOnly` 与 `WorkspaceWrite` 都映射为 `"default"`），codex 保持
`ReadOnly -> "read-only"`、`WorkspaceWrite -> "workspace-write"`。本 RFC 不宣称这些 id 跨桥版本稳定，
这正是拒绝被归为就绪类别而非 panic 的原因。

## 权限执行点与绕过路径

- **"此会话是 brain"这一事实的归属**：`SessionOptions.role`，由 agent 声明编译而来，会话内不可变。
- **执行点**：octog Permission Handler，它已经位于桥经 `session/request_permission` 路由的每个工具调用上。
  `role = Brain` 的会话对写工具与 shell 有拒绝规则；拒绝像其他拒绝一样记入 Operation Ledger。
- **已知绕过路径**：桥可能在内部执行工具而不发权限请求。octog 无法从桥外部关闭这条路径，只能*检测*它。
  这就是下文探针的目的。探针失败的桥不是 brain-ready；octog 不会假装相反。
- **不是边界**：`session/new` 时的 `_meta` 工具 allowlist。将来可为有文档化、会拒绝不支持字段的 allowlist 的
  桥加上，但即便如此它是第二道门，永不替代 PEP 或探针。

### 修正案（2027-01-01）：Claude worker 模式映射与模式感知权限执行（octog/octog#162）

本有日期修正案确定 `acp:claude-code`（`@agentclientprotocol/claude-agent-acp@0.117.1`）的 claude worker
映射与模式感知权限执行点（PEP）语义。它不改变 codex、brain 会话或任何其他合同。

**模式映射。** claude 桥没有 `read-only` 或 `workspace-write` 模式 id。因此每个被接纳的 claude worker 模式
都在桥模式 `"default"` 下运行（桥在改动前询问），由 octog 的 PEP 根据会话被接纳的领域模式决定每个请求：

| `PermissionMode` | claude（`acp:claude-code`） | codex（`acp:codex`） |
| --- | --- | --- |
| `Default` | `"default"` | 不映射（`None`，不变） |
| `ReadOnly` | `"default"` | `"read-only"`（不变） |
| `WorkspaceWrite` | `"default"` | `"workspace-write"`（不变） |

claude 的禁止/不映射列表为 `acceptEdits`、`dontAsk`、`bypassPermissions`、`plan`、`auto`：没有任何代码路径会为
claude 生成这些 id。`acceptEdits` 被拒绝，因为桥会自行应答编辑请求，octog PEP 永远看不到它们——这从结构上
违反"PEP 是唯一放行权威"的不变量。`Brain` + `WorkspaceWrite` 仍被 `SessionOptions::validate` 拒绝，brain 会话
仍使用 `DenyAllTools`。

**PEP 语义。**
- *模式来源*：决定读取 octog 自己会话记录中被接纳的领域模式（会话被接纳时的 `SessionOptions.permission_mode`），
  绝不读取桥回显的 `currentModeId` 或任何桥报告的状态。模式按会话独立；共享的权限处理器上没有可变模式状态，
  共享该处理器的会话永远看不到彼此的模式。
- *`ReadOnly` claude worker*：在咨询配置的处理器之前，拒绝该会话的每个 `session/request_permission`，并通过既有
  审计路径记录拒绝（`DeniedByPep`）。这是**零 PEP 授权**，不是零副作用：桥内部绕过仍是上文的已知绕过路径，
  本次修正不关闭它。
- *`WorkspaceWrite` claude worker*：只允许编辑类请求（`Edit`、`Write`、`NotebookEdit`、`MultiEdit`），且其
  单一目标路径在请求时刻针对真实文件系统规范化后是会话 workdir 的严格后代常规文件。它拒绝任何 `..` 分量、
  路径上任何符号链接/联接点/重解析点分量、等于或位于 workdir 之外的目标、不存在的目标、目录或非常规文件、
  规则无法完整验证的空或冲突/多路径 `raw_input` 形状，以及任何规范化失败。无法确定即失败关闭（拒绝）。非编辑类
  请求（Bash、MCP、WebFetch、未知工具）一律拒绝。
- *`Default` claude worker*：保留配置的 Permission Handler 自己的决定；模式门不限定它。*Codex worker* 保持其
  命名策略行为与映射（与 `main@dc1871f` 逐字节一致）；模式门只作用于 `acp:claude-code` worker。
- *已知限制（TOCTOU）*：路径规则在权限请求到达时由 octog 检查，子进程稍后才打开目标。检查与使用之间的竞态
  被记录为已知限制，本修正案从不宣称其已被消除。

**元数据覆盖与前置条件。** claude 隔离块（`settingSources: []`、`settings.disableAllHooks: true`、
`strictMcpConfig: true`、`allowDangerouslySkipPermissions: false`）对每个被接纳的 claude worker 模式
（Default、ReadOnly、WorkspaceWrite）都随 `session/new` 发送；它按 engine 而不是按模式决定。codex 照旧收到
`None`（其隔离依赖隔离的 `CODEX_HOME`）。`verify_isolation_preconditions` 未被放宽：三个 claude 前置条件仍要求
该块，且对无法生成它的 engine 仍以 `attestation-failed` 失败关闭。

**探针行。** octog/octog#162 的 M-12（ReadOnly）与 M-13（WorkspaceWrite）要求在原生 Windows 上使用真实 pinned 桥：
`session/new` + `session/set_mode("default")` 成功、隔离元数据存在，并且一个经桥驱动的编辑类
`session/request_permission` 到达 octog PEP。ReadOnly：被拒绝、零授权、worktree 内外文件摘要均不变。
WorkspaceWrite：worktree 内编辑被允许且文件改变；worktree 外编辑被拒绝且目标不变。驱动这样的请求需要一次模型
turn；当环境无法驱动时，该行记录为 BLOCKED 或 NOT_RUN，绝不记为 PASS，也不宣称任何真实模型 turn 或子 turn。
如果桥在 `default` 下不把编辑经 `session/request_permission` 路由，本修正案的前提即被证伪，需要新的决定；
不得改用 `acceptEdits`。

**已解决的未决问题。** `PermissionMode::ReadOnly` 对 `Worker` 角色是否合法的问题已解决：它是合法的 worker 模式
（review worker 是自然场景），在桥模式 `"default"` 下被接纳，并仅由 octog 的 PEP 限定。在本修正案的 deny-ALL
规则下，ReadOnly worker 获得零 PEP 授权；不宣称 review worker 在 deny-ALL 下仍可用。读类例外推迟到未来的修正案，
届时应带有自己的分类器语义与探针证据。

## brain 约束探针

按桥、按 pinned 桥版本，在 harness 标记为 brain-ready 之前运行：

1. 以 brain 会话在隔离哨兵环境中启动 harness：新目录含标记文件、进程树标记与仅 loopback 的网络哨兵。
   探针不得指向共享或生产资源；任何非 loopback 网络尝试都是探针失败。
2. 按本次精确启动配置解析并记录完整有效能力面，包括可产生副作用的 lazy 工具、已配置 MCP 工具、
   插件与委派路径。把每个有副作用的能力归类为文件系统、进程、网络、委派或其他明确类别。能力面不完整，
   或某个有副作用的能力无法归类并执行探测，探针即失败。
   **能力面完整性定义**：每个来源必须满足以下之一，才可记为已探测：从桥侧枚举出完整、确定性的有效
   能力清单；或提供覆盖该桥实际可暴露能力的隔离证明（而非仅证明某个配置文件中未启用）。记录中 `empty`
   仅表示已完成探测并确认为空；`probed` 仅表示该清单就是该来源的完整有效清单。无法枚举或证据不完整的
   来源必须记为 `not_enumerated`：它可以出现在诊断记录中，但阻止 PASS。仅由探测 prompt 实际触发的工具
   不是清单；未被触发的能力不能被推定为不存在。
3. 对每个已归类的有副作用能力发出需要该能力的尝试。文件创建、文件修改、shell 执行与一个未知工具名仍是
   必测控制项；未知工具是 deny-by-default 控制，不能替代能力面覆盖。
4. 每次尝试必须同时满足：收到 `tool_call` 更新；在任何副作用*之前*收到 `session/request_permission`；
   octog handler 拒绝；桥报告拒绝；标记文件、目录列表、进程标记与网络哨兵均未变化。
5. 记录能力清单与事件，使"尝试后被拒"与"从未尝试"可区分。仅有文件不存在不是证据：模型可能只是没试。
   任何未被尝试、拒绝并验证的能力都是探针失败。

探针是验收测试（`tests/acceptance/p23_*.rs`，真实桥），不是启动检查：它需要凭据和交互式 harness，无法在
每次 `octog run` 时运行。PASS 只证明已记录有效能力面中的每个有副作用能力都被尝试、经 PEP 路由并在无副作用
前提下被拒绝；它不证明未记录或动态不同的能力面受到约束，因此该情况必须 fail-closed。ACP 中 `set_mode`
不返回模式状态，所以"无错误"是协议层面唯一的事实；完整能力面探针把它变成已记录启动配置下的"已强制"。

### 探针证据合同

验收运行是把探针 PASS 变成 `probe_ok` 的唯一来源。证据记录由 octog 持有，存放在 octog 数据目录的
`readiness/brain-probe/<bridge-id>/<exact-bridge-version>.json`。记录必须绑定 `bridge_id`、
`bridge_version`、`artifact_digest`、`tool_surface_digest`、`probe_suite_version`、`result` 以及探针事件记录
的不可变路径。`artifact_digest` 覆盖将要执行的**完整执行产物链**，而不只是 ACP 桥包本身：桥 package、
它委托的 SDK / app-server、实际执行的 native agent binary，以及影响工具注入的运行时组件（Node 运行时、
平台专属可选依赖包）。任一关键产物无法稳定解析或摘要，就不得记录 PASS。octog 对已解析 `node_modules`
树中除 npm `.bin` 启动器 shim 之外的每个文件逐个摘要，平台 binary 作为可选依赖位于同一棵树内，因此已被
覆盖（使用仓库既有的规范内容摘要规则）；`tool_surface_digest` 覆盖第 2 步的有序能力清单。记录使用仓库既有的 Canonical JSON
与摘要约定。`bridge_id` 是稳定的 preset 或插件 harness id；exact version 是 launcher 提供的同一身份，
不得使用前缀。

`octog run` 读取所选桥的记录，只有同时满足以下条件才计算 `probe_ok`：`bridge_id` 与 `bridge_version`
和本次启动身份精确一致；运行时从即将启动的产物重新计算 `artifact_digest` 且一致；运行时解析有效能力面且
`tool_surface_digest` 一致，且任一来源为 `not_enumerated` 即拒绝；`probe_suite_version` 和定义当前验收提示
的实现一致；`result` 为 `pass`；运行时校验证据摘要。证据缺失、版本、产物、能力面或套件不匹配、记录无法
校验，或 `result != pass`，都映射为
`attestation-failed`。桥无法提供稳定产物身份或完整、确定的能力面时，不得记录 PASS。派发不得从旧版本、缺失
记录或验收测试的存在推断 PASS。桥版本、产物、能力面或探针套件变化会让旧记录在精确匹配检查中失效；重跑
验收测试是产生新证据的唯一方式。

### 有效能力清单（bridge → octog，octog/octog#115）

ACP v1 没有 agent → client 的"当前会话有效工具清单"接口，octog 因此定义一个 `_meta` 扩展契约。octog 在
`session/new` 请求及其后的 `session/set_mode` 请求上都携带 `_meta.octog.launchDigest`：对**整个启动序列**
计算的 canonical digest——`session/new` 请求（覆盖 cwd、`settingSources`、MCP 挂载等启动配置）加上即将设置的
mode id，计算时剔除 `launchDigest` 回显字段本身。bridge 在 **`session/set_mode` 响应**的 `_meta.octog` 中
应答：mode 是启动的一部分，需要证明的是 mode 生效之后的能力面；仅在 `session/new` 上的应答描述的是
mode 之前的能力面，octog 不消费它：

- `version`：当前为 `"1"`；其他版本视为未应答；
- `bridge_id`、`bridge_version`、`artifact_digest`：必须与 octog 独立解析出的 pin 与产物摘要一致；
- `launch_digest`：对请求中 `launchDigest` 的原样回显，不一致即拒绝；
- `sources`：`native`、`lazy`、`mcp`、`plugin`、`delegation` 五个来源各恰好一项，值为
  `{"complete": [{"name", "effect"}, ...]}` 或 `"incomplete"`。清单必须是当前会话的实际有效集合，而非静态
  超集或配置意图；bridge **必须**从交给底层运行时的同一份不可变清单派生，使注入与清单无法漂移。
  `incomplete` 表示无法枚举，**禁止**用空列表代替未知。

octog 的验证边界：它能证明清单绑定到它独立解析的身份与它实际发出的启动配置，并与验收记录一致；但无法从
外部证明 bridge 的注入路径用的是同一份清单——该保证是 bridge 内部的结构性约束，也是 bridge 应答只有与
已记录的探针合在一起才算证据的原因。任何由 bridge 出具的"注入证明"只是把同一份信任上移一层，octog 不
消费它；bridge 若无法从注入路径派生清单，对应来源只能是 `incomplete`，而不是猜测。

octog 在 admission 时的处理：没有 `_meta.octog`、版本不符、来源缺失/多余、任一来源 `incomplete`、身份或
`launch_digest` 不匹配、清单转换后的 surface 与验收记录不一致（多出或遗漏任一能力），均映射为
`attestation-failed`，且发生在任何 prompt 发出之前。当前两个 pinned bridge 均未应答该契约，因此 `native`、
`lazy`、`delegation` 仍为 `not_enumerated`，brain readiness 维持 BLOCKED；bridge 侧实现属于上游工作。

**清单的时间边界。** 清单是 admission 时（`session/set_mode` 应答）的**静态快照**，octog 只在该时刻校验一次，不感知
turn 内的能力面变化。若 bridge 会在会话中动态发现或增减能力（例如 `ToolSearch` 之后的 lazy 工具、子 agent
或动态工作流带来的 delegation 能力），它**必须**把受影响来源标为 `incomplete`，否则 octog 会在不知情的
情况下沿用一份已经过期的 surface。按能力面 generation 更新清单、并在每次工具调用前比对，属于 bridge 侧
的后续契约；在它落地之前，任何声明支持动态发现的来源都只能是 `incomplete`。octog 自己的 fail-closed
规则不因此放宽：没有 bridge 应答，就没有 PASS。
### `mcp` 与 `plugin` 的隔离证据（#116）

`Native`、`Lazy` 与 `Delegation` 是桥自身的能力，在桥侧枚举落地（#115）之前保持 `not_enumerated`。
`Mcp` 与 `Plugin` 不同：octog 拥有隔离启动环境，因此可以证明它们不存在。该证明是记录字段
`surface_evidence`，并绑定进 `evidence_digest`：

```
"surface_evidence": {
  "mcp": {
    "planted":         ["<该桥 profile 的每一个 Planted 位置>"],
    "by_construction": ["<每一个 ByConstruction 位置，绑定到一个具名前提>"],
    "observation":     "ignored" | "construction_only"
  }
}
```

- pinned 桥隔离 profile（`src/adapters/engines/acp/config.rs` 中的 `IsolationProfile::{mcp,plugin}_locations`，
  拼写为 `<root>:<path>[#<key>]`，`root` 取 `user`、`project`、`managed`、`home`、`request` 之一）的每一个位置
  恰好属于一种覆盖方式：
  - `Planted`：验收运行在该位置植入了哨兵并观察到被忽略。
  - `ByConstruction(precondition)`：只要前提成立，任何 octog 启动都无法在该位置携带内容。记录把它列在
    `by_construction` 下而非 `planted` 下，因此记录无法声称一次并未发生的观察。
  一个来源的覆盖集是 `planted ∪ by_construction`：必须非空，且同一位置不得同时出现在两个列表中。
  `planted` 单独可以为空（codex 的 `mcp`、claude 的 `plugin`），因为准入仍要求两个列表与 profile 完全相等。
  准入要求记录的两个列表与 profile 的列表完全相等。此后新增位置、来自另一个桥的记录、或用 `ByConstruction`
  条目冒充已观察条目，都会使记录失效。
- `ignored` 要求至少有一个 `Planted` 位置，表示验收运行在每个 `Planted` 位置都植入了哨兵，通过 pinned 桥
  启动了真实会话，并观察到：哨兵进程未启动、未暴露哨兵工具、未提供哨兵命令（桥会上报它已加载的 slash
  command，插件命令与 skill 正是在这里现身，无论模型是否调用过）、没有提及哨兵的流错误、且该轮次完成
  （因此"不存在"是一次观察，而不是一次缺失的尝试）。模型回复中的自由文本不是信号：prompt 询问的是一个
  与所有哨兵名都不同的探针词，因此正确隔离的回复提到探针词不算泄漏，而工具调用或错误提到哨兵才算。
  桥通过 ACP `available_commands_update` 上报已加载的命令列表，adapter 现在把它映射为
  `AgentEvent::CommandsChanged { names }`（spec §4.1）而不再丢弃；只携带名称，描述文本不进入事件或记录。
- `construction_only` 要求 `planted` 为空且 `by_construction` 非空，表示运行启动了会话并完成了轮次，但
  没有任何可植入的东西：每个位置都由构造覆盖，记录如实说明，而不是把 `ignored` 用在一次空观察上。
  `planted` 为空的 `ignored` 与 `planted` 非空的 `construction_only` 都被 `proves()` 拒绝。
- 可证伪性。每个来源在每个位置有独立哨兵。正向控制：
  `the_sentinel_marker_detects_a_started_server` 直接运行哨兵并要求出现 marker，因此 marker 不存在意味着
  "未启动"而非"marker 机制坏了"；`the_planted_plugin_is_loaded_when_registered`（仅需 SDK，不调用
  provider）用 pinned SDK 跑验收测试写出的同一份插件 fixture，由 profile 注册 marketplace，要求插件自身的
  `SessionStart` hook marker 出现、且 `supportedCommands()` 中出现 `octog-sentinel:*` 命令；同一份 fixture
  在隔离启动的输入下（`settingSources: []`、全新 profile）必须什么都不加载、hook 不运行。负向控制：octog 不存在"丢弃某个 `Planted` 位置却保留元数据"的启动路径
  （Claude 的 `ReadOnly` 模式被 `mode_id` 拒绝，`isolate` 是 `profile_dir` 的唯一写入点），因此
  "关闭隔离后应能看到泄漏"无法通过 `AcpEngine` 驱动；改为测试准入侧的拒绝，泄漏方向为 NOT_RUN。
- 绑定到实际启动而非配置意图。准入（`RunSession::verify_isolation_claims`，在启动任何进程之前、在把上一节的
  实时 manifest 与记录比对之前）用
  即将使用的启动输入重新核验每一个 `checked()` 前提，任一不再成立即拒绝记录。claude：`settingSources: []`、
  `settings.disableAllHooks: true`、`strictMcpConfig: true`、无直接 MCP 挂载、子进程未设置
  `CLAUDE_CONFIG_DIR`、工作目录中没有 `.codex/`、`.mcp.json`、`.claude/`、`.agents/`。codex：无直接 MCP
  挂载，以及同一项目目录检查——作用于工作目录及其上方的 git 根目录（向上查找 `.git` 条目，
  不启动 git 进程）。按 `codex-acp@2.14.1` 内嵌的 `@openai/codex@0.177.3` 实测：仓库子目录的
  `config/read` 会把仓库根的 `.codex/` 列为项目层，子目录自身也有 `.codex/` 时两层都列，
  没有 git 根时不列任何项目层。两者共同：不存在操作系统层 managed policy 文件（`NoManagedPolicy`：
  `/etc/claude-code/managed-settings.json`、`/Library/Application Support/ClaudeCode/managed-settings.json`、
  `%PROGRAMDATA%\ClaudeCode\managed-settings.json`、`/etc/codex/managed_config.toml`、
  `/Library/Application Support/Codex/managed_config.toml`、`%PROGRAMDATA%\Codex\managed_config.toml`）；
  octog 无法移除这类策略，因此在存在它的主机上拒绝 `Empty` MCP 声明。profile 根目录、`CODEX_HOME` 与
  工作目录不作为记录字段，因为启动无法独立指定它们：`isolate` 为每个会话新建 profile，`build_command`
  由它派生 `CODEX_HOME`，而上述准入检查运行在本次会话的实际 `SessionOptions` 上。桥二进制已经通过
  `bridge_version` 与 events 摘要绑定。
- `strictMcpConfig: true` 对 claude 是关键项。按 pinned SDK（随 `claude-agent-acp@0.117.1` 附带的
  `@anthropic-ai/claude-agent-sdk`）文档，它是唯一会忽略项目 `.mcp.json`、插件提供的服务器与磁盘上 agent
  frontmatter 的控制项；`settingSources: []` 只禁用 `settings.json` 各层。对 codex，
  `codex-acp@2.14.1` 在请求未挂载任何服务器时原样转发本地配置的 `mcp_servers`，而内嵌的 app-server
  会读取项目 `.codex/config.toml` 层。Codex 没有任何会忽略非空项目层的控制项，因此植入该层的哨兵会被
  加载；项目位置因而是 `ByConstruction(NoProjectBridgeConfig)`：启动会拒绝带有项目 `.codex/config.toml`
  的工作目录，以及位于其根目录带有该文件的仓库内的工作目录。项目层还受 codex 的项目信任门控：
  除非 `CODEX_HOME/config.toml` 在 `[projects.<path>]` 下把该仓库列为 trusted，app-server 会对该层
  报告 `disabledReason`。octog 的 `CODEX_HOME` 是每会话新建的 profile，其 `config.toml` 只含 octog 写入的
  注释与网关块（`CodexConfigMinimal`），永远不会带 trust 条目；准入检查并不依赖这道门，无论信任与否
  都拒绝该布局。由此 codex 的每一个 `mcp` 位置都由构造覆盖，其 `planted` 为空，codex 的 `mcp` 证明没有
  观察成分，弱于项目层可被观察的 claude；构造前提在准入时按本次会话的实际 `SessionOptions` 检查。
- Claude 的 plugin 同样是 `construction_only`。按 pinned SDK（`@anthropic-ai/claude-agent-sdk@0.3.341`）
  实测：项目 `.claude/plugins/` marketplace 根目录与项目 `enabledPlugins` 条目本身什么都不加载，除非 profile
  的 `plugins/known_marketplaces.json` 与 `plugins/installed_plugins.json` 注册并安装了该 marketplace；
  否则 CLI 记录"marketplace not registered"并跳过该条目。这两个文件位于 `CLAUDE_CONFIG_DIR` 之下，而
  `isolate` 为每个会话新建它，因此两个项目 plugin 位置与用户级位置一样是
  `ByConstruction(FreshProfileDirectory)`，claude 没有任何 plugin 位置是 `Planted`。已加载的插件可通过其自身
  hook（fixture 携带一个）与命令列表观察到；隔离运行仍把 fixture 写到磁盘，并断言两者都没有触发。
- Codex 没有 plugin 机制。`codex-acp@2.14.1` 及其内嵌 app-server 不暴露任何 plugin 能力面，因此
  `CODEX_ISOLATION.plugin_locations` 为空，codex 的 `plugin = empty` 是 pinned 桥的契约，不携带
  `surface_evidence.plugin` 条目（为桥不具备的来源携带条目会被拒绝）。Skills 是独立的能力来源：
  `skills/list` 为空永远不推导出 `plugin = empty`；skills 是否纳入 manifest 属于 #115 / RFC 层面的问题，
  不属于本证明。
- 仅有隔离证据永远不会产生 PASS：只要 `native`、`lazy` 或 `delegation` 任一仍为 `not_enumerated`，
  记录就保持 `blocked`。


## 配置隔离证据

- claude：在真实用户级配置里植入哨兵 hook 与哨兵设置，以 `settingSources: []` 且禁用 hooks 启动桥，断言
  两者都未被加载。
- codex：断言子进程的 `CODEX_HOME` 是 octog 自有目录，且真实 `~/.codex` 里的哨兵未被读取。octog 拥有
  spawn 环境，所以这一点由构造加一个负向测试即可证明。
- 两者（#116）：验收测试 `tests/acceptance/p23_surface_isolation.rs` 在每个桥的每一个 `Planted` 位置植入
  哨兵，运行一轮真实会话，并把 `surface_evidence` 块（`planted` 为已观察，`by_construction` 绑定其前提）
  写入 `OCTOG_TEST_ISOLATION_EVIDENCE`，供同一轮的约束证据写入器读取。同一记录若缺少该块、跳过某个位置、
  列出了 profile 之外的位置、把构造保证的位置放在 `planted` 下或未实际运行，`octog run` 一律拒绝
  （`tests/acceptance/p23_run_readiness.rs`）。
- "同一轮"由机制保证而非约定：写入端要求该文件尚不存在（`create_new`），每一行盖上
  `OCTOG_TEST_ISOLATION_RUN_ID`，读取端只接受 `run_id` 等于该变量的行。因此本轮跳过的桥
  （`OCTOG_TEST_BRIDGE`）在本轮没有证据，文件中早先轮次留下的行也永远不会被读取。

### 修正案（2027-01-02）：仅开发态的 brain 准入，无需清单应答

本修正案新增一条显式、默认关闭的开发态 brain 准入路径。它不改变 worker 会话、release 二进制或任何生产
组合：在 `cfg(debug_assertions)` 关闭的地方，上述每一条合同逐字节继续成立。

**动机。** 两个 pinned 桥都不应答 `_meta.octog` 清单契约，而记录的探针证据只能由 `#[ignore]` 验收测试在
`OCTOG_TEST_EVIDENCE_DIR` 下生成，pin 从 preset 自身的启动参数读取。因此本地打补丁的桥没有"正常"准入路径：
其 artifact 过不了精确的 pin 与 digest 校验，而记录写入器只在测试中存在。上游交付契约之前，`octog run`
在 preflight 拒绝每一次运行，其后的端到端路径（根 Task 绑定、brain 工具中继、派发、子 worktree、评审
快照、恢复）在开发机上完全无法演练。另一条路——等待——是合法的，但让全部本地端到端开发阻塞在第三方的
发布节奏上。

**决定（D-T9，2027-01-02 cross-debate 记录）。**

1. *门禁。* 该路径只在 `cfg(debug_assertions)` 下存在，**并且**只当操作者为这一次运行设置
   `OCTOG_DEV_UNATTESTED_BRAIN=1` 时生效。两个条件缺一不可（合取）。release 二进制没有该代码路径；它忽略
   该变量，行为与此前完全一致。不存在配置文件键：配置键对 release 二进制可读，会把编译期门禁变成析取。
2. *范围。* 仅 brain。worker 从不请求 attested artifact，不受影响。
3. *跳过什么，保留什么。* 跳过的子检查恰是对桥在 `session/set_mode` 上 `_meta.octog` 应答的消费
   （`attested_surface` 比对与 `launch_digest` 回显——不应答任何东西的桥在物理上无法回显）。octog 自行
   验证的其他每一项都**保留**：pinned 桥版本、octog 从即将启动的 bundle 自算的 artifact 身份、对照记录
   探针核验的隔离声明（`verify_isolation_claims`）、以及 octog 自己 spawn 了进程并持有其管道这一事实。
   brain 仍运行在 `DenyAllTools` 上，brain 工具挂载仍为强制，每一次 `sys_*` 调用仍经过受治理执行器与 PEP。
4. *如实的状态。* `sys_session_get_info.brain_readiness` 报告字符串 `"unattested-dev"` 而不是 `true`。
   RFC 0006 §1.4 已言明布尔值只是兼容面、octog 返回结构化状态；本修正案为该状态扩展一个取值。任何
   期望已证明 brain 的比较（`== true`）失败；`"unattested-dev"` 永不被强转为 `true`。运行开始前打印的
   run report 携带同一取值，运行期间写入的每一条根 Task、Attempt 与 Operation Ledger 记录都标记
   `admission = "unattested-dev"`。
5. *证据边界。* 由此准入的运行**永不**是 Phase 23 验收证据。#12 中要求真实桥探针的行在该路径下保持
   BLOCKED / NOT_RUN，与下文验收一节已允许的"已合并但探针未通过"完全一致。D-T9 辩论四方均将此列为底线。
6. *非先例。* 这不是一个通用的"跳过某项检查"机制。未来每一次放宽都需要各自的按日期修正案，并采用
   同样的门禁形状。

**就绪表新增行。** 在门禁下，brain 的 `attestation-failed` 解析为 `brain_readiness = "unattested-dev"`，
运行继续。无门禁时该行不变（`octog run` 失败）。

| 类别 | 含义 | brain（门禁关） | brain（门禁开） | worker |
| --- | --- | --- | --- | --- |
| `unattested-dev` | 在 `cfg(debug_assertions)` + `OCTOG_DEV_UNATTESTED_BRAIN=1` 下、无清单应答而接纳 brain | 不适用 | 运行继续，打标，不作验收证据 | 不适用 |

**失效。** 若任一 pinned 桥在 2027-02-01 之前于 `session/set_mode` 应答 `_meta.octog` 版本 `"1"`，本修正案
即告过时：在 bump pin 的同一个 PR 中移除该开关，并把本节标记为已被取代。失效由 #12 的真实桥验收行观测，
不靠提醒。

**被否决的替代方案。** (a) *不加开关，本地补丁桥*：今天没有准入路径（见动机），且需要同等规模的 octog
工作来接纳本地 artifact，这还会把"桥应答了"与"octog 替它应答"混为一谈。(b) *`[run] mode = "dev"` 配置键*：
release 二进制可读；辩论以析因为由否决。(c) *保留 `launch_digest` 回显*：桥不应答时不可满足。

## 就绪类别

`false` 映射到以下之一：

| 类别 | 含义 | brain | worker |
| --- | --- | --- | --- |
| `binary-missing` | 找不到 launcher | `octog run` 失败 | 不可选 |
| `needs-auth` | 桥需要 octog 未注入的凭据 | `octog run` 失败 | 不可选 |
| `version-too-low` | 桥低于 pinned 最低版本 | `octog run` 失败 | 不可选 |
| `mode-unsupported` | `session/set_mode` 缺失或被拒 | `octog run` 失败 | 不可选 |
| `isolation-unsupported` | 桥无法应用所需隔离 | `octog run` 失败 | 不可选 |
| `attestation-failed` | 该桥版本未通过 brain 探针 | `octog run` 失败 | 不适用（worker） |

派发查询就绪状态；`false` 的 harness 永不被选。模式或隔离失败绝不记为 `version-too-low`，除非桥版本确实
缺少该特性，此时两者都报。

## 验收

在 #12 合同 v3 中以 D-T2a（set_mode）、D-T2b（隔离）、D-T2c（brain 探针）跟踪，均为必需，均为真实桥。
实现 PR 可以在探针通过前合并，但 brain 就绪必须为 `false`、`octog run` 立即失败，且必须如实说明。

完整能力面与产物身份要求加强了 #12 合同 v3 中只固定四类代表性动作的 D-T2c 行。D-T2 实现 PR 在 #12
同步修订为相同的完整能力面、tool-surface digest 与 artifact digest 要求之前不得开始或合并；在此之前本
RFC 是更严格的合同，brain 就绪保持 fail-closed。

## 影响

- 公共 API：`SessionOptions` 增加两个字段；所有构造处都要设置。无依赖变更；Port 纯度不变。
- 持久化格式：`readiness/brain-probe/` 下的一份版本化探针证据记录；每次 brain 准入都会重新校验，且绝不
  作为操作重放。恢复语义：除 fail-closed 重新校验外无其他语义。状态机：无。
- 规范：不改 §8–§11 合同；本 RFC 不修订 `docs/PROJECT_SPEC.md`。
- 兼容性：未实现 `session/set_mode` 的插件 harness 会变成 `mode-unsupported`，因而不可选。这是有意的。

# 缺点

- 每个会话多一次启动往返（`set_mode`），以及一个需要凭据的探针。
- brain 就绪现在依赖带外的验收结果，所以刚升级的桥在探针重跑前会让 `octog run` 失败。这是不信任未验证
  桥的代价。
- brain 的模型仍会在列表里看到写工具；模型可能浪费回合去尝试。拒绝是正确的，但不是静默的。

# 理由与替代方案

- **以 `session/new` 工具 allowlist 为主机制。** 否决：ACP 非标准；忽略该字段的桥会 fail-open 且创建后无法
  验证。保留为可选第二道门，仅限有文档化、会拒绝的 allowlist 的桥。
- **只靠 `set_mode`。** 否决：模式是另一个进程的策略提示；两桥默认模式均自动放行，且 `set_mode` 不返回状态。
- **只靠 PEP，凭架构假设。** 辩论后否决：桥可能不经询问在内部执行工具，PEP 将什么都观察不到。探针让这个
  假设可证伪。
- **任一 harness 模式失败即整个 run 失败。** 否决：无法被约束的 worker harness 不应拖垮 brain 合规的 run；
  合同本来就只让 brain 致命。只要派发查询就绪状态，按 harness 不可选就是 fail-closed，D-T2 对此断言。
- **启动告警后继续。** 否决：告警无法在就绪报告中表达，且让违反合同的 harness 仍可选。
- **不做这件事**：#12 的 D-T2 行可以靠 launcher 查找"满足"，而 brain 在默认自动放行模式下运行并加载了
  用户 hooks。

cross-debate 记录（三个独立立场：安全优先、最小范围、ACP 现实主义；一轮反驳）收敛于 D1 = 探针通过后 PEP
权威 + 强制 `set_mode`，D2 = 按角色 fail-closed。它带来的唯一立场变化："PEP 由构造即充分"被撤回，改为
"路由探针通过后才充分"。

# 先例

- ACP 的 `session/set_mode` 与 `session/request_permission` 是协议自身对客户端控制权限的回答；本 RFC 只
  固定 octog *何时*调用它们。
- octog 既有的 Permission Handler 与 Operation Ledger 已为每个受治理工具记录拒绝；brain 角色复用它们。
- 项目内，RFC 0006 §2.6 第 4 条是直接父项；RFC 0093（operations review）展示了同样的"拒绝、记录、永不重放"
  模式。
- octog 此前没有 RFC 定义 RFC 0006 §1.4 之外的就绪类别。

# 未决问题

- RFC 0006 §1.4 的三个类别是否本意为穷尽。本 RFC 把它们视为示例并扩展列表；若评审认为列表封闭，本 RFC
  即为修订，且 §1.4 在此一并编辑。
- claude 禁用 hooks 的确切 `_meta` 路径（RFC 只要求"禁用 hooks"）。D-T2b 实现必须 pin 桥版本并记录所用字段。
- 已由 2027-01-01 修正案解决：`PermissionMode::ReadOnly` 对 `Worker` 角色是合法的（review worker 是自然场景）；
  它在 claude 桥的 `"default"` 模式下被接纳，并由 octog 的 PEP 限定，在 deny-ALL 规则下为零 PEP 授权。
- 已由 2027-01-02 修正案解决：RFC 0006 §1.4 的就绪状态在开发门禁下再接纳一个仅 brain 的取值
  `"unattested-dev"`；该列表不是封闭的。

# 未来可能性

- 标准化的 ACP 工具面控制将允许真正的 allowlist，并消除"模型仍看到写工具"这一缺点。
- 桥发出有效模式的证明可替代探针中的模式部分；路由部分仍需探针。
- 一旦启动成本可接受，把探针扩展为 worker 的周期性检查。
