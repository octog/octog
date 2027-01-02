---
title: "RFC 0143 草案：Windows 进程身份与进程树停止确认"
description: "用产品之外的 Windows 原型，分别度量 supervisor 重启后的进程身份与整棵进程树的停止确认，只记录候选机制在各场景下的实际行为。"
---

简体中文 | [English](0143-windows-process-identity-and-stop-confirmation.en.md)

- Proposal Name: `windows_process_identity`
- Start Date: 2026-12-31
- RFC PR: [octog/octog#143](https://github.com/octog/octog/pull/143)
- Tracking Issue: [octog/octog#67](https://github.com/octog/octog/issues/67)

# 摘要与动机

octog 在 Windows 上尚无一处能确认一个存活 worker 已停止：AGENTS.md 记录“Windows confirmed stop of a live worker has no process start-time source”。产品目前用 `taskkill /PID <pid> /T /F` 回收进程树，它按父子关系遍历；规格 §5.2 已指出根进程先退出时树会断开。另一个问题藏在同一条路径里：supervisor 重启后读到的记录只有一个数字 PID，而 Windows 会复用 PID。把这两个问题分开，才能分别判断每种机制究竟证明了什么。

本草案不提出任何生产改动。它定义两个可以独立验收的子句，给出各自的判定规则，并用一个产品之外的原型逐个场景记录候选机制的实际行为。Issue #67 的合同把以下事项明确排除在外：不改 `taskkill` 语义，不引入 `process-wrap`、`windows` 或 `windows-sys`，不修订 invariant 8，不改 phase 值和依赖允许表。原型记录的行为不能证明任何候选机制可以进入生产，也不能证明应当修改 invariant 8。

# 两个子句

**子句一，进程身份（防 PID 复用）。** supervisor 重启后，记录里的 PID 是否仍是当初启动的那个进程。判定规则：

- proven：启动时记录 PID 和一个不属于 PID 的身份源；重启后重新读取身份源，两者一致。
- unknown：进程打不开、身份源读不到，或者没有可比较的记录。
- 原型另外记录一个可观测状态 mismatch：PID 仍能打开，但身份源与记录不一致，即这个数字现在属于另一个进程。合同只定义了 proven 和 unknown 两种标签；mismatch 是原型观察到的第三种状态，映射为哪一种留待人工决定（见“未决问题”）。

**子句二，进程树停止确认。** worker 及其全部后代是否都已退出。判定规则：

- proven：枚举完整，且枚举中的每个进程都已确认退出。
- unknown：出现 breakaway、根进程先于枚举退出、Job 创建或关联失败、结束失败，或者宽限期到期仍有进程存活。原型为每种原因保留独立的 reason，不合并。

两个子句彼此独立：子句一回答“记录里的进程是哪一个”，子句二回答“这些进程是否都已退出”。一个 Job Object 只回答第二个问题（见下文）。

# 候选机制

子句一的身份源，每个都单独度量：

| 身份源 | 启动时记录 | 重启后读取 | 说明 |
| --- | --- | --- | --- |
| 进程创建时间 | `GetProcessTimes` 的创建时间 | `OpenProcess(pid)` 后再读一次并比较 | 不需要 supervisor 持有任何句柄；依赖 PID 在两次读取之间没有被复用，复用后读到的是另一个进程的创建时间，比较结果为 mismatch |
| worker 创建的命名对象 | 对象名 | `OpenEventW` | 只能证明“某个进程仍持有这个对象”，不能把 PID 和进程绑定；worker 退出后对象消失，除非另一个进程复制了句柄 |
| supervisor 持有的进程句柄 | 句柄本身 | 无（重启后句柄不存在） | 句柄在 supervisor 存活期间始终指向同一个进程对象，是三者中唯一不依赖 PID 的；但重启后没有句柄，只能记为 unknown(no-record) |

子句二的停止机制，每个都单独度量：

| 机制 | 动作 | 枚举来源 | 已知边界 |
| --- | --- | --- | --- |
| Job Object 加 `KILL_ON_JOB_CLOSE` | `TerminateJobObject`，或关闭最后一个句柄 | `QueryInformationJobObject(JobObjectBasicProcessIdList)` | 使用 `CREATE_BREAKAWAY_FROM_JOB` 成功逃逸的子进程不在 Job 内。只有关闭最后一个句柄才会触发 `KILL_ON_JOB_CLOSE`。创建者崩溃后，其他进程仍可持有句柄让 Job 存活（A-09） |
| 按父子关系枚举后逐个结束 | 遍历一次进程表快照，排除早于根进程的分支，再通过核对身份的句柄结束已记录的进程 | 进程表快照 | 之后派生的进程不在快照中。读不到创建时间时，无关进程仍可能留在遍历结果中 |
| 现有的 `taskkill /T /F` | 启动 `taskkill.exe /PID <pid> /T /F` | 由 `taskkill` 自己遍历 | 根进程已退出时 `taskkill` 找不到 PID，不会处理孤儿后代 |

原型另有一个 `request-only` 控制：它不发出任何结束动作，只用来确定性地触发宽限期到期和取消。它不是候选机制。

# Job Object 解决什么，不解决什么

Job Object 支持子句二。worker 退出后，仍可通过 Job 成员列表找到其余成员，无需依赖父进程的 PID。启用 `KILL_ON_JOB_CLOSE` 后，Windows 会在[最后一个 Job 句柄关闭](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects#managing-job-objects)时结束所有成员进程。

A-09 验证了两种情况。supervisor 崩溃时，如果它持有唯一的句柄，进程树就会停止，重启后的 supervisor 无法重新打开 Job。如果另一个进程仍持有句柄，命名 Job 就会存活。重启后的 supervisor 核对 worker 的创建时间以确认身份（子句一），再重新打开并结束 Job。原型不决定是否引入第二个持有者。

典型漂移例子：由“Job Object 能证明整棵树已停止”推出“它也解决了重启后的身份问题”。原型把这两件事放在不同的 RESULT 行里。

# 与 Phase 23 崩溃对账的对应

[RFC 0006 §2.4](0006-phase23-declarative-agent-orchestration.md) 规定：worker 崩溃后若进程仍存活或停止状态不可确认，保留锁、票据、worktree 与派发记录，Operation 保持 `Unknown`，不重新派发；父 Task 取消的完成条件是旧 worker 进程树已确认停止。

两个子句直接落在这条语义上，默认做法是不新增状态：

| 子句一 | 子句二 | 对应的现有处理 |
| --- | --- | --- |
| proven | proven | 旧 Attempt 已终态且进程树已确认停止，可以走现有人工确认后的新派发路径 |
| proven | unknown | 进程仍是当初那个但树未确认停止：保留锁、票据、worktree 与派发记录，Operation 保持 `Unknown` |
| unknown | proven | 记录不再能指向一个进程（已退出、PID 已复用或没有可比较的记录）：子句二若已证明树中每个进程退出，则停止这一事实成立；身份本身仍按 unknown 记录，不升级为 proven |
| unknown | unknown | 全部保留，Operation 保持 `Unknown` |

原型没有释放锁、票据、worktree 或派发记录的权限，也不改动任何状态机。上表只是把两种结果映射到既有规则，没有新增状态、事件或配置。

# 原型

原型位于 `prototypes/windows-process-identity/`，用 Rust 写成，没有依赖，自带 `Cargo.toml`（含空的 `[workspace]` 表）。它不放在产品 crate 里，也不放在根目录 `tests/` 下：`tests/` 下的测试目标属于根产品包 octog，而原型需要调用 `CreateJobObjectW`、`AssignProcessToJobObject`、`QueryInformationJobObject`、`CreateToolhelp32Snapshot`、`GetProcessTimes` 等产品不暴露的 Win32 接口，只能通过手写的 `unsafe extern "system"` 声明完成。产品 crate 声明 `#![forbid(unsafe_code)]`，invariant 8 也写着“this repository forbids unsafe”。把原型放在产品和 workspace 之外，主线、依赖允许表、phase 值与根 `Cargo.lock` 都不受影响。原型不引入 `windows-sys` 或任何其他 crate。invariant 8 的原文是“this repository forbids unsafe”，与合同对产品 crate 的读法有冲突；负责人在 octog/octog#67 的补充决定（评论 8248475018）中授权在这个开发专用目录内使用最小的手写 Win32 `unsafe` 声明，产品 crate、`#![forbid(unsafe_code)]`、invariant 8 和依赖允许表保持不变。

原型用同一个二进制的子命令运行 `worker`、`child`、`grandchild`、深层树的 `node`、`job-holder`、`crash-subject` 和 `resume`。各角色在清空环境变量后启动，通过场景目录中的文件通信。测试驱动记录 worker 进程树和深层树节点的身份。崩溃场景的辅助进程自行退出。A-07 用已持有的 `Child` 句柄结束诱饵。各条回收路径见“观察结果”。

每个场景输出三类行：`RESULT`（矩阵行、场景、子句、结果、原因）、`NOTE`（测量值）和 `ASSERT`（逐条 PASS 或 FAIL）。第一个场景之前，`ENV` 行记录证据的产生环境：runner 变量（`RUNNER_OS`、`RUNNER_NAME`、`OS`）、`CI`（仅当 `GITHUB_ACTIONS` 为 `true` 时为 `true`）、操作系统的产品名、版本号和构建号（`OS_PRODUCT`、`OS_VERSION`、`OS_BUILD`）、`POWERSHELL_VERSION`，以及对运行的原型二进制用 `Get-FileHash` 计算的 `BINARY_SHA256`。这些信息来自一次 Windows PowerShell 调用；读不到的项写为 `unavailable`，不会省略。结果只使用 PASS / FAIL / BLOCKED / NOT_RUN。

红色基线（A-07）由 `red --mutant` 完成：把原型复制到一次性目录，只改一条语句，构建副本并运行一个场景，要求指定断言失败；再用未修改的二进制运行同一场景，要求通过；最后删除副本。断言不变，失败来自行为而不是编译或导入错误。两个变体是 `pid-only-identity`（身份比较恒为一致）和 `assume-stopped`（不观察存活就直接判定已停止）。

**`a07-pid-reuse` 如何构造 PID 复用。** 场景不会等待 Windows 把一个已释放的 PID 号分配给新进程：这件事无法从用户态请求，等待也没有上界。它分四步构造出这种复用发生之后的状态。（1）supervisor 启动 worker 进程树，记录 worker 的 PID 和创建时间。（2）让 worker 退出，supervisor 等到 worker 的句柄变为已触发；这个句柄一直由 supervisor 持有，所以 worker 的进程对象和它的 PID 号仍然存在。（3）supervisor 启动一个诱饵进程（生存期为二十秒的 `grandchild` 角色），并从场景目录读出诱饵的 PID。（4）复制一份记录，把其中的 PID 换成诱饵的 PID，创建时间和事件名仍是 worker 的。随后各身份来源对这份记录做判定：创建时间比较在记录中的 PID（也就是诱饵）上打开句柄，读到的创建时间与记录值不同，返回 `mismatch`；仅用 PID 的判定在这个号下找到一个存活进程，返回 `proven`；worker 的命名事件已不存在。接着 `resume` 角色在新进程里从磁盘读入改写后的记录，同样报告 `mismatch`。

场景通过改写记录模拟 PID 复用。Windows 没有把原 worker 的 PID 重新分配给诱饵。诱饵在 worker 进程树之外运行。它能证明的是：对“记录里的 PID 现在指向另一个创建得更晚的进程”这一状态，各身份来源给出预期答案，并且去掉创建时间比较后红色基线会失败。它不能证明：Windows 复用 PID 号的频率、一个释放的号多久不被使用，以及复用的号被分给创建时间早于记录值的进程时各机制的表现。场景的任何一步都不依赖诱饵拿到哪个号；断言 `identity.decoy-is-not-the-recorded-process` 只检查诱饵的 PID 已设置且与 worker 的不同。

原型不能证明：任何候选机制可以进入生产；invariant 8、依赖允许表或 phase 值应当修改；在未运行过的 Windows 版本上的行为。

# 场景与验收矩阵对照

用 `cargo run --locked --quiet -- run` 运行全部场景，用 `run --scenario <name>` 选择场景。

单独检查 A-04 的四种失败原因时，运行 `cargo run --locked --quiet -- run --scenario a04-reasons-distinct --evidence evidence-a04.txt`。这个新进程会先执行 `a04-breakaway-allowed`、`a04-job-create-failed`、`a04-job-assign-failed` 和 `a04-kill-failed`，再汇总检查。即使同时点名某个前置场景，场景表也只执行它一次。全量运行本来就按此顺序执行，断言数不变。

| 矩阵行 | 场景 | 子句 | 可观察断言 |
| --- | --- | --- | --- |
| A-01 | `a01-tree-stop`：worker 派生子进程，子进程派生孙进程，分别用 Job、枚举、`taskkill` 停止 | 一、二 | `identity.handle-proven`、`identity.creation-time-proven`、`identity.named-object-held`；`stop.proven`、`stop.confirmed-three`、`stop.no-survivor` |
| A-02 | `a02-child-exits-first`（三种机制）；`a02-exited-handle-open`（Job、枚举）；`a02-grace-boundary-exited`、`a02-grace-boundary-alive`、`a02-grace-before-boundary-real`、`a02-grace-past-boundary-real` | 一、二 | `child.exited-before-stop`、`worker.exited-with-handle-open`、`identity.handle-proven`、`stop.not-proven`；边界：`stop.defined-at-boundary`、`stop.grace-expired-at-boundary`、`stop.proven-before-boundary`、`stop.grace-expired-past-boundary`；每个场景 `stop.claim-matches-survivors` |
| A-03 | `a03-no-child`、`a03-no-handle`、`a03-grace-unset`、`a03-grace-zero` | 一、二 | `tree.has-no-child`、`handle.closed`、`identity.handle-has-no-record`、`identity.creation-time-proven-without-handle`、`stop.defined`、`stop.reclaim-leaves-nothing` |
| A-04 | `a04-breakaway-denied`、`a04-breakaway-allowed`、`a04-job-create-failed`、`a04-job-assign-failed`、`a04-kill-failed`、`a04-reasons-distinct` | 二 | `breakaway.denied-by-job`、`breakaway.escaped-job`、`stop.unknown-when-descendant-escaped`、`job.failed`、`stop.failure-reports-tree-as-running`、`stop.terminate-failed`、`errors.four-distinct`；每个场景 `stop.reclaim-leaves-nothing` |
| A-05 | 仓库侧检查 | — | `git status --porcelain=v2` 与架构门禁 |
| A-07 | `a07-pid-reuse`，以及 `red --mutant pid-only-identity`、`red --mutant assume-stopped` | 一、二 | `identity.creation-time-not-proven-on-pid-reuse`、`identity.resumed-not-proven-on-pid-reuse`；红色：`red.injected-run-fails-on-assertion`、`red.restored-run-passes`、`red.copy-deleted` |
| A-09 | `a09-restart-identity`、`a09-crash-no-holder`、`a09-crash-with-holder`、`a09-handle-close`、`a09-cancel-during-stop`、`a09-grace-expiry` | 一、二 | `identity.resumed-creation-time-proven`、`identity.resumed-handle-has-no-record`、`subject.crashed`、`stop.kill-on-job-close-fires-on-crash`、`stop.resumed-cannot-open-job`、`worker.alive-while-holder-keeps-job-open`、`stop.resumed-controls-original-job`、`stop.kill-on-job-close-fires-on-close`、`stop.cancelled-without-claim`、`stop.grace-expired` |
| A-10 | `a10-deep-tree`：深度 3、每层 3 个分支，共 40 个进程，三种机制 | 二 | `tree.has-40-processes`、`stop.proven`、`stop.within-upper-bound`（30 秒） |

宽限期边界场景的约定：一次观测里先看存活状态，再看期限；期限恰好在当次观测到期时，已全部退出的树记为 proven，仍有存活进程的树记为 unknown(grace-expired)。`a02-grace-boundary-exited` 使用固定在边界上的时钟，结果取决于 `TerminateJobObject` 返回时进程是否已经退出，原型记录实际观察到的是哪一种。

# 实测结果

## 引入创建时间过滤之后

### 独立的 A-04 检查和跨平台单测

[`3b2fe61` 的 Windows 作业](https://github.com/octog/octog/actions/runs/53284873634/job/165015835621)执行并通过 3 个单测和 126/126 条全量断言。新进程单独运行 `a04-reasons-distinct`，通过 19/19 条断言，包括 `errors.four-recorded` 和 `errors.four-distinct`。这 19 条不计入全量运行。两组反证各通过 3/3。最终提交的各次 Windows 作业和 A-01 到 A-12 逐行结果见 [PR 验证记录](https://github.com/octog/octog/pull/143#how-was-this-change-tested)。

### `bea61c7` 的历史 Windows 测量

在新增独立检查和 CI 单测步骤之前，`bea61c7` 的 5 次全量运行（[第 1 次](https://github.com/octog/octog/actions/runs/53242606836/job/164881160269)、[第 2 次](https://github.com/octog/octog/actions/runs/53242606836/job/164887519244)、[第 3 次](https://github.com/octog/octog/actions/runs/53242606836/job/164888794555)、[第 4 次](https://github.com/octog/octog/actions/runs/53242606836/job/164890207882)、[第 5 次](https://github.com/octog/octog/actions/runs/53242606836/job/164891701178)）均通过 126/126 条断言和两组反证（各 3/3）。第 2 次的 A-10 `taskkill` 遍历从 41 个 PID 中保留了 40 个。原型排除了早于根进程创建的 PID 6040（`vctip.exe`）。这条观测无法证明外部命令对该 PID 做了什么。这些运行以及下文更早的结果仅作历史记录。

### A-02 诊断标签

[`9e9083a` 的 Windows 作业](https://github.com/octog/octog/actions/runs/53241159585/job/164876527742)通过 126/126 条断言和两组反证（各 3/3）。`a02-child-exits-first` 场景中的 `outside-job`、`not-owned` 和 `walked` 诊断现在统一使用 A-02。此次这些场景输出了 1 条 `outside-job` 和 3 条 `walked`，均标为 A-02，未输出 `not-owned`。A-10 每次遍历的 40 个 PID 均全部保留，Job、枚举和 `taskkill` 分别耗时 25、20、488 ms。

### 标签和措辞修正前的历史记录

以下运行仅作历史记录。`e8ac2e8` 的 Windows 作业[第 1 次](https://github.com/octog/octog/actions/runs/53141866356/job/164561274056)、[第 2 次](https://github.com/octog/octog/actions/runs/53141866356/job/164564863846)和[第 3 次](https://github.com/octog/octog/actions/runs/53141866356/job/164565935128)均通过 126/126 条断言和两组反证（各 3/3）。每次均有 1 条 `outside-job` 和 3 条 `walked` 将 A-02 误标为 A-01。三次运行中，A-10 的三种机制每次都遍历了 40 个 PID，过滤后仍为 40 个，均未遇到早于根进程的分支。

在 `e8ac2e8` 上，本地计划的两项附加检查均为 **BLOCKED**。A-02 在该提交上只运行了 3 次，未满 5 次。A-04 记录了原型报告的存活进程清单和回收结果，缺少 `Get-Process` 或 `tasklist` 的原始输出。[octog/octog#67 v1](https://github.com/octog/octog/issues/67) 不要求这两项附加证据。当前工作流仍未采集系统清单，A-04 附加检查仍为 **BLOCKED**。

[`f6c262e` 的 Windows 作业](https://github.com/octog/octog/actions/runs/53140796069/job/164557873048)在 Windows Server 2025（内部版本 26100）上通过 126/126 条断言。A-07 的两组反证各通过 3/3 条，包括删除临时副本的检查。A-10 确认 40 个进程停止，Job、枚举、`taskkill` 分别耗时 15、17、399 ms。三次遍历均触及 40 个 PID，过滤后均保留 40 个。此次未观察到早于根进程的分支。A-04 对逃离 Job 的子进程仍报告 `unknown(breakaway)`。

在原型目录中执行 `cargo test --locked`，3 个跨平台测试在 macOS 上全部通过。测试使用确定的输入，覆盖旧分支下晚于根进程创建的子进程、创建时间缺失或相等以及 `OpenProcess` 出错。确定性单测 `reused_parent_pid_keeps_the_old_branch_only_in_diagnostics` 覆盖排除旧分支的行为。截至 `bea61c7`，Windows CI 仅用 Clippy 检查测试目标。当前作业已在原型目录执行 `cargo test --locked`。过滤只影响原型的停止确认，无法限制独立执行的 `taskkill /T /F`，也无法证明生产环境安全。

## 引入创建时间过滤之前的 Windows 运行

仅更新文档的提交 [`9bbf495`](https://github.com/octog/octog/actions/runs/52947881675/job/163929913213) 通过 126/126 条断言，两组反证均通过（各 3/3）。`124854d` 增加了原始遍历的 `walked` 诊断。该提交的 Windows 作业[第 1 次](https://github.com/octog/octog/actions/runs/52949905411/job/163936707336)、[第 2 次](https://github.com/octog/octog/actions/runs/52949905411/job/163941964970)和[第 4 次](https://github.com/octog/octog/actions/runs/52949905411/job/163978755748)均通过 126/126 条断言和两组反证。[第 3 次](https://github.com/octog/octog/actions/runs/52949905411/job/163943974489)通过 124/126 条。A-10 的枚举机制等待 4 个未记录的 PID（5956、6688、7268、7380）达 30,000 ms，两条停止断言失败，反证步骤未执行。该日志没有记录这 4 个 PID 的创建时间，无法断言它们都早于根进程。

### 更早的 `af12df3` 与 `64eb37a` 测量

环境：GitHub 托管的 Windows runner（`windows-latest`），工具链 1.95.0，PR 的 `windows-process-identity` 作业。结果取自冻结的原型代码的 5 次运行：head `af12df3`，以及其上只改文档、不改原型代码的提交 `64eb37a`。5 次运行中 3 次全部断言通过，2 次未全部通过。5 次全部列出，不作取舍。

| 运行 | Head | 作业日志 | 断言 | 红色基线 | `a10-deep-tree` 的三种机制 |
| --- | --- | --- | --- | --- | --- |
| 1 | `af12df3` | [第 1 次运行](https://github.com/octog/octog/actions/runs/52943127335/job/163914028110) | 126 条中 126 条通过 | 两条均通过，各 3 条中 3 条 | Job、枚举和 `taskkill` 均为 proven |
| 2 | `af12df3`，重跑同一作业 | [第 2 次运行](https://github.com/octog/octog/actions/runs/52943127335/job/163917926412) | 126 条中 126 条通过 | 两条均通过，各 3 条中 3 条 | Job、枚举和 `taskkill` 均为 proven |
| 3 | `af12df3`，重跑同一作业 | [第 3 次运行](https://github.com/octog/octog/actions/runs/52943127335/job/163919489281) | 126 条中 126 条通过 | 两条均通过，各 3 条中 3 条 | Job、枚举和 `taskkill` 均为 proven |
| 4 | `64eb37a` | [冻结代码上的第 4 次运行](https://github.com/octog/octog/actions/runs/52945826186/job/163923043478) | 126 条中 124 条通过 | 未执行（`run` 步骤非零退出） | Job 和枚举为 proven；`taskkill` 在 30 秒后为 unknown(grace-expired) |
| 5 | `64eb37a`，重跑同一作业 | [冻结代码上的第 5 次运行](https://github.com/octog/octog/actions/runs/52945826186/job/163927336056) | 126 条中 124 条通过 | 未执行（`run` 步骤非零退出） | 枚举和 `taskkill` 为 proven；Job 在 30 秒后为 unknown(breakaway) |

第 1 至 3 次运行的 66 条 `RESULT` 行结果一致；它们的证据文件只有 reason 字段中的 PID、耗时和临时目录名不同。第 4、5 次运行各有且只有一个场景与它们不同，而且失败的机制不同。第 4 次运行中，`a10-deep-tree-taskkill` 在 30 秒后为 unknown(grace-expired(alive=[6644]))：按父子关系遍历触及 41 个 pid 而不是 40 个，仍存活的那个进程不在记录的 40 个进程之内；`taskkill` 路径不记录它触及的进程的映像名和创建时间。第 5 次运行中，`a10-deep-tree-job` 在 30 秒后为 unknown(breakaway(pid=6260))：遍历触及 41 个 pid，`outside-job` 行给出的进程是 `vctip.exe`，它是 runner 映像中的进程，创建时间早于树根。两者都是“观察结果”一节描述的边界，即从树根做父子关系遍历时树根的 PID 号此前被用过；它是否出现取决于偶然，第 4 次运行是第一次经 `taskkill` 路径出现。因此 A-10 行并不稳定：5 次运行中 3 次通过，哪个场景失败取决于 runner 此前用过哪些 PID 号。除 A-10 外，其余各行在 5 次运行中结果相同。另有一个原因标签在运行之间变化而结果不变：`a02-exited-handle-open-enumerate` 在第 1、3、4、5 次运行中为 `unknown(terminate-failed)`，在第 2 次中为 `unknown(root-exited-before-enumeration)`。

每个证据文件以 `ENV` 行开头，把它绑定到所在的那次运行。5 次运行记录的 `CI=true`、`OS_PRODUCT=Microsoft Windows Server 2025 Datacenter`、`OS_VERSION=10.0.26100`、`OS_BUILD=26100` 和 `POWERSHELL_VERSION=5.1.26100.34029` 相同。`BINARY_SHA256` 在第 1 次运行为 `12dec6e5dac1a49448e1694c93d70834412320c685bdf8d0baf921332109d9f4`，第 2 次为 `5251883be2474750cef4fd8630e8551fc53d3379230c14282657d11a620bbdf8`，第 3 次为 `3baead94c3776522d8528ee661dc816e71c6b27031e25c73b1f53b58d4fbfc61`，第 4 次为 `2a1660e25a4799337c083972f7a52e2675a9f240b2e211c7efff072d6d8cd9a4`，第 5 次为 `cc4044b8ee989cbd49b285b43c0bf67768987bf68d94aca8b54813d8c926d2ff`。每次运行都在新的 runner 上构建自己的二进制，所以这个哈希标识的是该次运行的二进制，不应期望它重复出现。下表中的耗时取自第 1 次运行；第 2、3 次运行结果相同，耗时相差不到 100 ms，唯一例外由上述变化的标签造成：`a02-exited-handle-open-enumerate` 在结果为 unknown(terminate-failed) 时约 3 秒，在结果为 unknown(root-exited-before-enumeration) 时为 13 ms。

更早的运行只是历史记录，不是冻结代码的结果。第 4 次运行（head `14fa269`，[作业日志](https://github.com/octog/octog/actions/runs/52934636357/job/163885624505)，126 条中 124 条通过，两条失败都在 `a10-deep-tree-job`）和第 5 次运行（head `ebece1c`，[作业日志](https://github.com/octog/octog/actions/runs/52936093395/job/163890512829)，126 条全部通过）的测量早于安全修复 `7014d76`；该修复修改了 `run.rs` 和 `stop.rs`，使原型只结束自己启动并记录的进程，见“观察结果”。第 4 次运行首次记录到父子链遍历触及树外进程。`7014d76` 上的运行（[作业日志](https://github.com/octog/octog/actions/runs/52939656809/job/163902391733)，126 条全部通过，两条红色基线通过）是修复后代码的第一次运行；`af12df3` 只在这份代码上增加了 `ENV` 行，没有改动任何判定规则和断言。由于这份代码上的前 3 次运行通过、后 2 次未通过，上面把 5 次运行一并报告，不单独把 3 次通过的运行当作结果。前三次运行的数据不作为结果：第 1 次驱动进程提前结束，第 2 次和第 3 次受到原型脚手架缺陷影响，脚手架修正后重新测量。

| 矩阵行 | 结果 | 用例、命令与断言 | 证据位置 |
| --- | --- | --- | --- |
| A-01 | PASS | `run --scenario a01-tree-stop`：Job、枚举、`taskkill` 三种机制下 `identity.handle-proven`、`identity.creation-time-proven`、`identity.named-object-held`、`stop.proven`、`stop.confirmed-three`、`stop.no-survivor` 全部通过，三次运行均如此。第 1 次运行的停止耗时为 15 ms、13 ms、264 ms | 第 1 次运行作业日志 `RESULT row=A-01`、`ASSERT PASS scenario=a01-*` |
| A-02 | PASS | `a02-child-exits-first`：Job 为 proven（14 ms，Job 列表含孤儿孙进程）；枚举与 `taskkill` 为 unknown(enumeration-incomplete)，孤儿孙进程随后由应急回收结束。`a02-exited-handle-open`：句柄与按 PID 的创建时间都证实是原进程，状态 exited(0)；停止为 unknown(root-exited-before-enumeration) 或 unknown(terminate-failed)。宽限期边界：`a02-grace-boundary-exited` 实测为 unknown(grace-expired)，`a02-grace-boundary-alive` 为 unknown(grace-expired)，`a02-grace-before-boundary-real` 为 proven（301 ms），`a02-grace-past-boundary-real` 为 unknown(grace-expired)（503 ms）。合同要求每种情况结果确定：四个边界场景在三次运行中都给出了确定结果 | 第 1 次运行作业日志 `RESULT row=A-02`，`ASSERT PASS scenario=a02-*` |
| A-03 | PASS | `a03-no-child`：proven。`a03-no-handle`：句柄来源为 unknown(no-record)，按 PID 的创建时间为 proven，停止为 proven。`a03-grace-unset`：proven。`a03-grace-zero`：unknown(grace-expired)。均无 panic，应急回收后无残留 | 第 1 次运行作业日志 `RESULT row=A-03`，`ASSERT PASS scenario=a03-*` |
| A-04 | PASS | breakaway 尝试在未设 `BREAKAWAY_OK` 的 Job 上被拒（创建子进程失败，错误 5），设了之后子进程逃逸，结果 unknown(breakaway)。Job 创建失败为 job-creation-failed(3)，关联失败为 job-assign-failed(6)，结束失败为 terminate-failed(错误 5)，四种原因互不相同；每次失败后树都被报告为仍在运行，应急回收后无残留 | `RESULT row=A-04`，`ASSERT PASS scenario=a04-reasons-distinct errors.four-distinct` |
| A-05 | PASS | 交付提交后 `git status --porcelain=v2` 只剩仓库原有的未跟踪文件；CI 的 `architecture` 作业通过；`src/**`、`crates/**`、`tools/archcheck/**`、根 manifest 与锁文件、规格均无改动 | CI `architecture` 作业；PR 正文的仓库侧证据 |
| A-06 | N/A | 没有新增配置项 | — |
| A-07 | PASS | 场景 `a07-pid-reuse`：创建时间比较为 mismatch，仅用 PID 判定为 proven，重启后的 supervisor 读到 mismatch，三次运行均如此。红色基线在三次运行中都已执行：`red --mutant pid-only-identity` 的副本在 `identity.creation-time-not-proven-on-pid-reuse` 和 `identity.resumed-not-proven-on-pid-reuse` 上失败，未修改的二进制通过，副本已删除；`red --mutant assume-stopped` 的副本在 `stop.unknown-when-descendant-escaped` 上失败（并因此也在 `stop.claim-matches-survivors` 上失败），未修改的二进制通过，副本已删除 | 第 1 次运行作业日志 `RESULT row=A-07`；每次运行的步骤 `Run the red baselines of the prototype` |
| A-08 | PASS | 产品 manifest、根 `Cargo.lock`、工具链与 workspace 无改动；`cargo metadata` 只列出 `octog`、`octog-supervisor`、`octog-archcheck`、`octog-eval` | PR 正文的仓库侧证据 |
| A-09 | PASS | 重启后：创建时间 proven，命名对象 held，句柄来源 unknown(no-record)；worker 退出后状态为 exited(0)。supervisor 崩溃且无第二个持有者：`KILL_ON_JOB_CLOSE` 触发，树全部结束，重启后无法再打开 Job（err(2)）。有第二个持有者（等待 Job 的时限 10 秒，实际打开）：崩溃 500 ms 后树仍存活，重启后的 supervisor 按创建时间认出原 worker，按名字打开 Job 并结束其中 3 个进程，无残留。句柄关闭：`KILL_ON_JOB_CLOSE` 触发。停止中取消：unknown(cancelled)，2 ms，不作任何停止声明。宽限期到期：unknown(grace-expired)，1000 ms | `RESULT row=A-09`，`NOTE row=A-09 ... holder-wait-ms`，`ASSERT PASS scenario=a09-*` |
| A-10 | PASS（第 1 至 3 次运行）；FAIL（第 4、5 次运行，各有一个场景）；FAIL（历史上的第 4 次运行，安全修复之前） | 深度 3、每层 3 个分支，共 40 个进程。第 1 至 3 次运行：Job 为 proven，18 ms、16 ms、16 ms；枚举为 proven，15 ms、14 ms、17 ms；`taskkill` 为 proven，295 ms、340 ms、392 ms；每种机制触及 40 个 pid；断言全部通过。第 4 次运行：Job 为 proven（21 ms）、枚举为 proven（16 ms），触及 40 个 pid；`taskkill` 在 30 秒后为 unknown(grace-expired(alive=[6644]))，触及 41 个 pid。第 5 次运行：枚举为 proven（18 ms）、`taskkill` 为 proven（480 ms），触及 40 个 pid；Job 在 30 秒后为 unknown(breakaway(pid=6260))，触及 41 个 pid，Job 之外的进程是 `vctip.exe`，创建时间早于树根。第 4、5 次运行中，所列场景的 `stop.proven` 与 `stop.within-upper-bound` 两条断言失败，见“观察结果” | 5 次运行的作业日志，`RESULT row=A-10`、`NOTE row=A-10 scenario=a10-deep-tree-* stop-ms=...` 和 `... outside-job=...` |
| A-11 | N/A | 没有写入路径 | — |
| A-12 | N/A | 没有触及授权面 | — |
| 非 Windows 平台 | N/A | 原型只调用 Win32 接口；在 macOS 与 Linux 上二进制打印 `NOT_RUN` 后退出 | — |

## 观察结果

**按父子关系遍历会把树外进程误认为后代。** 在 `a10-deep-tree-job` 里，40 个进程的树按父 PID 求闭包时得到 169 个进程。诊断记录（每个 Job 外进程的映像名、创建时间、状态，以及树根的创建时间）显示：[A-10 记录到的 129 个 Job 外进程](https://github.com/octog/octog/actions/runs/52934636357/job/163885624505)全部不是原型进程，映像名包括 `svchost.exe`、`csrss.exe`、`cargo.exe`、`pwsh.exe`、`Runner.Worker.exe` 和驱动进程自身；它们的创建时间都早于这棵树的根进程。原因是根进程的 PID 恰好与某个早已退出的进程的 PID 相同，而那个进程留下的子进程仍把这个数字记作父 PID；闭包从这一个进程出发，又把它真正的后代全部拉了进来。Job 成员列表本身不受影响：[历史上的第 2 次运行](https://github.com/octog/octog/actions/runs/52931172364/job/163874100932)里同一测量用 17 ms 确认了 40 个进程。当时的原型把这个结果记为 unknown(breakaway)，因为从 Job 的角度看，一个父链能到达根进程却不在 Job 里的进程，与真正 breakaway 出去的进程无法区分。

同一测量在历史上的第 5 次运行里触及 40 个 pid 并在 30 ms 内确认停止，在冻结代码上的第 1 至 3 次运行里分别为 18 ms、16 ms 和 16 ms，所以这个边界只在树根恰好复用了一个旧 PID 时触发，并不是每次都会出现。

**冻结代码上的 5 次运行中有 2 次出现同一边界，其中 1 次经由 `taskkill`。** 第 5 次运行在修复后的代码上重复了历史上的第 4 次运行：Job 机制的遍历触及 41 个 pid，Job 之外的进程是 `vctip.exe`，创建时间早于树根；按现有规则结果为 unknown(breakaway)。第 4 次运行是新情况：`taskkill` 机制的遍历触及 41 个 pid，`taskkill /T /F` 执行后，有一个不在记录的 40 个进程之内的进程在宽限期结束时仍然存活，因此原型的确认返回 unknown(grace-expired)。证据没有说明那是哪个进程：`taskkill` 路径不记录其遍历触及的进程的映像名和创建时间，`taskkill /T /F` 在该次运行中实际结束了什么也没有记录。因此，本文前面说没有测量 `taskkill` 在这种情况下的行为，只对该命令自身成立；原型在 `taskkill` 之后的确认行为现已测得，结果为 `unknown`。第 4 次运行没有直接证据，因为该二进制的 `taskkill` 路径不记录其遍历触及的进程。因此原型现在在启动 `taskkill` 之前，为遍历触及的每个 pid 写一行 `walked` NOTE：映像名、创建时间、该进程是否早于树根创建（`created-before-root`），以及它是否是原型自己启动并记录的进程（`recorded`）。这只是诊断输出，不改变任何判定规则和断言。

仅凭父 PID 无法确定进程属于当前这棵树。上述观察记录了原型在 `taskkill /T` 执行后如何确认停止。它们无法证明该命令本身结束了哪些进程。

**哪些进程需要确认停止。** 从 `f6c262e` 起，原型在遍历父链时用 `GetProcessTimes` 读取创建时间。若进程的创建时间严格早于记录的根进程，它就不属于这棵树。其整条分支仅保留在原始遍历记录中，包括根进程创建后才启动的子进程。时间相等或读不到时间本身都不足以排除进程。三种机制均用过滤后的父链判断停止。根进程、预期 PID 和 Job 成员仍独立纳入确认范围，因此真正逃离 Job 或漏枚举的后代仍可阻止停止确认。

A-10 用 `handles-or-pids-touched` 记录原始遍历数量，用 `enumerated` 记录过滤后的数量。`outside-job`、`not-owned` 和 `walked` 行保留被排除分支的证据。过滤无法约束 `taskkill /T /F` 自己的遍历。A-10 仍要求三种机制各自确认停止，耗时严格小于 30 秒。

**进程无法打开时如何判断。** 对于非零 worker PID，在访问参数固定的前提下，原型将 `OpenProcess` 错误 87（`ERROR_INVALID_PARAMETER`）视为 `Gone`。PID 为零时的这项错误和其他所有打开失败，包括错误 5（`ERROR_ACCESS_DENIED`），均返回 `Unopenable`，按可能仍存活处理。创建时间读取失败也不能证明 PID 已复用。此规则用于停止确认。身份检查在无法打开进程时仍返回 `unknown`。

2027-01-01 核对了 Win32 的 [OpenProcess](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openprocess) 和 [GetProcessTimes](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes) 文档。把错误 87 解释为 PID 不存在只适用于本原型的这项检查。A-09 在没有第二个句柄持有者的崩溃场景中，确认进程树停止后观察到 `gone(87)`。

**`TerminateJobObject` 返回时进程不一定已经退出。** `a02-grace-boundary-exited` 在边界上的首次观测里 worker 仍然存活，结果为 unknown(grace-expired)。合同要求该场景结果确定，实测结果是确定的；是否需要单独一次确认观测留给后续决定。

**哪些进程会被结束。** 在 `7014d76` 之前，历史第 4 次运行的枚举和应急回收都直接采信父链遍历结果，曾在一次性托管 runner 上尝试结束树外进程。修复保留了判定规则和断言。

枚举和应急回收可以结束已记录的 worker、child、grandchild 和深层树节点。两条路径都通过打开的句柄读取创建时间，与记录核对后再用同一句柄结束进程。缺少记录、核对失败或创建时间不同都会阻止这次终止操作。仅凭父 PID 不足以结束进程。

测试驱动不记录 `crash-subject` 和 `job-holder` 自身的 PID。它们分别在收到 `crash.now` 和 `holder.stop` 文件信号或各自等待超时后自行退出。`job_holder` 目前把 `DEFAULT_LIFETIME_MS` 传给 `Duration::from_secs`，因此等待 `holder.stop` 的上限是 60,000 秒。

A-07 对诱饵调用 `track`，但不把它加入 worker 树的应急回收集合。该场景通过已持有的 `Child` 句柄调用 `kill` 和 `wait`。作为兜底，`Harness::drop` 会对仍在运行的已记录进程（包括记录成功的诱饵）核对创建时间，再尝试结束它们。

终止 Job 会作用于 Job 成员。外部命令 `taskkill /T /F` 独立遍历父链，原型无法将它限制在已记录的进程内。只应在一次性环境中运行。

# Windows 运行作业

`.github/workflows/ci.yml` 中的 `windows-process-identity` 作业在 PR 上自动运行，使用 `windows-latest`。作业检出仓库，确认原型目录存在（缺失即失败），安装 Rust 1.95.0、rustfmt 和 Clippy。原型没有依赖，因此该作业不使用 Cargo 缓存。其他作业保持不变。

原型不在根工作区内。作业在 `prototypes/windows-process-identity/` 中依次运行 `cargo fmt --check`、`cargo clippy --locked --all-targets -- -D warnings` 和 `cargo test --locked`。随后执行全量场景、独立的 A-04 检查和两组反证。作业打印四份证据文件并上传为 `windows-process-identity-evidence`。单测结果见作业日志。

`.github/workflows/AGENTS.md` 规定 CI 只自动化 AGENTS.md 已登记的命令，而 v1 合同禁止修改 AGENTS.md。负责人在同一补充决定中授权在根 `AGENTS.md` 的验收命令部分增加一条登记，写明原型的命令和 `windows-process-identity` 作业，做法与 #66 登记 `real-binary-e2e` 相同；除这一条登记外 AGENTS.md 不变，`.github/workflows/AGENTS.md` 无需同步修改。

运行环境是 GitHub 托管的 Windows runner（Windows Server），不是 Windows 11。合同的 Environment 字段写的是 Windows 11 和 PowerShell；本草案没有一行证据依赖 Windows 11，原型也不通过 PowerShell 脚本调用 Win32 接口。PowerShell 只用于一件事：读取操作系统版本、它自身的版本和原型二进制的哈希，写入 `ENV` 行。若日后有场景需要 Windows 11，该行须单独写明。

# Drawbacks

- 原型含有 `unsafe`，与“仓库禁止 unsafe”的表述冲突。负责人已授权它位于产品 crate 之外，但 invariant 8 的原文没有改，读者需要同时看 AGENTS.md 的登记才能知道这一处例外。
- 新增一个 Windows CI 作业，每次 PR 都会构建并运行原型，占用 runner 时间。
- 结果只在运行过它的 Windows 版本上成立；托管 runner 的版本随 GitHub 更新，不同时间的运行可能落在不同的 Windows Server 版本上。
- 红色基线验证的是原型自己的断言能被破坏，不是产品代码的任何行为。

# Rationale and alternatives

- **把原型放在根目录 `tests/` 下**：这些测试目标属于根产品包 octog，会让 `unsafe` 和 Win32 声明进入产品包，并要求改动根 manifest。没有采用。
- **引入 `windows-sys` 之类的 crate**：可以省去手写声明，但任何新依赖都要求同步修改 phase 值、允许表和规格，合同明确排除。原型没有依赖。
- **把 Job Object 当作身份来源**。重启后能否重新打开命名 Job 取决于是否还有其他持有者。仅凭 Job 句柄无法确认记录的 PID 仍指向原 worker。原型把 Job 用于子句二。
- **在运行时注入之外再做源码注入**：`red` 直接改一条语句，而不是通过运行期开关。这样副本与真实代码只差一处，断言面对的是被改过的行为本身。
- **不做这件事的影响**：Windows 上的停止确认继续只有 `taskkill` 一条路径，根进程先死时的孤儿后代仍不可达，身份问题继续没有可比较的记录。

# Prior art

- 规格 §5.2 已记录 Job Object 与 `taskkill` 的取舍，并写明 `taskkill` 无法覆盖根进程先死的情形。
- RFC 0127 的 Unix 原型用进程组确认停止，并把“信号发送成功不能证明停止”作为验收前提；本草案沿用同一原则，只把确认对象换成 Windows 的进程与 Job。
- RFC 0006 §2.4 的崩溃恢复语义是本草案映射两个子句的依据。

# Unresolved questions

- 原型中的 `unsafe` 是否允许，以及 CI 规矩与“禁止修改 AGENTS.md”的冲突如何处理：这两项已由 octog/octog#67 的补充决定（评论 8248475018）答复，见“原型”与“Windows 运行作业”两节。
- **mismatch 如何映射。** 它是“记录已失效”的确定证据，而不是“无法判断”。把它并入 unknown 还是单列，需要结合 Phase 23 的对账语义决定。
- **是否另开后续改动来修订 invariant 8 与依赖允许表。** 本草案不回答。
- **有第二个句柄持有者时 Job 可以在 supervisor 重启后被重新打开。** 这是否是一个可接受的部署形态，本草案不回答。

# Future possibilities

- 既然产品 crate 之外的 `unsafe` 原型已获授权进入仓库，Windows 上的停止确认可以按本草案的实测结果另开 RFC；是否推进由维护者决定。
- 若 Job Object 进入生产，需要同时定义 Job 的命名、持有与重启后的处置，以及它与 Phase 23 崩溃对账的衔接。
- 子句一的身份源若要在生产中使用，记录格式需要包含创建时间，并在 supervisor 重启后强制比较。
