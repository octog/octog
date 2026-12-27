---
title: "RFC 0000：可信宿主的人工核验 HTTP 入口"
description: "定义逐请求授权、证据校验和单笔不确定副作用的原子核验。"
---

简体中文 | [English](0000-authenticated-operation-review.en.md)

- Proposal Name: `authenticated_operation_review`
- Start Date: 2026-12-27
- RFC PR: [octog/octog#0000](https://github.com/octog/octog/pull/0000)
- Tracking Issue: [octog/octog#89](https://github.com/octog/octog/issues/89)

# 摘要

提议让已认证、获授权的操作者通过可信宿主提交一次人工核验。宿主确认身份和证据，
octog 通过既有事务记录结论并迁移 Task。独立服务缺少宿主授权时始终拒绝核验。
本提案与[规格](../PROJECT_SPEC.md) §11.4.1 同步评审。

# 动机

进程可能在外部操作成功后、写回结果前退出。启动恢复将操作标为 `Unknown`，所属 Task
挂起等待核验。现有 `OperationReviewHostService` 没有 HTTP 调用方，已有可信宿主路由只接收
授权与否，无法标识审查者。[octog/octog#88](https://github.com/octog/octog/issues/88)
要求每个决定都能追溯到证据和责任人，同时禁止重放原操作。

# 用户级说明

操作者在宿主核对外部结果，选定目标后提交已登记的证据引用。例如，宿主确认下列引用对应
这次操作的成功回执。

```http
POST /api/operations/op-17/review HTTP/1.1
Content-Type: application/json

{"outcome":"ConfirmedSuccess","evidence_type":"ReadOnlyExternalQuery","evidence_ref":"ev-93f61c78d4814896b7e6702a92a2bce1"}
```

宿主在进程内附加授权。将上述报文直接发给默认独立服务只会得到 `401`。成功提交返回
`204`，响应没有正文。重复请求返回 `409`，不会返回先前核验内容。三种结论都保留
`operations.status = Unknown` 和原执行时间，核验时间单独记录。

| `outcome` 写入 `review_status` | Task 从 `NeedsHumanCheck` 转入 | 含义 |
| --- | --- | --- |
| `ConfirmedSuccess` | `Queued` | 经 Scheduler 正常重验，禁止自动重放 |
| `ConfirmedFailure` | `Cancelled` | 证据确认失败 |
| `ManuallyClosed` | `Cancelled` | 人工决定停止追查，不推定外部成败 |

# 技术级说明

## 宿主和服务边界

1. 由 `build_persistent` 装配的主 Router 注册该路由。可信宿主可包装同一 Router，
   用自己的凭据来源逐请求认证并授权审查指定 Operation，在请求扩展中注入类型化上下文，
   包含获准的 `operation_id`、脱敏 `reviewer` 和宿主生成的唯一 `review_id`。宿主提供
   可信时钟及证据校验能力。身份不得来自客户端 JSON、查询参数、普通请求头或全局授权开关。
2. 路由中间件在解析正文及查询存储前验证上下文、身份及目标绑定。未认证、越权、身份缺失
   或绑定不符一律返回 `401`。默认独立服务没有该上下文。保留既有其他路由的授权策略，
   不新增登录、会话、CSRF 机制或配置。使用浏览器会话的宿主负责防止跨站请求伪造。
3. 仅接受示例中的三个必填字段。拒绝多余字段、查询参数、空值和未知枚举。
   通过内部只读 Port 按 Operation ID 查找 `task_id`、`attempt_id`、`tool_name`、
   `args_hash`。缺失返回 `404`。不增加公开读取接口，也不依赖可为空的幂等键。
4. 宿主验证 `ReadOnlyExternalQuery`、`IdempotentResultQuery` 或 `HumanVoucher`
   的摘要或受控引用确实对应目标、证据类别和决定。人工凭证必须绑定上述四项。
   仅有合法格式不足以证明有效。无法核实即拒绝，不接受原始响应、凭据、敏感路径或模型输出。
   按 `OperationReviewRequest::validate` 检查标识、身份和引用非空白且各不超过 512 字节，
   核验时间为可表示为 `i64` 的非负 epoch 毫秒。已验证的引用原样保存。
5. 仅在 `bootstrap/composition_root.rs` 注入类型化调用边界，接到
   `OperationReviewHostService::submit`。HTTP Adapter 不引用 runtime，SQL 留在
   `adapters/storage/`。不修改 `main.rs`，不引入依赖、迁移或外部写操作。

## 事务及错误

唯一写入口为 `OperationReviewRepository::submit`。内部查询只为构造请求提供信息。
事务必须在同一 `BEGIN IMMEDIATE` 内重验归属、目标 `Unknown + Unreviewed`、Task
`NeedsHumanCheck` 和合法 FSM 边。若同一 Task 另有 `Executing` 或未核验 `Unknown`，
整笔拒绝。重新入队还要求同一 Task 的其他 `Unknown` 均已核验为 `ConfirmedSuccess`。
上线前须单独验证这项事务护栏，禁止用 HTTP 预查代替。多笔聚合决策另行评审。

条件更新、追加一条核验、Task 迁移、审计事件、`task.operation_review` Outbox、
清理该 Task 的票据和审批及对应 Attempt 的锁一起提交或回滚。其他 Attempt 的锁保持不变。
失败回滚后允许以同一核验 ID 重试。提交后即使换 ID 也不能再次核验。请求不启动工具、
工作进程或工作区，也不改变审批及票据时限。

错误响应仅返回稳定的 `error` 代码。按类型映射，禁止解析错误文本。

| HTTP | `error` | 原因 |
| --- | --- | --- |
| 401 | `unauthorized` | 缺少有效的宿主授权 |
| 404 | `not_found` | 已授权查询无目标 |
| 409 | `review_conflict` | 重复、状态或归属冲突、其他未决操作 |
| 422 | `invalid_request` | 请求或证据无效 |
| 503 | `service_unavailable` | 存储、宿主验证服务或可信时钟不可用 |

核验表、事件和 Outbox 可携带脱敏身份和核实后的引用。日志和错误响应不得包含证据引用、
正文、凭据或底层错误详情。回退时移除宿主授权注入即可停止接受新核验，已提交事实保留。

## 建议验收与实施前提

以 [octog/octog#89](https://github.com/octog/octog/issues/89) 为基础，建议按下表修订并
重新批准契约。使用临时 SQLite 和真实组合入口，在最终提交记录每行结果、命令及执行用例数。

| 验收项 | 可观察结果 |
| --- | --- |
| A-01、A-02 | 三种结论符合上表。启动后先确认锁、票据和审批存在，再验证清理和各一条核验、事件及 Outbox。 |
| A-03、A-04 | 覆盖缺字段、错误枚举、空白、512/513 字节、伪造引用、错误状态及目标缺失。拒绝前后各表内容一致。 |
| A-05、A-08 | 原路由、工作区测试、格式、独立二进制检查、Clippy、架构和测试隔离门禁通过，锁文件不变。 |
| A-06、A-10 | 没有新配置或列表 API。内部查询按目标定位，护栏限于所属 Task。 |
| A-07 | 仅用基线已有的主 Router 接口匿名提交。基线为 404/405，变更后为 401。编译错误不算反证。 |
| A-09、A-11 | 并发及重复提交只成功一次。注入提交前故障验证完整回滚。同一 Task 含另一未决操作时三种结论均被拒绝。 |
| A-12 | 无授权、伪造请求头、错目标及未授权畸形正文统一 401，查询和写入次数为零。获授权时拒绝正文中的身份字段，合法请求只记录注入身份。 |

宿主注入测试只能证明进程内受保护入口可用。默认二进制拒绝、真实代理和身份提供方的验证
分别报告，不得据此声称独立服务已开放认证写入。

# 缺点

宿主须提供身份和证据校验。每次核验增加一次内部查询。多个未决操作并存时仍需等待后续方案。

# 理由与备选方案

只保留库调用会让 HTTP 操作者继续缺少入口。信任客户端声明的身份会破坏审计归属。
在 octog 内实现登录会扩大凭据管理范围。使用现有事务能集中处理并发和回滚。

# 先例

[RFC 0093](0093-operation-review.md) 预留了认证核验流程。本提案以规格 §11.4、§17.8、
§17.9 和既有仓储测试为准，澄清该 RFC 中关于改写执行事实及失败后 Task 状态的相互矛盾描述。
鉴权顺序沿用可信宿主保留编排路由的做法。

# 未决问题

合并前须确认宿主注入是否满足 A-12，以及独立服务默认拒绝是否符合交付边界。实施前须修订
A-01 和 A-02 对执行状态的预期，批准内部查询及相关文件范围，并确认跨操作事务护栏已就绪。
若要求独立二进制直接认证操作者，需另行设计和批准。

# 未来可能性

只读自动核对由 [octog/octog#90](https://github.com/octog/octog/issues/90) 单独评审。
操作查询界面、多笔聚合核验和独立服务认证集成均超出本提案范围。
