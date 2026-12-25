# 统一异步任务（R261）

## 目标

把“异步调用”做成 Nexus 的一等能力：调用方提交任务后立即拿到 `job_id`，目标设备上的 worker 领取并执行，调用方随时查询状态、取结果或取消。连接断开、常驻程序重启、Nexus 中继重连都不影响任务。

## 行为

### 任务模型与状态机

- 任务记录包含：`id`、`capability`、`owner`、`status`、`input`、`result`、`error`、`idempotency_key`、`worker`、`lease_until`、`attempts`、创建/更新/过期时间。
- 状态：`queued → running → succeeded | failed | canceled | expired`；进入终态后不再改变。
- 任务输入与结果各不超过 256 KiB；更大的内容应放 Drive/CAS，任务里只放引用。
- 默认有效期 24 小时，范围 1 秒到 7 天；未领取任务到期变为 `expired`，运行中到期则为 `failed` / `outcome_unknown`。
- 同一调用方、同一能力、同一幂等键、相同输入和规范化后的有效期重复提交返回原任务；同键改输入或有效期明确拒绝，不返回其他任务的结果。

### 执行模型

- 目标设备上的 worker 用 `nexus job work <能力> -- <命令...>` 领取任务；任务输入从标准输入传入，命令标准输出作为任务结果，`NEXUS_JOB_ID` / `NEXUS_JOB_CAPABILITY` 通过环境变量传入。
- worker 领取任务时获得租约（默认 60 秒）及持久化领取代次 `attempts`；续期、完成、失败必须匹配任务、worker 和代次，租约不超任务有效期。新 CLI 通过 V3 领取确认 daemon 支持续期，执行时按租约余量定期续期；不向不支持 V3 的 daemon 降级领取。V2 worker 可继续使用原有固定租约，旧未带代次的 worker 请求拒绝。续期拒绝或未确认则停止继续领活、非零退出、尽力结束直接子进程；不承诺撤销副作用。标准输入和输出并发处理，标准输出超过 256 KiB 明确失败，标准错误只保留有限前缀。
- 任意命令不能证明执行无副作用；租约过期、运行中取消、旧版已领取后重新排队的任务均标记 `failed` / `outcome_unknown`，不自动再次执行。worker 报告失败不自动重试。CLI 未获得完全匹配的完成/失败回执时非零退出，查询原任务并人工确认；不保证杀死子进程或回滚副作用。未领取任务取消仍为 `canceled`。新本机控制变体不改变节点间消息或 jobs-v1 数据布局。旧版 daemon 不具备此保护，活动任务期间不要降级。
- 任务簿持久化在数据目录的 `jobs-v1` 键里，常驻程序重启后仍在。新提交最多 1024 条；活跃任务不淘汰，带幂等键的终态回执至少保留到原有效期及结束后 24 小时两者中较晚者，超限时仅在新提交事务中淘汰最旧的可淘汰终态回执。无空间明确拒绝新任务，但同键同内容仍可查询原任务。旧版超量记录不自动清除活跃任务；幂等记录被合法淘汰后不承诺永久去重。
- 默认保持现有条数准入规则。只有显式启动 `nexus daemon --job-admission-budget`（或把同一参数写入 `nexus daemon install` 的服务定义）才启用实验性新任务字节额度：任务簿全局 64 MiB、每个稳定所有者 16 MiB（含本机 `local`）。每条终态记录按实际编码字节计量，排队/运行任务按不变字段编码大小加 256 KiB 最大结果及 4 KiB 可变元数据预留计量；全局另预留 10 字节映射长度。此为新任务准入额度，不是 RAM/磁盘硬上限。已有任务可完成/取消/到期，已有同键回执仍可取；身份轮换不能绕过全局额度。仅沿用原有条数超限淘汰规则，字节不足明确拒绝，不额外删除终态回执。若终态长期积累、额度不足且无法按原规则淘汰，可能持续拒绝新增任务，需要后续设计显式管理员清理/归档；本版不自动删数据，不应作为生产常在线任务权威节点的完整方案；需先设计明确的管理员归档/清理和容量可观测性。实验参数由启动参数控制，重启时必须保留；无参数、嵌入式及 Android 均保持原行为。旧版不认识此参数会明确拒绝启动，不能降级运行已启用的实验节点。
- 任务变更与自动到期更新只有本机 `store_put` 成功后才返回成功。写入报错时结果可能不确定（替换前或替换后报错），常驻程序本次运行内拒绝所有任务查询和变更，不能从未确认的内存状态答复；检查存储并重启后读取实际任务簿，再用原幂等键查询或重试。不承诺断电后持久性，也不把错误解释为任务一定未提交。

### 权限与审计

- 提交任务复用 `svc.connect@<设备>/svc/<能力>` 授权；查询、取结果、取消和列出按调用方身份隔离：远端设备与 agent 只能访问自己的任务，本机普通用户可管理本机全部任务。
- 新远端任务归属是当前签名名册根作用域内的设备公钥标识、Agent 公钥或已验证 Web 凭据注册摘要，不使用可变名称/标签；本机 Agent 与远端同一 Agent 使用相同身份。输出 `owner` 字段仍为字符串，远端值变为不透明标识，请勿解析为设备名。
- 升级前先排空旧远端活动任务。旧标签无法安全归属，不自动映射到当前名称；旧/其他根活动任务被隔离，未执行标记 `owner_unverified`，已启动标记 `outcome_unknown`，保留记录供本机管理员检查，不自动重领。保留期内同能力同幂等键的旧记录冲突明确拒绝，不泄露旧结果。未知根、设备移除、Agent 公钥撤销或 Web 凭据移除时拒绝此类活动任务。根轮换不自动迁移任务；不要用旧 daemon 降级读取同一任务簿。
- 任务授权仍在提交时完成。身份隔离和显式身份撤销不是每一步重新授权；本版没有持久化授权证明，尚不处理执行时 Agent 证书到期、权限变化或审批约束续验，因此不能作为开放远端领取、常在线权威节点的完整授权契约。
- worker 的领取/续期/完成/失败只经本机控制通道，agent 凭据不能调用；远端节点没有对应请求。
- 提交、读取、取消、列出写入审计（能力 `job.submit` / `job.read` / `job.cancel` / `job.list`，资源含 `job_id`）。

### 入口

- CLI：
  - `nexus job submit <设备>/<能力> [--input 文本 | --input-file 文件] [--idempotency-key 键] [--ttl 24h] [--wait] [--json]`
  - `nexus job status <job_id> [--node 设备] [--json]`
  - `nexus job result <job_id> [--node 设备] [--out 文件] [--json]`
  - `nexus job cancel <job_id> [--node 设备] [--json]`
  - `nexus job ls [--node 设备] [--capability 能力] [--json]`
  - `nexus job ls-page [--node 设备] [--capability 能力] [--limit 1..128] [--cursor 游标] [--json]`：仅返回任务编号、能力、状态、领取次数、时间；不返回输入、结果、幂等键、错误说明。按 (created_at,id) 排序，游标绑定当前调用身份和能力条件；原锚点不存在则明确失败，从第一页重查。每页读取当前状态，不保证跨页快照一致；新插入、删除可能影响遍历。旧版 daemon 或远端不支持时明确失败，不退回旧列表。
  - `nexus job work <能力> [--worker 名称] [--lease 60s] [--once] -- <命令...>`
- MCP：`nexus_job_submit`、`nexus_job_status`、`nexus_job_result`、`nexus_job_cancel`、`nexus_job_ls`。
- 节点间协议 19.31 新增 `JobSubmit` / `JobStatus` / `JobResult` / `JobCancel` / `JobList`，回应 `Job` / `JobResult` / `Jobs`；追加在末尾，旧版本回应“版本较旧”。

## 验收

| 编号 | 场景 | 期望 | 证据 |
| --- | --- | --- | --- |
| FP-R261-01 | 提交任务、worker 领取、完成 | 状态按 `queued → running → succeeded` 变化，结果可取 | `nexus-core-proto` 单测 `job_lifecycle_claim_complete` |
| FP-R261-02 | 租约过期 | `failed` / `outcome_unknown`，不重新领取 | 单测 `job_expired_running_attempt_has_unknown_outcome`（提交 acf973f 完整 CI 8/8 通过，真实 CLI 验收通过） |
| FP-R261-03 | worker 报告可重试/不可重试失败 | 均不自动重试任意命令 | 单测 `job_retryable_failure_is_not_requeued`（提交 acf973f 完整 CI 8/8 通过，真实 CLI 验收通过） |
| FP-R261-04 | 非当前 worker 或同名旧代次完成任务 | 拒绝，任务保持运行 | `job_wrong_worker_cannot_complete`、`job_same_name_stale_attempt_cannot_settle`（提交 acf973f 完整 CI 8/8 通过，真实 CLI 验收通过） |
| FP-R261-05 | 任务过期、运行中取消、超限输入、非法有效期 | 未领取过期变为 `expired`，运行中取消结果不确定；非法输入被拒绝 | `job_expires_and_rejects_bad_input`、`running_cancel_is_unknown_and_late_completion_rejected`（提交 acf973f 完整 CI 8/8 通过，真实 CLI 验收通过） |
| FP-R261-06 | 协议兼容 | 19.31 新消息编码固定，旧消息编码不变 | `cargo test -p nexus-wire --test compat`（fixtures/19.31.txt） |
| FP-R261-07 | 真实常驻程序 + 本地 worker | 提交、领取、完成、取结果闭环 | 沙盒实测 `PASS`（临时数据目录启动 `nexus daemon --local-only`，提交 `echo` 任务、`nexus job work echo --once -- cat`、`job status/result/ls` 均符合预期）；跨节点证据另见 FP-R261-10，真机 `NOT_RUN` |
| FP-R261-08 | 网页节点构建 | 新变体都是 `cfg(not(wasm32))`，网页节点不受影响 | `bash tools/build-web.sh --check` 在本环境 `BLOCKED`（未安装 `wasm32-unknown-unknown`）；未执行 |
| FP-R261-09 | 存储替换前/后故障注入、重启与幂等重试 | 不返回成功、不暴露未确认状态；重启重新读取实际写入结果 | 新增运行时单测；原修复提交 `9865f14` 完整 CI 51489575138（8/8）通过，整合新版 main 提交 b33a6844 完整 CI 8/8 通过并已合并 #258：`job_submit_store_error_never_acknowledges_or_exposes_unconfirmed_state`、`job_mutation_and_refresh_store_errors_fail_closed_until_restart`、`corrupt_jobs_store_does_not_reopen_as_empty`、`poison_latch_does_not_change_jobs_v1_encoding` |
| FP-R261-10 | 两台独立 Linux 主机，目标 worker 未运行/daemon 停止、双方重启 | daemon 在线时可排队，重复提交同一幂等键仍为同一任务；停止目标 daemon 后，另一次提交明确拒绝（CLI exit 107 `unreachable`，非外层测试进程超时），重启未出现额外任务；worker 执行一次、结果字节一致，双方重启仍可取回结果及同幂等键任务 | 2026-12-24 v0.6.12 实际双主机 Linux（独立内核启动）`PASS`。只验证已有版本的远端任务路径；不表示新修复已验收、目标 daemon 离线可排队、硬件断电持久性或 Android/Codex 自动续接。 |
| FP-R261-11 | 真实本机 worker 非零退出、过期回执及新旧 CLI/daemon | 正常一次执行；失败和不确定回执非零退出；过期和重启不得重复执行；旧控制协议不能启动命令 | `tools/job_worker_e2e.py` 实际运行通过：提交 acf973f，完整 CI 51543461233（8/8）、混跑实际 v0.6.12 job 159297843469；未证明断电、远端排队或租约续期。 |
| FP-R261-12 | 幂等键绑定输入/有效期与队列满 | 同键同内容原回执、变更输入/有效期拒绝、活跃与保留期内回执不淘汰、满时拒绝新提交 | 提交 6cbb5c4 完整 CI 51563110430（8/8）通过，#265 已合并。 |
| FP-R261-13 | 本机长任务租约续期与并发管道 | 超过两倍初始租约仍一次完成；daemon 中断不重复执行；错误代次/过期拒绝、持久化故障不返回成功；输入输出同时处理，超限输出明确失败 | 候选核心、运行时、CLI 单测及真实本机测试，待编译/CI。 |

| FP-R261-14 | 稳定远端任务归属与旧身份迁移 | 设备改名不改归属、同名不同身份隔离、Web 会话续期身份稳定、显式撤销拒绝、旧任务隔离且写失败不假确认，重启保留 | 候选单测，完整 CI 与真实跨机未运行。 |
