# R277 doctor 入网分阶段诊断（P0-3）

## 来源

方案文档 §3.2 P0-3：现状已有 `nexus doctor`（`crates/nexus-cli/src/doctor.rs`）、R265 设备审批阶段归因与管理界面审批队列，但缺少**入网全链路可视化**。本需求按入网旅程给出阶段化检查项，把每类失败归类到唯一阶段并给出可执行下一步；CLI `--json` 与管理端共用同一套可序列化诊断结构。

> 编号说明：R270–R274 由其它分支占用，R275 为官方托管发现默认，R276/R278 为并行任务；本需求编号 R277，不改号。

## 行为合同

### 共用结构（`nexus-wire`）

新增纯类型模块 `crates/nexus-wire/src/enrollment_diagnosis.rs`，不新增 Ctl 请求/回应变体，不改变数据面协议，不升 `WIRE_MINOR`：

- `EnrollmentStage`：稳定英文阶段枚举（serde `snake_case`），`as_str()` 取值固定：

| 阶段标识 | 级别 | 归类条件 | 下一步建议要点 |
| --- | --- | --- | --- |
| `discovery_unreachable` | fail | 发现端点未配置/连不上（daemon 上报的同步或发布错误文案，无 TLS/证书关键词） | 核对发现服务地址与本机网络；自建服务用 `nexus discovery serve` 启动 |
| `tls_invalid` | fail | 发现端点 TLS / 证书固定指纹校验失败（错误文案含 证书/TLS/pin/指纹/rustls/webpki/issuer/self-signed 等） | 核对 `pinned_ca_sha256` 与服务端证书指纹；使用受信 CA 或 `nexus discovery migrate` 修正固定指纹 |
| `bad_short_code` | fail | 短码/邀请解析失败：格式错误、网络标识不匹配、邀请不存在或已被使用 | 从邀请里完整复制 `nxi1-...` 邀请码；确认邀请未过期、未用过；必要时请管理员重新签发 |
| `expired` | warn | 邀请或本机申请已超过 `expires_at` | 邀请/申请不可续期；请管理员重新签发邀请，再用新邀请码申请 |
| `pending_approval` | info | 申请已提交，等待管理员核对 SAS/公钥指纹 | 管理设备 `nexus enroll list` 查看；核对一致后 `nexus enroll approve <request_id>` |
| `rejected` | fail | 申请被管理员拒绝（带拒绝原因） | 联系管理员确认拒绝原因；核对身份后由管理员重新签发邀请并再次申请 |
| `revoked` | fail | 入网授权被撤销 | 如需恢复，由管理员重新批准入网 |
| `roster_not_synced` | warn | 申请已批准，但本机尚未确认成员授权入册（`joined=false` 或名册版本缺失） | 重启本机 daemon 后 `nexus enroll status` 复查；仍未入册再核对成员授权 |
| `relay_unreachable` | warn | 在途申请/已入网状态下没有可达的中继候选 | `nexus relay ls` / `nexus rendezvous ls` 检查候选；配置可达的自有中继或锚点 |
| `idle` | info | 本机未在入网流程中（无申请记录、也未入册） | 管理设备签发邀请；新设备 `nexus enroll request <邀请码>` |
| `unavailable` | info | 诊断所需状态取不到：查询失败或旧 daemon 不支持对应请求 | 升级本机 daemon 后重试 `nexus enroll status` / `nexus doctor` |
| `ok` | ok | 已入册且入网链路正常 | 无 |

- `EnrollmentDiagnosisStatus`：`ok` / `info` / `warn` / `fail`，与 doctor 检查状态对应。
- `EnrollmentDiagnosis { stage, status, label, detail, suggestion, reason }`：`label` 为中文阶段名；`suggestion` 为可执行下一步（无则 `null`）；`reason` 用于 `unavailable` 或保留原始失败原因。

### 归类规则（唯一阶段）

`crates/nexus-cli/src/enrollment_diagnosis.rs` 的纯函数 `classify(DiagnosisInput)` 按入网旅程顺序归类，**每条诊断只命中一个主阶段**：

1. 状态查询失败 → `unavailable`（info，不误报失败）。
2. 无申请记录：已入册 → `ok`；未入册 → `idle`（info）。
3. 在途/已裁决记录：
   - 优先记录终态：`rejected` / `revoked` / `expired`；
   - `pending` 时先看发现信号（不可达 / TLS），再看中继可达性，最后归 `pending_approval`；
   - `approved` 但未入册 → `roster_not_synced`；已入册 → `ok`。

### CLI `nexus doctor`

- `doctor --json` 新增顶层 `enrollment` 对象（上述结构；无上下文时为 `null`）；既有 `checks` 数组中新增名为 `enrollment` 的检查项，文本模式输出对应细节与建议。
- 失败级别沿用现有 doctor 退出码规则：`fail` 影响总体结论与退出码，`info`/`warn` 不影响；既有检查项与退出码语义保持兼容。
- 旧 daemon 不认识 `EnrollmentStatus` 请求时，查询结果降级为 `unavailable`（info），不猜造记录、不误报失败。
- 未在入网流程中（`idle`）只给信息项与引导，不报失败。

### 管理端

- `management.rs` 的 `enrollment_status` 回应在既有 `record / joined / roster_version / note` 之外追加 `diagnosis` 字段，复用 CLI/doctor 同一套归类；旧版回应缺字段时前端按 `null` 降级。
- `apps/nexus-management`：`api.ts` 增加 `EnrollmentStage` / `EnrollmentDiagnosis` 类型；`EnrollmentPanel.tsx` 在「提交入网申请」区展示诊断摘要条（阶段名、细节、建议，`data-stage` 标识）；`style.css` 按 fail/warn/info/ok 着色。

## 验收与实测

VM：`vm-e9837ddad8`（boxd Firecracker，源码 `/data/workspace`，基线 `88e1117`；2026-12-24 rebased 到 `origin/main` 后复测）。

本轮真实运行并通过（日志 `/data/workspace/logs/r277_gate.log`、`/data/workspace/logs/r277_extra.log`）：

- `cargo check --workspace --all-targets`：EXIT=0。
- `cargo test -p nexus-wire --lib enrollment_diagnosis`：EXIT=0（该 wire 模块为纯 serde 结构、无内嵌单测，过滤器命中 0 项；wire 全量回归见下条）。
- `cargo test -p nexus-cli --lib doctor`：19 passed，0 failed，EXIT=0。
- `cargo test -p nexus-cli --lib enrollment_diagnosis`：11 passed，0 failed，EXIT=0。
- `python3 tools/check.py --no-license`：EXIT=0（226/226 需求追溯通过）。
- `python3 tools/check.py --no-license --self-test`：EXIT=0（9 类故意制造的违规全部被拦住）。
- 补充回归：`cargo test -p nexus-wire --all-targets` 15 passed，0 failed；`cargo test -p nexus-cli --test doctor`、`--test enrollment`、`--test management` 均 EXIT=0、0 failed（分项计数见 `r277_extra.log`）。

未完成 / 未验证（诚实边界）：

- 管理端浏览器测试 `node --test apps/nexus-management/tests/ui.test.mjs`：BLOCKED —— VM 无 `node_modules`（缺 `playwright-core`），也无 Chromium / headless-shell 与 playwright 浏览器缓存，未能执行；`ui.test.mjs` 中 R277 诊断摘要断言（`pending_approval` / `ok`、`data-stage`）未在浏览器内跑过。
- 真实二进制 E2E（本地 `nexus discovery serve` + 邀请/申请/审批/注入故障观测 `nexus doctor` 文本与 JSON）：未完成；本轮未启动发现服务或常驻 daemon。
- 环境备注：复测中两台旧 VM（`vm-f78e59e607`、`vm-1db9d9f40d`）在编译后重启陷入崩溃循环（vsock 不可达）；改用全新 VM `vm-e9837ddad8`，重新部署 `88e1117` 基线并同步 R277 改动后完成上述验证。

## 合并注意

- 改动集中在新增 wire 类型模块、CLI doctor/归类、管理端面板与测试；未新增 Ctl 枚举变体，未改数据面协议。
- 与并行分支可能冲突的文件：`FEATURES.md`（章节追加）、`docs/manual.md`（排查表与入网小节）、`apps/nexus-management/src/api.ts`、`EnrollmentPanel.tsx`、`style.css`、`crates/nexus-cli/src/doctor.rs`、`management.rs`、`crates/nexus-wire/src/lib.rs`（仅模块声明行）。


## 诚实边界

- doctor **不对发现端点主动发起 TLS 握手探测**：TLS/证书固定指纹问题依据 daemon 上报的同步/发布错误文案归类；doctor 侧不独立校验服务端证书链。
- 管理端 `enrollment_status` 回应只附本机记录级诊断，未携带 discovery/relay 上下文，因此 `discovery_unreachable` / `tls_invalid` / `relay_unreachable` 阶段只在 CLI doctor（上下文完整）出现，管理端摘要不展示这些阶段。
- `bad_short_code` 归类用于 `enroll request` 阶段的错误归因；doctor 快照里没有邀请输入，不在 doctor 文本/JSON 中产出该阶段。
- 未新增 wire 枚举变体；wire 模块仅新增纯数据结构，既有 Ctl 序列化与 postcard 编码不变。
- 发现服务宕机期间已获批设备凭本地缓存授权继续连接的行为不在本需求范围内。
