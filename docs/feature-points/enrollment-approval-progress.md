# R274 管理端入网审批进度快照（F3 后续）

> 关联现场问题 [F3](../../field-issues-and-product-directions.md)，设计见 [management-approval-progress](../design/management-approval-progress.md)。
> 状态：已实现（本机控制协议与共享管理页；未改设备间加入协议与 `WIRE_MINOR`；实测记录见文末）。

## 问题

管理界面「入网审批」页（桌面 Tauri、`nexus ui`、Android 共用 `apps/nexus-management/src/EnrollmentPanel.tsx`）此前点「批准入网」后走一元请求 `enrollment_approve`，按钮一直 disabled，看不到是卡在队列同步、写名册、投递发现服务还是广播名册。三条前端传输（Tauri invoke、HTTP `/api/query`、Android MessagePort）都只支持一问一答，不适合引入 SSE/WebSocket。

## 改动

- `nexus-wire`：在 `CtlRequest` / `CtlResponse` **末尾**追加
  - `CtlRequest::EnrollmentApproveStart { request_id, name }`
  - `CtlRequest::EnrollmentApproveProgress { operation_id }`
  - `CtlResponse::EnrollmentApproveStart { operation_id }`
  - `CtlResponse::EnrollmentApproveStatus(EnrollmentApproveStatus)`
  - 新类型 `EnrollmentApproveStatus { operation_id, phase, message, history, done, result, error }`；旧变体序号不变，旧同步 `EnrollmentApprove` 语义保留。
- `nexus-runtime`：
  - `Node` 增加有界内存操作表 `EnrollmentApprovalOps`（最多 16 条，完成/失败后保留 60 秒，不落盘）；运行中操作带 5 分钟无进展租约，推进阶段会续租，失联项到期清理；表满时只淘汰已完成/失败项，全部在运行时明确拒绝新操作而不驱逐仍在执行的快照。同一 `request_id` 在运行中重复 `start` 复用同一 `operation_id`，不重复写名册。
  - `EnrollmentApproveStart` 先回 `operation_id`，随后在同一个控制任务 future 里继续执行批准（控制连接断开不影响批准完成），结束把结果写入快照；`EnrollmentApproveProgress` 轮询快照。
  - 阶段：`preparing` → `writing_roster` → `connecting` → `broadcasting` → `done`；失败时 `done=true` 且 `error` 带原错误，`history` 保留已到达阶段。
  - `check_credential` 仍只允许管理员调用这两个新请求，agent 调用被拒绝。
- `nexus-cli/management.rs`：白名单新增 `enrollment_approve_start` / `enrollment_approve_progress`，`operation_id` 校验为 32 位十六进制；结果 JSON 与旧 `enrollment_approve` 同构，并返回 `phase/message/history/done/result/error`。
- `apps/nexus-management`：`EnrollmentPanel` 批准按钮改走 start + 300/400ms 轮询；等待时按钮显示「批准中…」，`aria-live="polite"` 区域展示阶段文案，完成后恢复按钮并刷新队列/审计；失败展示 `error.message`，轮询/启动失败会清除残留阶段文案并刷新队列。Android 复用同一打包页面，不需要改 Java。
- `nexus-fabric-sim`：新增测试辅助 `sim_discovery_set_deliver_delay_ms`，用于在仿真里稳定观察 `connecting` 阶段与重复 start 复用。

## 验收条件（Given / When / Then）

1. **立即返回操作编号**
   - Given 管理端有待审批申请；
   - When 调用 `enrollment_approve_start`；
   - Then 立即得到 32 位 hex `operation_id`，后台继续批准。
2. **轮询看到阶段推进**
   - Given 裁决投递被延迟/发现服务离线；
   - When 轮询 `enrollment_approve_progress`；
   - Then `history` 依次包含 `preparing → writing_roster → connecting → broadcasting → done`，期间 `done=false`；结束后 `done=true`，成功带 `result`、失败带 `error`。
3. **结果与旧同步路径一致**
   - Given 同一申请通过新路径批准；
   - When 完成后读取 `result`；
   - Then `record`、`roster_version`、`delivered`、`delivery_error` 字段与旧 `enrollment_approve` 返回一致；旧同步路径保持可用。
4. **并发重复 start 幂等**
   - Given 同一 `request_id` 的批准仍在运行；
   - When 再次 `start`；
   - Then 返回同一个 `operation_id`，不会二次写名册。
5. **失败与未知操作可区分**
   - Given 不存在的/非 32 位 hex 的 `operation_id`；
   - When 查询快照；
   - Then 分别返回 `NotFound` / `InvalidInput`；权限上 agent 无法调用 start/progress。
6. **共享页面可见进度**
   - Given 前端 mock 后端；
   - When 点击「批准入网」；
   - Then 页面在完成前显示 `connecting` 阶段文案，完成后显示“已批准 … 入网”，按钮禁用态解除。

## 测试记录

- 2026-12-23，评审修复后复测（Linux 本机，复用预热后的 target）：
  - `cargo test -p nexus-runtime --lib approval_ops_tests`：1 passed（运行中操作租约到期清理、推进阶段续租、满表拒绝新操作且不驱逐运行中快照）。
  - `cargo test -p nexus-testkit --test enrollment_runtime`：2 passed（sim 用例覆盖 start 立即返回、重复 start 复用、离线+延迟发现服务下观察到未完成的 `connecting` 阶段并依次完成全部阶段、done 成功结果与旧接口同构、后台批准失败（不存在的申请）落 `done` 快照且带 `error`/空 `result`、不存在/非法操作编号、agent 调用新接口被拒、管理员重启后内存操作表清空；另有既有 real 用例）。
  - `cargo test -p nexus-cli --lib`：158 passed（含 `management` 新请求解析、非法 `operation_id` 拒绝）。
  - `python3 tools/check.py --no-license`：218/218 通过；`--self-test`：通过。
  - 评审修复前在 VM 上 `cargo check --workspace --all-targets` 已通过；修复后本机全工作区 check 因 `/tmp` 磁盘写满中断（非编译错误），上述 runtime/testkit/cli 目标均重新编译并跑通。
- 2026-12-23，本地管理前端（Node 22）：
  - `npm --prefix apps/nexus-management run build`：通过（`tsc --noEmit && vite build`）。
  - `CHROMIUM=/opt/browser/chrome node --test apps/nexus-management/tests/ui.test.mjs`：3 passed（入网审批场景断言点击后先出现 `data-phase="connecting"` 和连接阶段文案，再显示“已批准 pixel-9 入网”）。
- 此前同分支在 boxd VM `vm-5d3a28f05a` 还跑过 `nexus-wire --lib` 14 passed、`nexus-cli --test enrollment` 5 passed / 1 ignored（旧同步入网批准/拒绝路径回归）；评审修复后的最终复测以本机结果为准。
- 未执行：Android 真机/WebView 打包 E2E 与公网弱网验收（按设计交 CI/真机）。
