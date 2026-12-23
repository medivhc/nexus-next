# 管理 Web / Android 批准页实时进度设计（F3 后续）

> 状态：已实现为 R274（见 [需求与验收](../feature-points/enrollment-approval-progress.md)）。目标页面是共享的管理界面「入网审批」页（`apps/nexus-management/src/EnrollmentPanel.tsx`）：桌面 Tauri、无头 `nexus ui` 与 Android 打包页加载的是同一份 React 页面。当前仓库的 Web/Android 没有 `device approve` 加入码批准页；`device approve` 的阶段进度目前只在 CLI 并行分支可用（尚未合入 main，正式编号以合入为准），因此本设计分两块：先把现有入网审批页做成有真实阶段反馈，再为 CLI 批准结果提供可复用的进度快照。

## 1. 现状与问题

- `EnrollmentPanel` 调用 `query("enrollment_approve", { request_id, name })`，请求经管理查询通道到达 `nexus-cli/src/management.rs`，再以 `CtlRequest::EnrollmentApprove` 发给常驻程序。
- 这条链路是**一元请求/响应**：Tauri `invoke("management_query")`、`nexus ui` 的 `POST /api/query`、Android `ManagementPane` 的 `MessagePort` 都只等一个最终 JSON。批准期间用户点击后按钮一直 `disabled`，最长可等两次出站超时（裁决投递发现服务 + 名册广播），没有任何阶段说明，也不知道是卡在“写名册 / 投递发现服务 / 广播”哪一步。
- `enrollment_approve` 确实存在有意义的等待分段：
  1. `preparing`：读取队列与管理员身份、必要时的队列同步；
  2. `writing_roster`：验签申请、签发成员授权与签名名册、写入本地状态；
  3. `connecting`：向发现服务投递裁决（`send_enrollment_decision`，`egress_timeout` 上限）；
  4. `broadcasting`：向其他在线设备广播新名册（`broadcast_roster`，各设备独立等待、不阻塞最终结果）。
- CLI 并行分支已为本机控制通道定义了 `ApproveProgress` 帧，但 `EnrollmentApprove` 仍只回一帧 `EnrollmentDecision`；Web/Android 页面与 daemon 之间也没有流式传输。

## 2. 设计选择：轮询式操作快照，不新增流式传输

管理页有三套一元传输（Tauri、HTTP、Android MessagePort），新增 SSE/WebSocket 需要在三端各自实现事件通道并处理鉴权、断线重连，改动面大且容易与现有权限模型脱节。采用**操作 ID + 轮询快照**：

1. 页面调用新操作 `enrollment_approve_start { request_id, name? }`，立刻返回 `{ operation_id }`。
2. 页面每 300–500 ms 调用 `enrollment_approve_progress { operation_id }`，返回：
   ```json
   {
     "operation_id": "…",
     "phase": "connecting",
     "message": "正在向发现服务投递裁决（最长约 15 秒）…",
     "history": ["preparing", "writing_roster", "connecting"],
     "done": false
   }
   ```
   完成时返回 `done: true` 与最终 `result`（与现有 `enrollment_approve` 的成功结果同构）或 `error`（复用现有 `Error` 形状）。
3. 页面用轮询结果更新卡片上的阶段文本、禁用重复提交；`done` 后刷新队列与审计并显示最终结果。

优点：Tauri / HTTP / Android 三个传输只需支持普通 `query`（新增两个 `Request` 变体即可），Android 打包页无需改 Java；刷新页面或切换标签后只要保存了 `operation_id` 仍可续看；服务端无需维持长连接。

## 3. 常驻程序侧状态与协议

### 3.1 本机控制通道（追加在枚举末尾）

- `CtlRequest::EnrollmentApproveStart { request_id: String, name: Option<String> }`（**追加在 `CtlRequest` 末尾**，旧变体序号不变）。
- `CtlRequest::EnrollmentApproveProgress { operation_id: String }`（追加末尾）。
- `CtlResponse::EnrollmentApproveStatus(EnrollmentApproveStatus)`（追加在 `CtlResponse` 末尾）；`EnrollmentApproveResult` 可直接复用现有 `CtlResponse::EnrollmentDecision` 的序列化外壳，或放进 `status.done.result`。

旧 `CtlRequest::EnrollmentApprove` 保留原语义（同步完成并返回 `EnrollmentDecision`），CLI、测试与旧管理页继续可用；新页面走 `*_start` / `*_progress`。`WIRE_MINOR` 不升，因为本机控制通道仅同机 CLI/守护程序使用，按变量末尾追加保持向后兼容。

### 3.2 常驻程序内的操作表

在 `Node` 增加有界内存表（例如最多 16 条、TTL 60 秒，按完成时间淘汰；不落盘）：

```text
EnrollmentApprovalOp {
    id: [u8; 16],              // 随机操作 ID（hex 展示）
    started_at: Timestamp,
    expires_at: Timestamp,     // now + 60s
    phase: &'static str,       // preparing / writing_roster / connecting / broadcasting / done
    message: String,
    history: Vec<&'static str>,
    state: Running | Succeeded(EnrollmentDecisionReport) | Failed(WireError),
}
```

- 处理 `EnrollmentApproveStart`：分配 `operation_id`，把操作放入表，**在后台任务执行** `enrollment_approve_report`（把现有 `enrollment_approve` 的同步实现包一层进度发送回调），立即返回 `operation_id`。后台任务与操作表都由 `Node` 持有；必须确保任务结束时更新状态，即使控制连接断开也继续执行（与 CLI approve 一致）。
- `EnrollmentApproveProgress`：按 `operation_id` 查表；不存在或已过期返回 `NotFound("批准操作已过期或不存在，请刷新队列查看最新状态")`；否则返回当前快照（`done=false/true`）。
- 并发保护：仍在 `roster_write` 锁内完成名册写入与裁决持久化；`connecting`/`broadcasting` 在锁外，避免阻塞其他名册操作；同一 `request_id` 重复 `start` 时如果已有未完成操作，直接复用已有 `operation_id`（幂等，避免双写名册）。
- 失败时操作状态置 `Failed`，保留 60 秒供页面拿到与展示（`stage`/`hint` 复用 `join_diagnose` 同等语义；本轮至少保证错误码与消息可见）。

### 3.3 阶段文案

| phase | 触发点 | 文案（示例） |
| --- | --- | --- |
| `preparing` | 进入 `enrollment_approve`、必要时同步队列前 | 正在校验管理员身份与入网申请… |
| `writing_roster` | 签发成员授权并写入本地名册前 | 正在签发成员授权并写入签名名册… |
| `connecting` | `send_enrollment_decision` 前 | 正在向发现服务投递裁决，等待申请方取回（最长约 15 秒）… |
| `broadcasting` | `broadcast_roster` 前 | 裁决已投递，正在向其他在线设备同步名册… |
| `done` | 完成 | 已批准：<name>，名册版本 <v>（或失败文案） |

## 4. 管理查询协议与前端

### 4.1 `management.rs`

新增两个 `Request` 变体（同样只增不改，保持既有 JSON 兼容）：

- `EnrollmentApproveStart { request_id: String, name: Option<String> }`
- `EnrollmentApproveProgress { operation_id: String }`

两者分别转发到上述本机控制请求，返回 `{ operation_id }` 与快照 JSON。`management.rs` 的请求白名单与权限检查照旧沿用 `enrollment_approve` 的规则；`operation_id` 必须是 32 位十六进制，防止路径/注入型输入。

### 4.2 Web/Android 页面复用

`EnrollmentPanel.tsx` 的批准按钮改为：

1. 调用 `query("enrollment_approve_start", …)`；
2. 启动定时器轮询 `enrollment_approve_progress`，在卡片与页内提示中显示当前 `message`（并把阶段写入 `aria-live="polite"` 区域，便于读屏）；
3. `done` 后清除定时器：成功显示“已批准（名册版本 N），已通知申请方/未能通知：原因”，失败显示错误与下一步提示；
4. 切换标签或刷新页面时若仍有进行中的 `operation_id`（放入组件 state 或 sessionStorage），可继续轮询直到过期。

Android 端加载同一份打包页面，无需改 `ManagementPane.java`；只需重新构建 Web 静态资源并打包 APK。`web/inbox.mjs` 对应的 agent 审批单（`inbox_decide`）保持不变，除非后续把同一模式用于远程裁决进度。

## 5. 验收与测试计划

- 单元：`nexus-wire` 变体末尾追加测试（旧枚举序列化字节不变）；`management.rs` 新请求解析/拒绝非法 `operation_id`。
- sim：启动 `EnrollmentApproveStart`，在投递阶段 stall 的假发现服务上轮询，断言依次看到 `preparing → writing_roster → connecting → broadcasting`；结束后 `done=true` 且结果与旧同步接口一致；重复 `start` 返回同一 `operation_id`；过期/不存在操作返回 `NotFound`。
- 前端：`EnrollmentPanel` 相关测试（若已有 vitest/testing-library 则加；否则在现有 Web e2e 里断言批准按钮在等待时展示阶段文本、完成后恢复）；`npm --prefix apps/nexus-management run build` 通过。
- Android：复用 `tools/android_management_e2e.py` 的页面用例（假发现服务 + 打包页），确认轮询在 WebView MessagePort 通道可用；真机 `NOT_RUN` 交 CI/真机。
- 旧行为回归：`nexus-cli --test enrollment`（或对应测试文件）与 `tools/check.py --no-license` 218/218 保持通过；`FEATURES.md` 实现后分配新 R 编号并补充本次实测证据。

## 6. 不在本设计范围

- Web/Android 新增“加入码批准”页（目前只有 CLI `device approve`）：需要先设计管理员在页面输入加入码/展示待批准申请列表的权限与网络路径，本设计不改变加入码协议。
- 真正的传输层打洞百分比：与 CLI approve 相同，只报告阶段与超时上限，不虚构内部进度。
- 推送/后台通知中的批准进度：仍以收件箱轮询与页面展示为准。