# Agent 增强：手机作为信任根、感官与遥控台（R136–R141）

状态：**R136–R141 已实现（见文末「R139 实现」「R140 实现」「R137、R138 实现」「R141 实现」「R136 实现」）**。本页给出 R136–R141 的边界、信任模型与 Given/When/Then 验收条件；
实现状态以 [FEATURES.md](../../FEATURES.md) 的 `- 状态：` 为准。

## 目标

云端助手（Grok、ChatGPT、Gemini 等）的“多端”是同一个助手在每台设备上都有聊天入口。Nexus 不做另一个助手，
而是让**任何一家的 agent** 在用户授权下安全地用上用户自己的设备、私网资源和用户本人。手机在其中承担三个角色：

| 角色 | 需求 | 一句话 |
| --- | --- | --- |
| 信任根 | R136、R137、R138 | 高风险操作和取密钥要手机上的本人确认，确认由硬件密钥签名；手机不在前台也能及时收到 |
| 感官与输入 | R139、R141 | agent 能向本人提结构化问题，能按次借用手机的摄像头、麦克风和位置 |
| 遥控台 | R140 | 在手机上一处看到 agent 的待办、正在运行的会话和最近的裁决，并能接管或叫停 |

## 已有基础（不重复建设）

- MCP 服务（R76）、`ask` 审批单与任一审批设备裁决（R95–R99、R116、R117）、Vault 与注入进程（R74、R118）、
  agent 身份/授权/撤销/审计（R11–R17）、终端会话（R04–R08、R30）、网页节点硬件能力（R72）。
- Android 现状：`ApprovalNotifier` 在 VPN 运行时把审批单发成通知，可放行一次、放行 10 分钟或拒绝；
  **没有推送唤醒、没有生物识别确认、没有把手机自身能力暴露给 agent。**

## 信任模型

- **推送中继不可信**：与发现服务（R123）同样只做信令。它只能唤醒手机，不能看到审批单内容、agent、命令、
  资源名或网络 ID，也不能伪造裁决。审批单与问题的内容始终经 Nexus 端到端加密通道取回。
- **推送只是加速，不是前提**：推送丢失、延迟或推送中继不可用时，行为退化为现有的“App 在运行时收到”，
  不得改变任何授权结果；超时仍按拒绝处理（R95）。
- **签名审批的密钥不出手机**：R137 的审批密钥在 Android Keystore 中生成（优先 StrongBox），设为必须通过强生物识别
  （BIOMETRIC_STRONG）才能使用，生物识别信息变化后失效；私钥不可导出、不进 Vault、不进备份。
- **目标设备是裁决的执行者**：签名在目标设备上验证（审批单 ID、agent、能力、资源、结局、有效期、时间戳都在签名内），
  验证不通过就按拒绝处理并记审计。旧版本节点不认识签名要求时按不匹配拒绝（fail-closed）。

## 推送架构（R136）

> 实现时推送通道先用 **UnifiedPush**（开放标准、推送服务器可自建，例如 ntfy；不依赖 Firebase/Play 服务），通道做成可替换的一层，
> FCM 以后再接；下面 1–5 是需求定义时的原始设想（以 FCM 为例），实际做法见文末「R136 实现」。

1. 手机向推送中继登记 FCM 令牌，换回一个不透明的唤醒句柄 `wake_handle`；手机通过已有的端到端控制通道把句柄告诉本网络的设备。
2. 目标设备生成审批单或问题后，向推送中继提交 `wake_handle`；推送中继只发一条**不带业务内容**的高优先级数据消息。
3. 手机被唤醒后经 Nexus 通道取回待办，显示通知；用户点开后在 App 内完成裁决或回答。
4. 推送中继有官方兼容和用户自建两种部署，协议相同；自己编译 APK 的用户可以配置自己的 Firebase 项目和推送中继。
   **官方推送中继在部署并独立验证之前，不得宣称线上默认可用。**
5. 本期只覆盖 Android（FCM）；iOS（APNs）在有 iOS 客户端后另立需求。

## 验收条件

### R136 审批与询问的推送唤醒
- **Given** 手机是审批设备且已登记推送，App 进程已被系统回收；**When** agent 的请求命中 `ask`；
  **Then** 手机在推送送达后显示审批通知，可直接裁决；目标设备审计记下“已发推送”。
- **Given** 抓取推送中继收到的请求和 FCM 下行消息；**Then** 其中不含 agent 名、命令、资源、理由、网络 ID 或设备名。
- **Given** 推送中继不可达；**When** 发生同样的请求；**Then** 授权结果与无推送时一致，超时按拒绝（退出码 `105`），
  `nexus doctor` 能说明推送不可用。
- **Given** 用户在手机上关闭推送或撤销该设备的审批资格；**Then** 之后不再向它发推送，旧句柄提交被推送中继拒绝。

### R137 生物识别确认的硬件签名审批
- **Given** 授权写成需要本人签名确认（例如 `ask` 加签名要求）；**When** 手机上放行；
  **Then** 必须通过强生物识别，裁决带硬件密钥签名，目标设备验签后才放行。
- **Given** 用无签名的旧客户端、网页登录或伪造签名去裁决这张单子；**Then** 目标设备拒绝该裁决、单子保持待定或按超时拒绝，并记审计。
- **Given** 手机新增或删除了指纹/面容；**Then** 旧审批密钥失效，该手机需重新登记为签名审批设备后才能裁决此类单子。
- **Given** 设备不支持强生物识别；**Then** 不能登记为签名审批设备，界面说明原因。

### R138 Vault 秘密按本人签名释放
- **Given** Vault 条目标为“需本人签名释放”；**When** agent 通过 `nexus vault get` 或 `nexus run --secret` 读取；
  **Then** 每次都生成审批单，只有 R137 签名放行后才释放，`--remember`/限时放行最长不超过条目设定的上限。
- **Given** 签名审批被拒绝、超时或验签失败；**Then** 不输出任何秘密内容，`nexus run` 不启动程序，返回结构化错误。

### R139 `ask_human` 结构化询问
- **Given** agent 有询问本人的授权；**When** 调用 MCP 工具 `ask_human` 或 `nexus ask-human`，类型为确认、单选、多选或短文本；
  **Then** 问题出现在审批设备上（可经 R136 推送），回答原样回到 agent，记审计。
- **Given** 无人回答到超时；**Then** agent 得到结构化的 `timeout` 结果，不得把超时当成任何一个选项。
- **Given** 没有该授权的 agent 调用；**Then** 得到 `denied`，审批设备上看不到问题。
- **Given** 回答内容；**Then** 它只是数据，不构成任何授权，不能替代 R95/R137 的审批。

### R140 Android 上的 agent 收件箱
- **Given** 手机是审批设备；**When** 打开收件箱；**Then** 看到待审批单、待回答的问题、各 agent 正在运行的终端会话和最近的裁决（含结局与时间）。
- **When** 在收件箱里选择一个会话；**Then** 可以只读查看输出、进入终端（受 R04/R30 的权限约束）或结束会话；结束操作记审计。
- **Given** 没有审批资格的手机；**Then** 收件箱只显示本人有权看到的内容，并说明原因。

### R141 Android 按次调用的手机传感器
- **Given** 手机上默认全部关闭；**When** 用户逐项打开拍照、短录音、单次定位并授权给某个 agent；
  **Then** agent 可通过 MCP 工具（如 `phone.capture_photo`、`phone.record_audio`、`phone.get_location`）发起调用。
- **Given** 每次调用；**Then** 都在手机上生成审批单，不允许 `--remember` 或限时放行；采集期间显示前台通知；结果只回传一次，手机不留副本。
- **Given** 用户在手机上关闭某项能力、撤销 agent 或 App 不在可采集状态；**Then** 调用失败并返回明确原因，不排队到之后执行。
- 不提供持续视频流、后台持续定位、读取短信/通讯录/通话记录或代操作其他 App。

## 可执行的验证环境

| 场景 | 环境 | 说明 |
| --- | --- | --- |
| 推送内容不泄露、签名/验签、旧版本拒绝、超时、`ask_human` 协议 | `sim`、`real`（本机真套接字） | 用可注入的假推送提供者 |
| 推送中继自建部署 | `container` | 与发现服务同样用 Docker |
| Android 收件箱、通知裁决、传感器开关与前台通知 | `android-container` / `redroid` / AOSP 模拟器 | 生物识别用模拟器的指纹模拟 |
| 真实 FCM 送达与 Doze 下的唤醒延迟 | 带 Google Play 服务的设备 | redroid 无 GMS，记 `BLOCKED(real-device)` 直到实测 |
| StrongBox、真实摄像头与麦克风 | 真机 | 未测前记 `NOT_RUN` |

## 不在本期范围

iOS 客户端与 APNs、分享菜单直达 agent、代操作其他 App（无障碍/AppFunctions）、在手机上运行模型、持续推流。

## R139 实现（`ask_human`，协议 19.21）

实现基线 `2ec2452`。复用随需审批（R95–R99）的骨架：审批资格、投递（审批设备轮询）、超时一律不当成放行、审计；
没有另造一套推送或授权体系。

### 取舍

- **询问授权用新的能力 `human.ask`，不复用 `ask.` 前缀。** 签发时写 `--grant human.ask@<设备>`（或 `human.ask@**`）。
  资源是 agent 所在的设备：问题挂在那台设备上，由那台设备的审批设备回答。`ask.` 前缀表示“这件事要本人批准”，
  而提问本身就是等本人回答，再套一层审批没有意义，所以 `--ask human.ask@…` 一律拒绝（105，记审计）。
  通配授权 `*@**` 也覆盖 `human.ask`：持有它的 agent 已经能执行命令，提问不扩大授权面。旧版本节点不认识新的请求，
  提问发生在 agent 本机的常驻程序上，不涉及旧节点。
- **问题挂在 agent 所在的设备上**，经本机控制通道（`CtlRequest::AskHuman`）提出，不新增节点间的提问请求；
  审批设备用节点间的 `QuestionList`、`QuestionAnswer`（19.21）来取和答，资格判定与 `ApprovalList`/`ApprovalDecide` 完全相同
  （本机、管理设备、`set-approver` 打开的设备、有 `approval.*` 授权的网页登录；agent 凭据一律拒绝并记审计）。
- **目标审批设备**：`--to <设备>` 让问题只对那一台审批设备可见、可答（必须是这台设备的审批设备）；网页登录看不到这类问题。
- **结局**只有四种：`answered`（回答原样交回）、`declined`（拒答，可带说明）、`timeout`（不当成任何选项）、
  `cancelled`（提问方断开、agent 被撤销或凭据失效）。撤销 agent 时名册更新会立即结束它挂起的问题，agent 得到 105。
- **上限**：题目 500 字符；单选/多选 2–10 个选项、每个 64 字符、不重复；短文本回答 500 字符；拒答说明 256 字符；
  等待 1 秒到 10 分钟（默认 2 分钟）；同时等待的问题全机 32 个、每个 agent 4 个。题目和回答不允许控制字符（换行除外，选项不许换行）。
- **审计**（目标设备 `nexus audit`）：询问授权判定（`human.ask@<设备>` 的 allow/deny）、问题生成（`ask`，资源 `<设备>/question/<编号>`）、
  结局（`answered` / `deny: denied_by_user|approval_timeout|approval_cancelled|agent_revoked`），以及谁回答的（`approval.answer`，资源同上）。
  审计里不记录题目和回答的内容。
- **Android**：只复用现有审批通知通道（`ApprovalNotifier`）：问题以“<agent> 在 <设备> 上有问题要问你”的通知出现，
  没有回答按钮，点开进管理页 `#questions`（「安全与凭据 → agent 提问」）回答。没有改 Android 原生界面、没有做收件箱（R140）。
  （R140 之后：点通知正文进收件箱 `#mobile-inbox`，在那里回答；「agent 提问」页仍在。）
- **回答只是数据**：问题簿不产生任何放行；`approval.answer` 不能裁决审批单，审批单也不能借回答接口裁决。

### 功能点与验收（Given / When / Then）

| 编号 | Given | When | Then | 测试 |
| --- | --- | --- | --- | --- |
| FP-139-01 | agent `ci` 有 `human.ask@home` | 在 home 上 `nexus ask-human "继续部署吗？"`，laptop `nexus questions answer <id> --yes` | agent 退出码 0，`status=answered`、`answer.value=true`；再回答得 106；home 审计有 allow/ask/answered 和 laptop 的 `approval.answer` | `ask_human.rs::confirm_question_is_answered_on_the_admin_device_and_audited` |
| FP-139-02 | agent 用 `nexus mcp` | 调 `ask_human`（single，3 个选项），本人选 prod | `isError=false`，`structuredContent.answer={index:1, labels:["prod"]}`；单选选两个或不存在的选项被拒 | `ask_human.rs::single_choice_over_mcp_returns_the_chosen_option` |
| FP-139-03 | 网页登录有 `approval.*@**` | 多选题在网页上回答 [0,2] | agent 得到 `indices=[0,2]`、`labels=["npm","pip"]`；没有审批授权的网页登录 `QuestionList` 得 denied、看不到问题 | `ask_human.rs::multi_choice_is_answered_from_a_web_login_with_approval_grant` |
| FP-139-04 | phone 是 home 的审批设备 | 短文本题 `--to phone` | 只有 phone 能看到和回答，laptop 列表为空、回答得 109；501 字符的回答被拒（107）；回答原样（含换行）交回 | `ask_human.rs::text_question_targets_one_approver_and_limits_answer_length` |
| FP-139-05 | 有询问授权 | 1 秒内没人回答；或本人拒答 | 超时退出码 124、`status=timeout`、没有 `answer`；拒答 111、带说明；审计分别记 `approval_timeout`、`denied_by_user` | `ask_human.rs::timeout_is_never_an_answer_and_decline_is_distinct` |
| FP-139-06 | agent 没有 `human.ask`，或写成 `--ask human.ask@home` | 提问 | 105 `denied`，审批设备上看不到问题，审计 `no_matching_grant`；持 `*@**` 的 agent 也不能 `questions ls/decline`（105）；不带凭据提问得 107 | `ask_human.rs::agent_without_ask_grant_is_denied_and_cannot_answer` |
| FP-139-07 | 问题等待中 | 管理设备 `nexus agent revoke ci` | agent 立即得到 105，问题从列表消失，迟到的回答得 109，审计 `agent_revoked` | `ask_human.rs::revoking_the_agent_ends_its_pending_question` |
| FP-139-08 | 管理页（Tauri / `nexus ui` / Android 内嵌页） | 打开「安全与凭据 → agent 提问」 | 四种题型的回答控件、倒计时、拒答说明；回答后与消失后的灰卡；空态与无资格提示；`#questions` 直达 | `apps/nexus-management/tests/questions.test.mjs`；白名单管理接口 `question_list`/`question_answer` 经真实常驻程序：`ask_human.rs::management_page_lists_and_answers_through_the_whitelisted_ipc`（real） |
| FP-139-09 | 网页节点 W2 | 审批卡片区下方的“agent 的提问” | 同款卡片；回答组织与长度上限 | `web/questions.test.mjs`（逻辑）；浏览器内端到端见下“未验证” |
| FP-139-10 | Android 审批通知通道 | 有问题待答 | 通知标题“<agent> 在 <设备> 上有问题要问你”，无按钮，点开到 `#questions` | `crates/nexus-android` 单元测试 `approval_notices_and_decisions`（通知内容）；通知点击 `NOT_RUN` |

### 验证环境与边界

- `PASS(sim)`、`PASS(real)`（本机多个真实进程）：`cargo test -p nexus-cli --test ask_human`。管理页白名单接口只有 real（仿真没有操作系统控制端点）。
- `PASS(chromium)`：管理页 `apps/nexus-management/tests/questions.test.mjs`（受控假数据的 Android 桥）。
- 网页节点卡片只有逻辑单测；真实浏览器里的 W2 卡片端到端 `NOT_RUN`（`tools/web-e2e` 未扩展）。
- Android 通知与点击进入管理页：`NOT_RUN`（未在 redroid/AOSP 上跑）；推送唤醒见 R136。

### Stitch 设计登记

- 设计待更新。2026-12-08 在 Stitch 项目 `10588054358127838992`（Nexus Next · 当前需求工作稿）用统一设计系统
  `assets/13467485382575854519` 提交了一次生成（D7「安全与凭据 → agent 提问」：四种题型卡片、倒计时、拒答说明展开态、
  已回答/已消失灰卡、空态与无资格提示；示例为虚构数据），工具调用超时，之后约 30 分钟内 `list_screens` 一直为空，没有拿到屏幕 ID。
  实现（基线 `2ec2452`）按 docs/design/DESIGN.md 的统一设计系统和现有审批卡片的样式做，**未宣称与 Stitch 稿对齐**。
- 对应历史屏：D7（桌面管理端安全与凭据）、W2（网页节点审批卡片区）；Android 只复用通知，不涉及 M 系列新屏。


## R140 实现（agent 收件箱，协议 19.22）

实现基线 `7cc00f8`。收件箱是共享管理页（`apps/nexus-management`）里的新页面 `InboxPanel.tsx`：桌面在「安全与凭据 → 收件箱」，
`nexus ui` 同一页面，Android 在「安全」标签的本栏功能里，审批与提问通知点正文都落到收件箱（`#mobile-inbox`，只含收件箱与 agent 提问两页）。
没有另做 Android 原生界面。

### 取舍

- **不新增授权，复用已有判定。** 待审批单、待回答的问题和最近的结局只给这台设备的审批设备（资格与 `ApprovalList` 完全相同：
  本机、管理设备、`set-approver` 打开的设备）；不是审批设备时这部分整个不返回，界面列出“本机不是 X 的审批设备”及打开方法。
  agent 建立的终端会话给名册内的设备（名册内设备代表本人，本来就能 `session ls`）。agent 凭据调用收件箱一律 105、记审计；
  网页登录暂不支持（拒绝，网页仍用 W2 审批卡片区）。
- **需要改线上协议（19.22）**：目标设备原来既不记“会话是谁建的”，也不留已结案单子的内容和时间，只能在目标设备上收集。
  `Request::Inbox` / `Response::Inbox(InboxDigest)` 追加在末尾、不 cfg（网页节点暂不发出，追加在最后不影响序号，无需占位）。
  19.21 及更早的设备回应 `UnsupportedVersion` 时，本机退回到 `ApprovalList` + `QuestionList`，界面标“版本较旧：只显示待审批单与问题”。
- **会话归属**：会话新建时，如果建立者是通过授权的 agent（`SessionGuard` 里的主体），在会话登记里记下 agent 标识与名字；
  本人、网页登录建的或常驻程序重启后接管的会话不算 agent 会话。只在内存里。
- **最近的结局**：审批簿与问题簿结案时各留最近 32 条（单子/问题本身、结局、结案时间；截止后才到的裁决按超时结案，时间记截止时间），
  每台设备交回最多 20 条，界面汇总后最多显示 50 条。只在内存里，重启清空。**不含回答内容和拒绝说明**（与审计一致）。
- **界面上的裁决只有三种**：放行一次、放行 10 分钟、拒绝（可写说明），与 Android 通知相同；白名单 `inbox_decide` 不接受自定时长或“记住拒绝”。
- **只读查看**：`terminal_watch` 先读会话当前尺寸，按这个尺寸附着（不改变会话尺寸）、不新建；终端桥把这个句柄标成只读，
  `terminal_input` / `terminal_resize` 一律 `read_only`。附着本身仍由目标设备按终端能力判定并记审计（R04/R30）。
- **进入终端、结束会话** 复用 R156 的 `terminal_open`（`create=false`）和 `session_kill`（二次确认）。结束远端会话由目标设备的
  `term.session.kill` 判定记审计；本人在本机结束本机会话原来不记，现在补记一条 `allow`。
## R137、R138 实现（硬件签名审批与 Vault 签名释放，协议 19.23）

实现基线 `7cc00f8`，分支 `b5-h`。协议用 19.23（另一条线占 19.22，合并时由主线程统一调整编号）。复用随需审批（R95–R99）的审批簿、
投递和超时，没有另造审批通道；签名只是给审批单加了一道“只接受验签通过的裁决”。

### 取舍

- **签名要求有两个来源**：agent 证书里的 `sign.<能力>@<资源>` 授权（`nexus agent issue --sign`，R137），和 Vault 条目的释放策略
  “需本人签名释放”（R138）。`sign` 授权比允许授权和 `ask` 都严格：只要有覆盖这次访问的 `sign` 授权就一定要签名放行；
  不改证书格式，旧版本把它当成永远匹配不上的能力，按不匹配拒绝（fail-closed）。
- **签名内容**（`nexus_core_proto::signed_approval::VerdictStatement`）：审批单编号、目标设备、签名设备、agent、能力、资源、结局
  （单次 / 限时含时长 / 拒绝含说明）、签名时间、签名失效时间；用途标签 `nexus/v1/signed-approval\0` 加规范编码。目标设备按自己的
  审批单重建它再验签，所以签名设备改不了任何一项。签名最长有效 5 分钟，时钟允许差 2 分钟；拒绝也要签名（否则旧客户端可借拒绝搅局）。
- **签名审批设备**：必须先是目标设备的审批设备（R96），再以设备身份登记一把 P-256 公钥；登记时声明密钥要求强生物识别且
  生物识别变化后失效，否则不接受。软件密钥只用于测试，目标设备默认不接受（`nexus approval signer allow-software on` 打开）。
  登记、移除都记审计（`approval.signer.enroll` / `approval.signer.remove`）。
- **不接受的裁决**：命令行/管理设备/旧客户端的 `ApprovalDecide`、网页登录（`signature_required`）、未登记设备（`signer_not_enrolled`）、
  签名不符或过期（`bad_approval_signature`）。都记审计，单子保持等待，超时按拒绝。
- **限时放行**：签名的限时放行标为“签名放行”，只有它能覆盖之后需要签名的访问；普通 `ask` 的限时放行不能。Vault 条目的上限 0（只能单次）
  到 24 小时，`sign` 授权的上限 24 小时。
- **Vault 签名释放**：策略单独存放（`vault-policy-v1`），旧存储格式不变；标了签名释放的条目只用 `VaultPushV2` 推送，旧设备回应
  `UnsupportedVersion` 时改推擦除，旧的 `VaultPull` 回应不含这类条目——旧设备不认识签名要求，拿不到秘密。本机主人（非 agent）读取不受影响。
- **Android**：`SignedApprovalActivity`（「安全 → Agent 审批与 Vault → 签名审批（本人签名确认）」，以及签名审批单通知的按钮）。
  密钥 `KeyGenParameterSpec`：EC secp256r1、SHA-256、`setUserAuthenticationRequired(true)`、
  `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`（每次签名一次强生物识别）、`setInvalidatedByBiometricEnrollment(true)`，
  优先 StrongBox，退回 TEE；生成后核对 `KeyInfo` 在安全硬件里、要求用户认证。签名经 `BiometricPrompt`（`BIOMETRIC_STRONG`）的
  `CryptoObject` 解锁。`BiometricManager.canAuthenticate(BIOMETRIC_STRONG)` 不成功或系统低于 Android 11 时不能登记，页面写明原因。
  `KeyPermanentlyInvalidatedException`（指纹/面容变化）时删除密钥、通知各设备取消登记，提示重新登记。核心只经 JNI 准备签名内容、转交签名，
  这些 JNI 入口不在管理页白名单里。
- **管理页**：「安全与凭据 → 签名审批」（`#signed-approval`）列出本机登记的签名审批设备（可移除，输入设备名确认）和各设备上需本人签名的
  待审批单（只读，没有放行按钮）；「Vault」条目表加“需本人签名释放”列与开关（管理设备，输入条目名确认，可选上限只能单次/5 分钟/10 分钟/1 小时）。

### 功能点与验收（Given / When / Then）

| 编号 | Given | When | Then | 测试 |
| --- | --- | --- | --- | --- |
| FP-140-01 | laptop 是管理设备；agent `ci` 在 home 上建了会话 deploy，本人另建了 main；ci 有一张待审批单和一个问题 | laptop `nexus inbox` | 待审批单（含具体操作、理由）、问题、只列 deploy（agent ci）；裁决和回答后“最近的结局”有 `approved_once`、`answered`，带时间，新的在前，不含回答内容 | `agent_inbox.rs::inbox_gathers_approvals_questions_agent_sessions_and_recent_outcomes` |
| FP-140-02 | phone 是普通成员（不是审批设备） | phone `nexus inbox` | 看不到单子、问题和 home 的结局，`notApprover` 列出 home、laptop；仍能看到 agent 会话 | 同上 |
| FP-140-03 | agent 会话在运行 | 本人从收件箱结束（远端、本机各一次） | 会话从收件箱消失；home 审计各有一条 `term.session.kill` allow（远端的 peer 是 laptop） | `agent_inbox.rs::ending_an_agent_session_from_the_inbox_is_audited_and_agents_cannot_read_the_inbox` |
| FP-140-04 | agent 持 `*@**` | `nexus --agent … inbox` | 105，审计 `approval.list` deny | 同上 |
| FP-140-05 | 管理页白名单 | `inbox_list`、`inbox_decide`（放行 10 分钟）、`terminal_watch` | 自定时长/不合法编号被拒；只读查看读到会话之前的输出，输入与改尺寸得 `read_only`；不存在的会话得 `session_ended`（不新建） | `agent_inbox.rs::management_page_lists_decides_and_watches_read_only_through_the_whitelisted_ipc`（real）；`terminal_bridge` 单测 `watch_is_read_only_and_never_creates`；`management_inbox` 单测 |
| FP-140-06 | 管理页（桌面 D7 / Android 内嵌） | 打开收件箱 | 四段：待审批（倒计时、放行一次/10 分钟/拒绝+说明）、待回答（同 R139 卡片）、agent 会话（只读查看/进入终端/二次确认结束）、最近的裁决（结局徽章与时间）；空态、无资格与旧版本提示；`#mobile-inbox` 只有两页；「安全」标签里有收件箱 | `apps/nexus-management/tests/inbox.test.mjs` |
| FP-140-07 | Android：手机是 home 的审批设备 | 从通知同一入口（`ManagementActivity` section=inbox）打开收件箱，点“放行一次” | agent 得到 ok；最近的裁决出现“单次放行” | `tools/android_management_e2e.py --check-inbox`（AOSP，`product-v1.yml` 在相关文件变更的 PR 上跑） |
| FP-140-08 | 协议 | 编码 | `request.inbox`、`response.inbox` 写入 fixtures 19.22；审批簿/问题簿“最近结局”单测 | `crates/nexus-wire/tests/compat.rs`；`nexus-core-proto` 单测 `recent_*` |

### 验证环境与边界

- `PASS(sim)`、`PASS(real)`：`cargo test -p nexus-cli --test agent_inbox`（白名单 IPC 一例只有 real）。
- `PASS(chromium)`：`apps/nexus-management/tests/inbox.test.mjs`（受控假数据的 Android 桥）。
- Android：`--check-inbox` 用例已加，本地无模拟器 **`NOT_RUN`**，交给 CI 的 AOSP 任务；通知栏里点通知正文本身没有自动化（用例直接以通知同一个 Intent 打开）。
- 推送唤醒见 R136（UnifiedPush，文末「R136 实现」）。网页节点（W2）没有收件箱。
- 最近结局与会话归属只在内存里：目标设备常驻程序重启后清空；重启后接管的会话不再标为 agent 会话。

### 验收中发现并已修的问题

- 定时刷新在读取未完成时作废本次读取：一次读取超过刷新间隔（收件箱 5 秒、「agent 提问」3 秒）就永远停在「正在读取」。
  收件箱和「agent 提问」都改为读完（成功或失败）后再定下一次刷新；`inbox.test.mjs`、`questions.test.mjs` 各加一个“读得比间隔慢”的用例。
- 「安全与凭据」多了「收件箱」后，桌面侧栏在 1280×900 下把底部的主题切换挤出窗口、点不到（`ui.test.mjs` 主题用例超时）。
  侧栏导航改为超出时在导航内滚动，主题切换始终可见。

### Stitch 设计登记

- 项目 `10588054358127838992`（Nexus Next · 当前需求工作稿），统一设计系统 `assets/13467485382575854519`，2026-12-09，R140，实现基线 `7cc00f8`：
  - `c40a54c4e79f4cedac7ce13ad1eb4af2`：Android「安全 / 收件箱」（对应历史屏 M7 安全设置）。
  - `33116be54c21497fb705e5dd931bd189`：桌面 D7「安全与凭据 → 收件箱」。
- 与稿的差异：Stitch 手机稿画了 4 个底部标签（首页/设备/审批/设置），实现保留现有 Android 五标签，收件箱在「安全」标签的本栏功能里；
  稿里“限时放行”等徽章颜色按实现的 `Badge` 语义色；桌面稿把会话做成表格，实现用与终端页一致的列表行。示例数据均为虚构。
| FP-137-01 | agent `ci` 有 `sign.term.exec@home`，phone 是 home 的审批设备 | agent 在 home 上 `exec` | 生成 `signature_required=true` 的审批单；phone/laptop 的普通 approve 得 105 `需要本人签名确认`；未登记就签名得 105；别的密钥签名得 105 `签名不符`；`--ttl 25h` 得 107；登记后签名放行，agent 得到输出；审计有三种拒绝原因和 phone 的放行 | `signed_approval.rs::signed_ticket_only_accepts_an_enrolled_signers_valid_signature` |
| FP-137-02 | home 默认不接受软件密钥 | phone 用软件密钥登记 | 失败并说明原因，home 上没有登记 | 同上 |
| FP-137-03 | phone 取消登记（相当于生物识别变化后密钥失效） | 用旧密钥签名 | 105，单子超时按拒绝（`approval_timeout`） | 同上 |
| FP-137-04 | agent 凭据 | `approval signer ls/enroll` | 105 | 同上 |
| FP-137-05 | 设备不支持强生物识别（干净的 AOSP 模拟器没有录入指纹） | 在签名审批页点登记 | 不生成密钥、不登记，页面写“不能登记为签名审批设备：…原因” | `tools/android_security_overview_e2e.py`（CI AOSP；本地 `NOT_RUN`） |
| FP-138-01 | 条目 `openai` 标为签名释放、上限 10 分钟；agent 有 `vault.read` 允许授权 | `vault get` | 每次生成签名审批单（`max_ttl_ms=600000`）；无签名放行 105；签名放行后输出秘密；签名拒绝 105 `denied_by_user` 且不输出秘密 | `signed_approval.rs::signed_vault_entry_is_released_only_after_each_signed_approval` |
| FP-138-02 | 同上 | `nexus run --secret` 且验签失败、超时 | 105 `approval_timeout`，程序不启动 | 同上 |
| FP-138-03 | 同上 | 签名限时放行 11 分钟 / 10 分钟 | 11 分钟 107；10 分钟生效，期内再读直接释放；普通 ask 的限时放行不能代替 | 同上 |
| FP-138-04 | 管理设备关闭签名释放 | agent 读取 | 直接释放；agent 不能改策略（105）；未标签名释放不能有上限（107） | 同上 |
| FP-138-05 | 成员设备 `vault sync`、管理设备轮换秘密 | — | 策略保留 | `signed_approval.rs::member_sync_keeps_the_signed_release_policy` |
| FP-137/138-06 | 管理页（真实常驻程序经白名单 IPC） | `signer_status`、`signed_approvals`、`vault_policy_set`、`signer_remove` | 正确返回；确认词不对 `confirmation_required`；版本不对 `invalid_state`；白名单里没有登记/签名/打开软件密钥的操作 | `signed_approval.rs::management_page_shows_signers_signed_tickets_and_sets_vault_policy`（real） |
| FP-137/138-07 | 管理页（Chromium，受控假数据） | 「签名审批」与「Vault」开关 | 只读待签名单、移除登记要输入设备名、开关要输入条目名并带上限；空态说明不支持强生物识别的手机不能登记；成员设备只读 | `apps/nexus-management/tests/signed-approval.test.mjs` |

### 设计稿

2026-12-09 补出设计稿（第六批，Stitch 项目 `10588054358127838992`，统一设计系统 `assets/13467485382575854519`，模型 `GEMINI_3_5_FLASH_LITE`，
示例为虚构数据；实现基线 `6563a6f`）：

| 屏幕 ID | 历史屏 | 内容 | R 编号 |
| --- | --- | --- | --- |
| `0a05d927a3c240438be74705530c019d` | D7 | 桌面「安全与凭据 → 签名审批」：说明卡、本机的签名审批设备表、移除确认（输入设备名）、需本人签名的待审批单（只能在手机上放行、连不上的设备）、Vault 条目“需本人签名释放”开关与编辑说明 | R137、R138 |
| `7372dfca2d5745f08d70667a8dab41d2` | M7 | Android「签名审批（本人签名确认）」：说明、强生物识别与密钥位置、登记/取消登记、不支持态、待签名审批单、系统生物识别弹窗、成功与密钥失效结果条 | R137、R138 |

对照实现（共享管理页 `SignedApprovalPanel.tsx`、`VaultPanel.tsx`，Android `SignedApprovalActivity.java`）：

- 桌面 D7：信息结构与稿一致（说明、登记表、移除前输入设备名确认、待签名审批单只读、连不上的设备、Vault 列与编辑抽屉里的“需本人签名释放”）。按稿小改：待签名审批单卡片加了灰色“只能在手机上放行”标签（`tests/signed-approval.test.mjs` 断言）。Vault 列在实现里是“需本人签名释放”徽标 +「打开/修改」按钮（改动要经确认抽屉），不是稿里可直接拨动的开关——保留实现，因为打开后旧版本设备不再持有这条秘密，需要确认。
- Android M7：说明、能力检测、登记/取消登记、不支持时置灰并写原因、生物识别弹窗、成功/失效结果与稿一致。差异：稿把“待签名审批单”画成页内卡片（含「用指纹放行」「拒绝」），实现里审批单由通知承载，点通知上的放行/拒绝进入本页后直接弹系统生物识别，页内不列待签名单；页面沿用应用现有原生控件样式，未照搬稿的卡片与底部标签栏（本页是独立 Activity，从「安全设置」进入）。这些差异不涉及权限边界，暂不改实现。

### 未验证的边界

- 真实指纹/面容签名、StrongBox、生物识别变化后密钥失效：需真机，`NOT_RUN`。Android Java 只在 CI 的 AOSP 编译，本地未编译。
- 推送唤醒见 R136：签名审批单同样经推送唤醒后由通知承载。
- 网页节点不参与签名审批（协议变体对 wasm32 cfg 掉），网页登录的裁决一律不被接受。


## R141 实现（手机传感器，协议 19.24）

实现基线 `6563a6f`。复用随需审批（R95–R99）的审批簿、审计与 Android 通知通道（`ApprovalNotifier`）、收件箱（R140）、
MCP 工具框架（R76）与网页节点的硬件采集结果格式（R72 的 `HardwareCapture`）；没有另造授权或推送体系。

### 取舍

- **三层都要过**：① agent 证书里有 `sensor.<camera|microphone|location>@<手机>`（`allow` 或 `ask` 形式都行，例如 `--grant 'sensor.*@phone'`），
  否则 105；② 手机本地这一项打开、并且对这个 agent（按 agent 名）开放，默认全部关闭；③ 每次调用在手机上开一张**按次审批单**
  （`ApprovalRequest::per_call`）：只能单次放行或拒绝，限时放行（`--ttl`）和记住拒绝都被拒（107）；手机上不会因为限时放行跳过审批。
- **只在手机本机裁决**：管理设备、别的审批设备和网页登录看不到按次审批单，裁决它得 109（与“没有这张单子”一致）并记审计。
  需本人签名的授权（`sign`）不作用于传感器：单子本来就只能由手机本机放行。
- **不排队**：没开放、没对这个 agent 开放、证书无授权或已撤销/过期、采集方（手机 App）10 秒内没有报到或报告没有这项硬件、
  手机正在处理另一次调用时，立即失败并说明原因（105 / 106），不生成审批单；审批期间本人关掉这一项或 App 退出，放行后也不采集。
- **采集方是可替换的**：放行后常驻程序把任务交给采集方（`SensorHostPoll` 取走、`SensorHostFulfil` 交回），等待 45 秒（录音另加时长）。
  Android 上是 App：`ApprovalNotifier` 每 3 秒报到能采集的项并取走任务、打开 `SensorCaptureActivity`；测试里由命令行
  `nexus sensor host poll/fulfil` 扮演假传感器，两者走同一条本机控制通道。交回的结果检查类型、大小（≤900 KiB）、录音时长与坐标范围。
- **结果只回传一次，手机不留副本**：常驻程序不保存采集结果；Android 采集页把照片/录音写进 App 缓存的临时文件，核心读完即删，采集页再删一次；
  同一任务再交回得 109。定位时间戳为 0 时由常驻程序填收到的时间。
- **Android**：采集页按需申请权限（`CAMERA`、`RECORD_AUDIO`、`ACCESS_FINE/COARSE_LOCATION`），采集期间 `PhoneSensorService`
  以 `camera` / `microphone` / `location` 前台服务类型显示“正在为 agent … 采集”的通知；拍照 Camera2 后置单拍（≤1600 像素，超过 900 KiB 再压缩），
  录音 MediaRecorder AAC（`setMaxDuration` 与定时双重上限），定位 LocationManager 单次（API 30+ `getCurrentLocation`，以下 `requestSingleUpdate`；
  App 没有打包 Google Play 服务，**不用 FusedLocation**）。通知上只有“放行一次并采集”（打开采集页）和“拒绝”。
- **界面**：共享管理页「安全与凭据 → 手机传感器」（Android「安全」标签的“手机传感器（agent 按次借用）”打开 `#sensors`）逐项打开/关闭、
  添加/移除开放的 agent；收件箱里传感器的审批单标为按次（`perCall`），只有“放行一次”和“拒绝”。白名单只有 `sensor_status`、`sensor_set`，
  页面不能发起采集、也不能扮演采集方。
- **不提供**：持续视频流、后台持续定位、读取短信/通讯录/通话记录、代操作其他 App。

### 功能点与验收（Given / When / Then）

| 编号 | Given | When | Then | 测试 |
| --- | --- | --- | --- | --- |
| FP-141-01 | 手机默认设置，采集方在线 | agent `cam`（`sensor.*@phone`）请求拍照、录音、定位 | 都立即 105 `denied`，说明“没有开放…”；手机上没有审批单；手机审计记 deny | `phone_sensors.rs::sensors_are_off_by_default_and_fail_at_once` |
| FP-141-02 | 定位打开但只对 other 开放；或 agent 证书无 sensor 授权；或本人不带凭据 | 请求定位 | 105“没有对 agent cam 开放”；无授权 105；不带凭据 107；agent 不能改设置或扮演采集方（105） | 同上 |
| FP-141-03 | 定位对 cam 开放 | agent 请求定位 | 手机上出现“手机传感器：定位（一次）”审批单；管理设备看不到、裁决得 109；`--ttl` 得 107；手机单次放行后假传感器取走任务交回位置，agent 得到 `lat_e7=312304000`；再交回得 109 | `phone_sensors.rs::location_is_captured_once_after_approval_on_the_phone` |
| FP-141-04 | 同上 | 再请求一次，本人拒绝 | 照样出现新的审批单（没有记住）；agent 105 `denied_by_user`；`approval rules` 为空；审计有 approved 与 denied_by_user | 同上 |
| FP-141-05 | 拍照、录音对 cam 开放 | App 报告没有摄像头时拍照；经 MCP `phone_capture_photo`；录音 31 秒；交回超长录音；另一次在等待中；等待中关掉拍照；撤销 agent | 106“不能拍照”且无审批单；MCP 返回 image 内容（`image/jpeg`），结构化结果不重复 base64，审批单带 reason；107；agent 106；第二次 106“不排队”；放行后 105“没有开放拍照”；撤销后 105 | `phone_sensors.rs::photo_and_audio_over_mcp_and_failures_do_not_queue` |
| FP-141-06 | 管理页白名单（真实常驻程序） | `sensor_status`、`sensor_set`、收件箱 | 默认全关；设置生效；非法 agent 名被拒；没有 `sensor_host_poll`/`sensor_capture` 操作；收件箱里 `perCall=true`，选限时放行被拒 | `phone_sensors.rs::management_page_sets_sensors_and_inbox_marks_per_call_tickets`（real） |
| FP-141-07 | 管理页（Chromium，受控假数据） | `#sensors` 页与收件箱 | 逐项打开、添加/移除 agent；App 不在时说明并显示“未测”；按次单子没有“放行 10 分钟” | `apps/nexus-management/tests/phone-sensors.test.mjs` |
| FP-141-08 | Android 通知与结果解析 | 有传感器审批单；App 交回照片文件 | 通知标题“cam 想用这台手机录音”，正文写明要采集什么；照片文件读完即删；定位坐标换算正确 | `crates/nexus-android` 单元测试 `sensor_tickets_say_what_is_captured_and_results_are_parsed_once` |
| FP-141-09 | AOSP 模拟器（可能没有摄像头/麦克风） | 默认关闭时 agent 请求定位；在「手机传感器」页打开单次定位、对 cam 开放，`adb emu geo fix`，在收件箱单次放行 | 立即 105“没有开放定位”且无审批单；采集页定位一次，agent 得到 31.2304,121.4737；App 缓存里没有采集文件；手机审计有放行 | `tools/android_management_e2e.py --check-sensors --sensors-only`（CI AOSP；本地 `NOT_RUN`） |

### 验证环境与边界

- `PASS(sim)`、`PASS(real)`：`cargo test -p nexus-cli --test phone_sensors`（real 为本机多个真实进程；管理页白名单用例只有 real）。
- `PASS(chromium)`：`apps/nexus-management/tests/phone-sensors.test.mjs`。
- Android Java（采集页、前台服务、通知按钮）本地无法编译，只在 CI 编译；AOSP 用例 `NOT_RUN`（交 CI）。拍照与录音的真实采集、
  真实摄像头/麦克风、Android 14 前台服务限制下的行为：`NOT_RUN`（真机）。
- App 在后台、只从别的设备的命令行放行时，Android 可能不允许打开采集页（后台启动 Activity 限制），这次调用会在 45 秒后失败；
  从通知按钮或 App 内收件箱放行不受影响。按次审批单只能在手机本机裁决，不发推送（R136）。

### Stitch 设计登记

- 项目 `10588054358127838992`（Nexus Next · 当前需求工作稿），统一设计系统 `assets/13467485382575854519`，2026-12-09，R141，实现基线 `6563a6f`：
  - `9a4be792203f4db2917e407fb5cb5181`：Android「安全 → 手机传感器」（对应历史屏 M7 安全设置）：三张能力卡（开关、开放的 agent、可采集状态）、
    按次审批卡（只有“放行一次并采集”“拒绝”，注明只能在这台手机上裁决）、调用失败横条（不会排队）。
- 与稿的差异：开关用“打开/关闭”按钮（WebView 里受控复选框不便自动化验收）；按次审批卡在收件箱里，按钮文字为“放行一次”（通知上为“放行一次并采集”）；
  调用失败只返回给 agent、手机页面不显示失败横条；可采集状态在 App 没报到时显示“未测”。示例数据均为虚构。


## R136 实现（推送唤醒，UnifiedPush，协议 19.25）

实现基线 `b56b2a3`，分支 `b7-l`。复用随需审批（R95–R99）的审批资格判定、审计与 Android 通知通道（`ApprovalNotifier`）、
R139 的问题；没有另造授权体系。**官方推送中继未部署，线上默认不可用。**

### 取舍

- **推送通道用 UnifiedPush，做成可替换的一层。** 推送通道的用户还没最终确认（候选：UnifiedPush / FCM / 暂不做），先做开放标准、
  可自建、不依赖 Google Play 服务的 UnifiedPush。可替换的边界有两处：传输层的 `Transport::push_post(推送地址, 内容)`
  （真实传输是 HTTP POST，仿真是内存里的假推送中继）和 Android 的 `PushWake`（UnifiedPush 广播协议）。接 FCM 时换这两处，
  登记协议（推送地址 + 句柄）和目标设备的发送逻辑不变。
- **“推送中继”就是 UnifiedPush 服务器**（例如 ntfy）。官方兼容与自建两种部署协议相同（UnifiedPush 推送地址 + HTTP POST）；
  Nexus 不运营推送中继，官方中继未部署，文档与 `nexus push status`、`nexus doctor`、Android 页面都写明“官方推送中继未部署，线上默认不可用”。
- **句柄**：手机给名册里每台设备各生成一个 32 字节随机句柄（十六进制），经 Nexus 端到端通道（`PushWakeRegister`）登记“推送地址 + 句柄”。
  推送正文就是句柄本身，请求只带 Host、`TTL: 60`、`Urgency: high` 和内容类型，不带 User-Agent。推送地址只接受 https
  （明文 http 只接受回环地址，且目标设备只在测试开关 `NEXUS_PUSH_ALLOW_LOOPBACK_HTTP=1` 下真正发送，免得审批设备借推送让目标设备向自己的本地服务发请求；局域网里的自建 ntfy 也要用 https），不带账号。负载不做 WebPush 加密：句柄本身不含信息，加密不增加保密性。
- **谁能登记**：只接受设备身份，且必须是目标设备的审批设备（判定与 `ApprovalList` 相同：管理设备或 `set-approver` 打开的设备）；
  网页登录、agent 一律拒绝。被拒记审计 `approval.push.register`。手机给自己不发推送。
- **何时推送**：目标设备开出命中 `ask` 的审批单（含 R137 需签名的单子；R141 的按次审批单只能手机本机裁决，不推送）或 R139 的问题
  （`--to` 时只推给那一台）时，向登记的推送地址 POST；并发、不等待、不重试。审计 `approval.push`（allow，peer 为审批设备）记下“已发推送”。
- **推送只是加速**：发送失败只记在内存里（`nexus push status` 的“最近一次”与 `nexus doctor` 的 `push:<设备>` 警告“推送不可用”），
  不改变审批单本身：App 运行时照常轮询，没人裁决仍按超时拒绝（105）。
- **旧句柄失效**：目标设备 `set-approver <手机> off` 时立即删除登记（审计 `approval.push.unregister` deny/not_approver）；发送前再核对资格，
  不再是审批设备或不在名册里就删除；推送中继回应 404/410（推送地址已失效）就删除。手机关闭推送时先作废本机全部句柄
  （之后到达的旧推送 `PushWake` 一律 `known=false`），再尽力通知各设备 `PushWakeUnregister`。UnifiedPush 服务器本身不认识句柄，
  所以“旧句柄被拒”由两端保证：目标设备不再发、手机不再认。
- **手机一侧的补登记**：打开推送后，常驻程序启动时与名册变化时，向还没结果或上次连不上的设备补登记；明确拒绝的（不是审批设备、版本较旧）
  等用户再次打开时重试，免得刷审计。登记结果只在内存里。
- **Android**：`PushWake` 按 UnifiedPush 的 Android 广播协议自己实现连接方（不引入 Gradle 依赖）：找分发器
  （`org.unifiedpush.android.distributor.REGISTER` 接收器），`REGISTER`/`UNREGISTER`（带 token、application、features、pi），
  导出的 `UnifiedPushReceiver` 收 `NEW_ENDPOINT`/`MESSAGE`（`bytesMessage`，兼容旧的 `message` 字符串）/`UNREGISTERED`/`REGISTRATION_FAILED`，
  只认本机登记时的 token，收到消息回 `MESSAGE_ACK`。推送地址交给核心（`nativePushSet`），核心没在运行时留到下次 VPN 启动后的轮询再交。
  推送到达：核心在运行时核对句柄（`nativePushWake`），认得就让 `ApprovalNotifier` 马上取一次待办（不等 3 秒轮询）；核心没在运行时，
  用户上次开着 VPN 且已授权 VPN 就以开机同样的规则在后台拉起 VPN 核心（之后照常取待办、发可直接裁决的审批通知）；系统不允许后台拉起时
  只显示一条**不含任何内容**的提醒“有待处理的审批或问题”，点开 Nexus 连接后在收件箱处理。
- **界面**：Android「安全设置 → 推送唤醒」（`PushWakeActivity`）：说明卡、UnifiedPush 通道与分发器单选、状态、打开/关闭、
  没有分发器时黄色“推送不可用”说明并把“打开推送唤醒”置灰、“官方推送中继未部署”、各设备的登记结果与最近一次唤醒（没有时“未测”）。
  桌面没有新页面：目标设备一侧用 `nexus push status` 与 `nexus doctor`。

### 功能点与验收（Given / When / Then）

| 编号 | Given | When | Then | 测试 |
| --- | --- | --- | --- | --- |
| FP-136-01 | phone 是 home 的审批设备（不是 laptop 的） | phone `nexus push enable <推送地址>` | home 登记成功；laptop 拒绝并说明“不是 laptop 的审批设备”；非回环 http 与带账号的地址 107；home `push status` 列出 phone，`approvers_without_push` 为空（管理设备总是审批设备，不算缺推送；只列 `set-approver` 打开却没登记的设备），`official_relay_deployed=false`；doctor `push:phone` ok 且“未测” | `push_wake.rs::push_wakes_the_approver_with_an_opaque_handle_only` |
| FP-136-02 | 同上 | agent 在 home 上 exec 命中 ask | 假推送中继收到 64 位十六进制句柄；原始请求（含请求行与头，real）里没有 agent 名、命令、理由、能力、设备名、网络 ID，没有 User-Agent，有 `Urgency: high`；phone `push wake` 认出来自 home，经 Nexus 通道取回单子（含命令）并放行，agent 得到输出；伪造句柄不认；home 审计 `approval.push` allow | 同上 |
| FP-136-03 | 同上 | agent `ask-human --to phone` | 同样推送（同一句柄）；没人回答仍是 timeout（124） | 同上 |
| FP-136-04 | 推送中继不可用 | agent 请求命中 ask、无人裁决 | 105 `approval_timeout`，没有放行；home `push status` 最近一次失败；doctor `push:phone` 警告“推送不可用 …超时拒绝”，建议里写“官方推送中继未部署” | `push_wake.rs::lost_push_changes_nothing_and_old_handles_stop_working` |
| FP-136-05 | 同上 | home `set-approver phone off` | 登记立即删除，之后不再推送；phone 再登记被拒 | 同上 |
| FP-136-06 | 恢复资格、重新登记 | phone `push disable` | home 删除登记；phone 不再认旧句柄（`known=false`）；之后不再推送 | 同上 |
| FP-136-07 | 推送中继回应 410 | 再次命中 ask | home 删除登记，doctor 回到“没有登记推送”的提示 | 同上 |
| FP-136-08 | agent 凭据 | `push status` | 105 | 同上 |
| FP-136-09 | 协议 | 编码 | `request.push_wake_register`、`request.push_wake_unregister` 写入 fixtures 19.25 | `crates/nexus-wire/tests/compat.rs` |
| FP-136-10 | 推送地址与句柄格式、doctor 判定 | 单测 | https 或回环 http、无账号、≤512；句柄 64 位小写十六进制；推送失败为 warn、没登记为 info、退出码不变 | `nexus-runtime` `push_wake::tests`；`nexus-cli` `doctor::tests::push_failure_warns_and_missing_registration_is_a_hint` |
| FP-136-11 | Android 核心桥 | 常驻程序未运行时读状态 | 返回 `ok=false` 与原因；状态 JSON 带“官方推送中继未部署” | `nexus-android` 单测 `push_status_without_a_daemon_says_why_and_never_claims_the_official_relay` |
| FP-136-12 | AOSP：没有分发器 | 打开「推送唤醒」页 | 说明“没有找到 UnifiedPush 分发器”与“官方推送中继未部署”，“打开推送唤醒”置灰；home doctor 的 `push` 提示 phone 没登记 | `tools/android_management_e2e.py --check-push --push-only`（CI AOSP；本地 `NOT_RUN`） |
| FP-136-13 | AOSP：装上测试用假分发器，推送地址指向宿主机假推送中继 | 页面上打开推送；agent 命中 ask；假分发器按 MESSAGE 广播投递收到的内容；页面上关闭推送 | home 收到登记；推送只含句柄、无敏感信息；App 认出句柄（`last_wake_ms`）、手机取回并放行；home 审计 `approval.push`；关闭后 home 删除登记、旧句柄 `known=false` | 同上 |

### 验证环境与边界

- `PASS(sim)`、`PASS(real)`：`cargo test -p nexus-cli --test push_wake`（real 为本机多个真实进程，推送中继是回环上的假 HTTP 服务）。
- Android Java 用 android-34 的 `android.jar` 本地 `javac` 编译通过（未打包、未在设备上跑）；AOSP 用例 `NOT_RUN`（交 CI 的 `product-v1.yml` 条件步骤）。
- `NOT_RUN`：真实分发器（ntfy App）与真实 UnifiedPush 服务器送达；App 被系统回收后经推送在后台拉起 VPN（Android 12+ 的后台前台服务限制可能不允许，
  届时只显示不含内容的提醒）；Doze 下的唤醒延迟。FCM 未做（需带 Google Play 服务的设备，redroid 无 GMS）。iOS 不在范围。
- 官方推送中继未部署：线上默认不可用。

### Stitch 设计登记

- 项目 `10588054358127838992`（Nexus Next · 当前需求工作稿），统一设计系统 `assets/13467485382575854519`，模型 `GEMINI_3_5_FLASH_LITE`，
  2026-12-09，R136，实现基线 `b56b2a3`：
  - `3f5f62d76f574199ae8ea547c537cabb`：Android「安全设置 → 推送唤醒（审批与询问）」（对应历史屏 M7 安全设置）：说明卡、推送通道卡
    （UnifiedPush、分发器单选、已登记状态、打开/关闭）、没有分发器的不可用态（按钮置灰）、官方推送中继未部署、各设备登记结果（含“未测”）、doctor 提示。示例为虚构数据。
- 与稿的差异：实现是独立的原生 Activity，沿用应用现有原生控件样式，未照搬稿的卡片阴影与底部标签栏（从「安全」标签的“推送唤醒”按钮进入）；
  稿里每台设备的“最近送达时间”在手机上看不到（送达结果记在目标设备上，用 `nexus push status` / `nexus doctor` 看），页面改为显示本机最近一次唤醒（没有时“未测”）。
