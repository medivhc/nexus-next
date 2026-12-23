# Android 私有 Workspace 下载（第一阶段）
- 已实现 JNI、共享固定提交下载核心及首页入口。输入已同步 Workspace 路径与完整提交号，单独工作线程执行；同进程内保留最近任务，显示校验前运行状态及成功/失败回执。无自动 sync / commit、真实百分比或进程重启后恢复。
- 给现有已同步的 Workspace 路径和完整提交号，下载单文件或目录。复用 UnixCtl、Ls/Cat、FileManifest 内容校验；无需新协议。Android 不采用 CLI Linux 专用挂载替换，也不直接走 HTTP 绕开网络策略。
- 每次调用使用独占任务号，在当前网络私有数据目录 downloads/<job> 创建工作现场；文件 0600、目录 0700。全部验证后 rename 到 content，成功才返回路径；正常失败、取消、超时清理未发布的 job。强杀遗留 .partial 不视为完成，后续任务恢复阶段清理。拒绝重复任务号/路径穿越/符号链接。
- 单文件 128 MiB、任务 512 MiB / 10000 条目、单来源按文件大小设有界超时、JNI 总计 300 秒。（首期限制）
- 后续：应用内文件浏览、导出 SAF、后台持久任务、恢复、Android 受策略约束多源/多出口另行验收。
- 实际 Linux 共享核心验收 `cargo test --locked -p nexus-cli --test drive_delivery private_android_download_core`：真实 Linux daemon 使用与 JNI 相同路径验证旧提交、单文件、目录及空目录、权限、重名拒绝、路径非法、未提交内容不可见。InstaBox rebased main 199192a4: 2 项库单测及 2 项 drive_delivery 真实 daemon 集成测试均通过；nexus-android Linux host cargo check 通过。Java WorkspaceDownloadJobTest 通过。x86_64 Android 交叉编译、应用构建及 APK v2/v3 签名验证通过（InstaBox，SDK 34、NDK 28.2.13676358、Build Tools 35.0.0、JDK 21）；APK 包含 classes.dex、libnexus_android.so 且导出 JNI 下载符号。SHA256 81647504d61bd47a4cdd4a10f742e7b90e7b9b63360760954df502858e9e06d0。AOSP 实际下载验收已通过（[Product V1 acceptance](https://github.com/medivhc/nexus-next/actions/runs/51284423140)，job 158419734585，PR head 309d0655）：实际 UI 固定旧提交文件、目录、空目录三次下载成功，独立校验哈希和私有权限；无效路径明确失败且无发布，固定版本结构不变。真机、跨进程恢复及多路径下载 NOT_RUN。完整 CI 的既有多路径终端延迟门禁另行回归，不影响该 AOSP 验收事实。
