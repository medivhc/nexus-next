# Nexus Forest（独立 Android 客户端 · Kotlin + Jetpack Compose）

独立的移动端外壳，包名 `link.bewith.nexus.forest`，**可与现有 `android/`（`link.bewith.nexus`）同时安装在同一台手机上，互不覆盖**。

## 设计与需求对应
- 设计规范：[docs/design/mobile-forest-design.md](../docs/design/mobile-forest-design.md)
- 需求与验收：[docs/feature-points/mobile-forest-redesign.md](../docs/feature-points/mobile-forest-redesign.md)（`R300–R303`，页面 `U001–U009`）

## 复用 Rust 核心（`libnexus_android.so`）
- `crates/nexus-android` 导出的 JNI 符号绑定在 `link.bewith.nexus.NexusCore` 上。
- 本项目通过 [NexusCore.java](app/src/main/java/link/bewith/nexus/NexusCore.java) 保留同名 JNI 桥接层；将编好的 `libnexus_android.so` 放入 `app/src/main/jniLibs/<abi>/` 后即可复用核心运行时。
- 未打包 `.so` 时，`NexusCore.isNativeAvailable()` 返回 `false`，UI 安全启动并诚实显示「核心未加载」及 `未测` 状态，不崩溃、不伪造连接成功。

## 本地与 CI 构建

```bash
# 运行单测并构建 debug APK（可选加 --with-so 复制已编好的 libnexus_android.so）
bash tools/build-android-forest.sh
```

输出：`android-forest/app/build/outputs/apk/debug/app-debug.apk`。  
CI 工作流：[.github/workflows/android-forest.yml](../.github/workflows/android-forest.yml)。

## 已完成能力（全部 `U001–U009` 页面 + 状态与交互）
- **统一设计系统**：浅色 + 暗色（`#141916 / #1D2420 / #7AB893`），偏好持久化（跟随系统 / 浅色 / 暗色），主底栏 4 栏选中胶囊统一鼠尾草绿，`U005–U008` 二级页严格无底栏，全部胶囊单行防折行。
- **`U001` 首页**：电源模式切换（`省电 / 平衡 / 实时多路径`，连接核心后调用 `nativeSetPowerMode`）、诚实延迟与吞吐测速（`nativeSpeedTest`，未测不填 `0`）、待处理审批条、快捷入口。
- **`U002` 网络**：设备列表与路径状态、刷新、`R301`（发布本机服务）与 `R302`（跨设备文件快传）保持 `规划中`。
- **`U003` 分流**：读取真实已安装应用（含国产系统 `GET_INSTALLED_APPS` 受限提示）、搜索与筛选、底部单选切换（本应用强制锁定绕过防环路、持久化到 `app_bypass.txt`）、`代理与规则` 分段（路由解释 `nativeRouteExplain` 与 DNS 探针 `nativeDnsProbe`）。
- **`U004` 我的**：主题切换、真实电池优化检测与跳转、统一收件箱/诊断/入网预览/策略确认入口。
- **`U005` 诊断与上传日志**：近 1 小时摘要、`R300` 一键上传保持禁用 + `规划中`、**真实 R174 导出**（`FileProvider` 分享文件、`ACTION_CREATE_DOCUMENT` 保存本地、剪贴板复制脱敏摘要、脱敏报告预览弹窗）。
- **`U006` 常驻终端**：会话切换、快捷键栏（`Ctrl`/`Alt` 锁态、剪贴板粘贴、清空）、接回说明。
- **`U007` 统一审批收件箱**：分类筛选、接入核心后调用 `nativeApprovalList` / `nativeApprovalDecide`。
- **`U008` 扫码 / 邀请入网预览**：剪贴板粘贴、离线预检与 `nativePreviewNetworkInvite`、本机设备名保存、普通成员无根密钥说明。
- **`U009` 策略变更本机确认抽屉**：读取系统 `always_on_vpn_app` / `always_on_vpn_lockdown` 前置状态（受限时诚实显示「系统未公开」）。
- **纯 Kotlin 单元测试**：[ForestLogicTest.kt](app/src/test/java/link/bewith/nexus/forest/data/ForestLogicTest.kt)。

## 当前诚实边界
- 尚未接入独立 `VpnService` 隧道启停（`libnexus_android.so` 的 `nativeStart` 需绑定 `link.bewith.nexus.NexusVpnService` 对象实例与 `onTunTraffic` 回调，将在后续专项 PR 接入）；
- 未打包真实 `libnexus_android.so`，也未在真机/模拟器安装验收；
- `R300–R302` 保持 `规划中` 禁用态保护。
