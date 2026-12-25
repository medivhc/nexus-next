# Nexus Forest（独立 Android 客户端 · Kotlin + Jetpack Compose）

独立的移动端外壳，包名 `link.bewith.nexus.forest`，**可与现有 `android/`（`link.bewith.nexus`）同时安装在同一台手机上，互不覆盖**。

## 设计与需求对应
- 设计规范：[docs/design/mobile-forest-design.md](../docs/design/mobile-forest-design.md)
- 需求与验收：[docs/feature-points/mobile-forest-redesign.md](../docs/feature-points/mobile-forest-redesign.md)（`R300–R303`，页面 `U001–U009`）

## 复用 Rust 核心（`libnexus_android.so`）
- `crates/nexus-android` 导出的 JNI 符号绑定在 `link.bewith.nexus.NexusCore` 上。
- 本项目通过 [NexusCore.java](app/src/main/java/link/bewith/nexus/NexusCore.java) 保留同名 JNI 桥接层；将编好的 `libnexus_android.so` 放入 `app/src/main/jniLibs/<abi>/` 后即可复用核心运行时。
- 未打包 `.so` 时，`NexusCore.isNativeAvailable()` 返回 `false`，UI 安全启动并诚实显示「核心未加载 · 仅界面预览」及 `未测` 状态，不崩溃、不伪造连接成功。

## 本地构建

```bash
# 在 android-forest/ 目录执行（需已安装 Android SDK 与 Gradle 8.8+）
gradle assembleDebug
```

输出：`app/build/outputs/apk/debug/app-debug.apk`。

## 已包含页面（`U001–U009`）
- 主底栏 4 栏（浅色 + 暗色 `#141916 / #1D2420 / #7AB893`，选中胶囊统一鼠尾草绿）：
  - `U001` 首页（连接）
  - `U002` 网络（设备与服务）
  - `U003` 分流（应用与规则）
  - `U004` 我的（支持一键切换浅色/暗色预览）
- 二级页（严格无底栏）：
  - `U005` 诊断与上传日志（`R300` 保持禁用 + `规划中`）
  - `U006` 常驻终端快捷键页
  - `U007` 统一审批收件箱详情
  - `U008` 扫码 / 邀请入网预览
- 底部抽屉：
  - `U009` 远程策略变更本机确认

## 当前边界
- 本阶段为**独立 Compose 外壳与 JNI 桥接骨架**，尚未接入 `VpnService` 生命周期与真实运行时轮询/审批提交；`R300–R302` 保持 `规划中` 禁用态保护。
