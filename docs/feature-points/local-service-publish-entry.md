# 管理界面发布本机端口入口可达性（R192）

来源：用户 2026-12-16 要求——k60 开无线调试，把 ADB 端口 publish 成 TCP 服务，
沙箱 `nexus connect k60/adb` 后 adb 连转发端口；但 Android 管理页里找不到 publish 入口。
实现基线 `main@7cd47bf`，分支 `feat/android-publish-local-port`。

## 现状核对（实现前）

- 常驻程序/管理层已完整支持：`crates/nexus-cli/src/management.rs` 的
  `Request::LocalServicePublish { name, port, protocol, confirmed }`（转发到
  `127.0.0.1:port`）、`LocalServiceRegistrations`、`LocalServiceRemove`（R37）。
- Android JNI `nativeManagement` 透传任意 Request JSON，通道通；Android 原生层
  没有单独的 publish 入口，也不新增。
- React 管理页 `apps/nexus-management/src/LocalServicePublish.tsx` 已有完整
  publish/列表/取消 UI，但只在 `DeviceDetail` 里 `device.isSelf` 时渲染，而设备页
  默认选中第一台非本机设备——Android 用户（设备终端 tab → mobile-topology →
  devices）几乎找不到入口。
- 管理页资源进 APK 的生成步骤在仓库内：`tools/build-android.sh` 先
  `npm --prefix apps/nexus-management ci` + `npm run build`，再把
  `apps/nexus-management/dist` 打进 APK 的 `assets/management/`。本次只改源码，
  不提交构建产物；发版/装机时按该脚本重建即可带上新入口。

## 改动

- `App.tsx`：`Devices` 组件只要设备列表里有本机设备（`isSelf`），就在设备
  列表之后、详情区之前直接渲染 `LocalServicePublish`（移动端少滚动；桌面端
  靠 `device-layout-publish` 把面板与详情叠进右列、列表占左列两行，面板不在
  带 key 的详情 wrapper 内，切设备不丢表单状态）；移除 `DeviceDetail` 里的旧
  渲染，统一一处。`serviceRevision` 提升到 `Devices` 层并传给
  `DeviceDetail`，发布/取消后详情区「已发布服务」仍刷新。跨节点管理
  （`managed`）不渲染该面板。
- `LocalServicePublish.tsx`：说明文案补无线调试 ADB 引导（带本机名），并
  明示发布 ADB 端口意味着获授权设备可调试本机、无线调试端口每次重开会变
  需重新发布；
  保留原有安全说明。注意 `nexus connect <设备>/<服务>` 不带 `--listen` 时是
  标准输入输出直连，开转发端口必须带 `--listen 127.0.0.1:<端口>`。
- 未改 daemon 协议、未改 Android 原生 Java。

## 用例（Given/When/Then）

### FP-R192-01 未选中本机也能发布

- Given 设备列表里有本机 `phone` 和其它设备，当前选中的是非本机设备
  （或刚进设备页、默认选中第一台非本机设备）。
- When 打开「设备与服务」页。
- Then 直接看到唯一的「发布本机服务」面板，含 ADB 引导文案
  （`nexus connect phone/adb --listen 127.0.0.1:15555` 与
  `adb connect 127.0.0.1:15555`）；填服务名/端口、预览、确认后发出
  `local_service_publish` 请求并显示登记结果；取消发布流程同样可用。
- 覆盖：`apps/nexus-management/tests/ui.test.mjs`（`covers: R192`）。

### FP-R192-02 选中本机不重复、发布后列表刷新

- Given 同上。
- When 在设备列表里选中本机。
- Then 「发布本机服务」面板仍只有一个；发布或取消发布后，详情区
  「已发布服务」列表重新读取（`serviceRevision` 提升到设备页层）。
- 覆盖：`ui.test.mjs` 选中本机后发布，断言发布前详情区无该服务、发布后
  「已发布服务」出现新服务名。

### FP-R192-03 跨节点管理页不出现本机发布面板

- Given 打开跨节点管理页（`managed`）。
- When 查看任意节点。
- Then 不显示「发布本机服务」面板，避免把本机端口误当成被管理节点的端口。
- 覆盖：`ui.test.mjs` 先进跨节点管理页（未访问设备页，无 hidden 面板混淆），
  断言 `getByRole("region", { name: "发布本机服务" }).count() === 0`。

### FP-R192-04 k60 无线调试 ADB 真机验收口径

- Given k60 已入网且在线，开启无线调试并记下其 ADB 端口；沙箱（或另一台
  已入网设备）装有同版本 `nexus` 且已入网。
- When 在 k60 管理页「设备与服务」直接用「发布本机服务」面板把无线调试
  端口以 TCP、服务名 `adb` 发布（不先选中本机）；在沙箱运行
  `nexus connect k60/adb --listen 127.0.0.1:15555`（保持前台），再运行
  `adb connect 127.0.0.1:15555` 与 `adb devices`。
- Then `adb devices` 显示 `127.0.0.1:15555` 为 `device` 状态，
  `adb -s 127.0.0.1:15555 shell echo` 有回显；取消发布后新连接被拒。
- 状态：`NOT_RUN` / `BLOCKED(real-device)`——本轮没有真机操作授权与
  现场条件，不宣称通过。

## R287 更新说明（2026-12-24）

本节记录 R192 历史实现；目标主机、局域网私有 IPv4/`::1` 允许集合、两步 ADB 配对/连接引导（字段级：服务名、目标主机只填局域网 IP、本机端口分别填配对端口/无线调试主页端口、协议均改为 TCP，且调试完成后提醒取消发布 `adb-pair` 与 `adb`）、列表/撤销显示 `host` 已由 **R287**（[本机服务发布可指定局域网目标主机](local-service-lan-publish.md)）更新：表单新增「目标主机」字段（默认 `127.0.0.1`，默认时省略 `host` 兼容旧层），原文中“只登记 127.0.0.1”“只有单步 adb connect”的说明不再代表当前行为；R37/R192 的默认回环与安全确认语义保留。

## 验收状态

| 项 | 结果 |
| --- | --- |
| 管理页 UI 测试（`ui.test.mjs`，含 R192 断言） | `PASS(chromium)` 3/3（`npm run build` 后 `CHROMIUM=<headless-shell> node --test tests/ui.test.mjs`） |
| `python3 tools/check.py` / `--self-test` | `PASS`（需求追溯 189/189；自检 7 类违规全拦） |
| k60 真机 ADB 端到端（FP-R192-04） | `NOT_RUN` / `BLOCKED(real-device)` |
| Stitch 设计稿 | 未更新：本次是把既有面板移到设备页直接展示并补一句引导文案，无新交互形态；是否补稿由协调者决定 |
