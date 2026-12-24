# 本机服务发布可指定局域网目标主机（R287）

来源：2026-12-24 附录 spec（基线 `origin/main@677a827`）。实测：手机无线调试连接端口在手机回环可达，配对端口只绑定 WiFi 局域网 IP（手机 `127.0.0.1:<配对端口>` 拒绝连接），因此配对必须发布到局域网 IP，连接可保持 `127.0.0.1`。设计与验证不改既有 `LocalServicePublish` 默认回环结果、不新增节点间协议。

设计稿（Stitch）：本环境没有可用 Stitch MCP，'设备与服务 → 发布本机服务' 受影响屏标 **设计待更新**（旧 R192 稿仅作历史）；不宣称已对齐。

## 功能点与验收

- **F287-1 可选目标主机请求与旧请求兼容**
  - Given 旧管理请求 `{"operation":"local_service_publish","name":"web","port":8081,"protocol":"http","confirmed":true}`（无 `host`）或 `"host":null`；When 管理 `query_in_dir`/真实 daemon 执行；Then 发布目标为 `127.0.0.1:8081`，响应 `{"path":"<本机名>/web"}`；Given 新请求 `"host":"192.168.1.23"`；Then 传给 `CtlRequest::Publish` 的 `addr` 为 `192.168.1.23:port`；未知字段/`confirmed:false` 按既有规则拒绝且无记录。
  - 覆盖：`crates/nexus-cli/src/management.rs` 单测、`crates/nexus-cli/tests/management.rs` 真实本机场景（`covers: R37, R121, R287 F287-1 F287-3`）。
- **F287-2 统一地址校验与固定错误分类（管理/运行时/CLI）**
  - Given §3.3 表驱动输入（回环/私有接受；未指定、广播/组播、链路本地/云元数据、公网/CGNAT/ULA/IPv4 映射、主机名/非法格式拒绝）；When 纯逻辑解析/校验（`core::net::IpAddr`，源码无 `std::net`）、管理发布、运行时 `publish` 与 CLI `nexus publish --host`；Then 接受集合/规范化结果一致，拒绝返回固定文案与 `invalid_input`/`InvalidInput`，不写 `services`；`--port 0`/直连 Ctl `port=0` 在运行时被拒（S9）；历史已存非法记录不加载期删除、仍可通过 V2 列表/撤销，但再次发布非法地址被拒。
  - 共享向量：`crates/nexus-net-core/tests/fixtures/publish_host_vectors.json` 同时供 Rust 与 `apps/nexus-management/tests/ui.test.mjs` 读取，包含 `0:0:0:0:0:0:0:1`、`::FFFF:127.0.0.1`、`::ffff:169.254.169.254`、`::0001` 等。固定错误文案见 `PublishHostError::message()` 与 `PUBLISH_HOST_MESSAGES`（Syntax/Unspecified/BroadcastOrMulticast/LinkLocalOrMetadata/NotPrivate）。
  - 覆盖：`crates/nexus-net-core/tests/publish_host.rs`（`covers: R287 F287-2`）、`crates/nexus-cli/src/management.rs` 单测、`crates/nexus-runtime/src/tests/port_groups.rs`。
- **F287-3 非回环服务的登记、host 列表与安全撤销（本机控制协议追加）**
  - Given 已发布 `192.168.1.23:37099` 与 `127.0.0.1` 服务；When 调 `CtlRequest::LocalServiceRegistrationsV2` 与管理层 `LocalServiceRegistrations`；Then 列表均含 `host`，旧 `LocalServiceRegistrations` 行为/编码不变只列回环；同一服务经旧/新列表 revision 相同；用 V2 revision + `confirmed:true` 撤销成功；错误 revision/未确认/他机失败；agent 凭据调 V2 返回 `Denied`；`WIRE_MINOR==34`，旧 compat fixtures 逐字节不变，`docs/protocol.md` 记录 19.34。
  - 覆盖：`crates/nexus-wire/tests/local_service_v2.rs`、`crates/nexus-runtime/src/tests/port_groups.rs`、`crates/nexus-cli/tests/management.rs`。
- **F287-4 发布表单主机字段、非回环风险确认、列表/撤销 host 显示与旧默认行为**
  - Given 浏览器打开管理页「设备与服务」；When 查看「发布本机服务」表单；Then 存在可访问名 `目标主机` 的文本输入初值 `127.0.0.1`；填 `fixture-web`/`8081`/HTTP 预览并确认时请求省略 `host`，预览仍 `fixture-web → 127.0.0.1:8081（HTTP）`，空态文案 `本机暂无可取消发布的 HTTP/TCP 服务。`；填 `192.168.1.20` 预览显示 `fixture-web → 192.168.1.20:8081（HTTP）` 与非回环完整风险文案，确认请求含 `"host":"192.168.1.20"`，列表/取消确认显示地址；非法输入在预览前 `role="alert"` 显示固定文案且请求数为 0；IPv6 `::1` 显示 `[::1]:8081`。
  - 覆盖：`apps/nexus-management/tests/ui.test.mjs`（`covers: R287 F287-4 F287-5`；本地无 Chromium/node_modules，实际运行 `NOT_RUN`，不冒充通过）。
- **F287-5 无线调试 ADB 配对/连接两步引导文案（字段级）**
  - Given 本机名 `phone`；When 查看 ADB 引导段；Then 可见区分两步：配对写明服务名 `adb-pair`、目标主机填手机对话框显示的局域网 IP（只填 IP，不带 `:端口`）、本机端口填对话框里的配对端口、协议从默认 HTTP 改为 TCP，并给出 `nexus connect phone/adb-pair --listen 127.0.0.1:15556` 与 `adb pair 127.0.0.1:15556`；连接写明服务名 `adb`、目标主机保持 `127.0.0.1`（也可填局域网 IP）、本机端口填「无线调试」主页面显示的端口、协议同样选 TCP，并给出 `nexus connect phone/adb --listen 127.0.0.1:15555` 与 `adb connect 127.0.0.1:15555`；明确调试完成后在下方「已登记的本机服务」取消发布 `adb-pair` 与 `adb`；保留调试风险与端口变化需重新发布提示。
  - 覆盖：`apps/nexus-management/tests/ui.test.mjs`（`NOT_RUN` 同 UI 环境说明）。

## 环境标记

- 真机 k60 无线调试配对/连接/撤销端到端（§3.9.3）：`NOT_RUN` / `BLOCKED(real-device)`，未用浏览器/模拟器/单测冒充。
- 管理页浏览器 UI：`NOT_RUN`（本环境缺少 `apps/nexus-management/node_modules` 与 Chromium），不得写成通过。
- 既有方括号约束：纯逻辑 `nexus-net-core`/`nexus-wire` 源码无 `std::net` 新用法（`publish_host.rs` 使用 `core::net`；`grep` 守门）。
