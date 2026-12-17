# 首页实测延迟与一键测吞吐（R196）

## 背景

Android 首页「当前网络」卡片里一直写死着 `延迟：未测    ·    吞吐：未测`，从来没有任何东西去测。用户看到的是占位文字，以为功能坏了。
这里把两样都做成真的：延迟随状态刷新取设备列表里已有的往返时间；吞吐由用户点「测速」，在两台设备之间经 Nexus 通道传真实数据测出来。

## 行为

见 [FEATURES.md R196](../../FEATURES.md)。Stitch 稿 `50f5883305a448bea3ae9cad14585664`（项目 10588054358127838992，M1）。

### 选哪台设备

延迟和「测速」（不指定设备时）用同一条规则：设备列表（`List`）里**在线**、**不是本机**、**有往返时间**的设备中往返最小的那台；
往返相同按名字排。规则只有一份（`nexus_wire::lowest_rtt_peer`），Android 首页、`nexus speedtest` 都用它。

### 延迟的几种状态（`vpn_status_json` 的 `latency`）

| `state` | 条件 | 首页显示 |
| --- | --- | --- |
| `measured` | 已入网，有符合规则的设备 | `38 ms`，说明「到 <设备> · 直连/中继」，圆点 <150 绿、<400 黄、其余橙 |
| `pending` | 已入网，但设备列表这次没等到（探测超时），或在线设备还没有往返时间 | 「检查中…」 |
| `no_peer` | 已入网，没有在线的其他设备 | 「没有在线设备」 |
| `not_joined` | VPN 在跑，但本机还没加入网络 | 「未入网」 |
| `disconnected` | VPN 没有在跑、正在连接/重连 | 「未连接」 |

### 测速协议（19.30）

`Request::SpeedTest { duration_ms }`（请求末尾追加，网页节点不编译）。授权 `node.info@<对端>`，与 `NodeInfo` 相同。

1. 对端把 `duration_ms` 限制在 1000–10000；正在服务另一次测速时回应 `InvalidState`「<对端> 正在进行另一次测速，请稍后再试」；否则回应 `Ok`。
2. 下载：对端连续发 `Vec<u8>` 帧（每帧 64 KiB 填充）满时长，再发一个空的 `Vec<u8>` 帧表示结束。调用方从收到第一帧起计时，到结束帧止；字节数不含第一帧。
3. 上传：调用方同样发满时长再发空帧。对端以同样方式计时（**接收方计时**，不受发送方缓冲影响），回应 `Response::SpeedTestReceived { bytes, elapsed_us }`。
4. 任一方向超过时长加 15 秒仍没结束就放弃这次测速（对端释放占用）。

旧对端不认识这个请求，回应 `UnsupportedVersion`：调用方说明「对方版本太旧，不支持测速」。

### 本机控制与命令行

`CtlRequest::SpeedTest { device: Option<String>, seconds: u32 }` → `CtlResponse::SpeedTest(SpeedTestReport)`
（`device`、`path`、`rtt_ms`、`down_bytes`、`down_ms`、`up_bytes`、`up_ms`）。`seconds` 为 0 时取默认 4 秒。
`nexus speedtest [设备] [--seconds N] [--json]`，`N` 只接受 1–10。

### Android

- JNI `nativeSpeedTest(dataDir, device, seconds)` 返回 `{ok, device, path, rtt_ms, down_mbps, up_mbps, ...}` 或 `{ok:false, error}`；
  在后台线程里调用，等待上限 `2 × 秒数 + 10` 秒。
- 最近一次结果（下载、上传 Mbit/s、设备、路径、时间）存在 `SharedPreferences`，重启后照样显示「N 分钟前」。
- 面板元素的 contentDescription：`m1_latency`、`m1_throughput`、`m1_speedtest`。
- 格式化（Mbit/s 一位小数、相对时间、延迟圆点颜色）在纯 Java 类 `SpeedPanel` 里，`SpeedPanelTest` 用普通 JDK 测试。

## 验收（Given / When / Then）

| 编号 | 场景 | 期望 | 证据 |
| --- | --- | --- | --- |
| FP-R196-01 | 设备列表里 a（在线 80 ms 中继）、b（在线 30 ms 直连）、c（离线）、本机 | 延迟 `measured`，30 ms，到 b，直连 | `vpn_state` 单测 `PASS` |
| FP-R196-02 | 列表超时；没有在线设备；VPN 没在跑/未入网 | `pending`；`no_peer`；`not_joined`；`disconnected`，都不带数字 | `vpn_state` 单测 `PASS` |
| FP-R196-03 | 两台设备入网后 `nexus speedtest --seconds 1` | 自动选中对端；下载、上传字节都 > 0，时长 > 0；JSON 带设备、路径 | `crates/nexus-cli/tests/speedtest.rs` `PASS(sim)`、`PASS(real)` |
| FP-R196-04 | 两台设备同时对同一台测速 | 一个成功，另一个失败并说明「正在进行另一次测速」 | 同上 `PASS(sim)`、`PASS(real)` |
| FP-R196-05 | 请求 30 秒、0 秒 | 对端按 10 秒、1 秒处理 | `speed_test` 单测 `PASS` |
| FP-R196-06 | 对端回应 `UnsupportedVersion` | 错误说明「对方版本太旧，不支持测速」 | `speed_test` 单测 `PASS` |
| FP-R196-07 | `--seconds 0`、`--seconds 11` | 用法错误，不发请求 | `speedtest.rs` `PASS(sim)`、`PASS(real)` |
| FP-R196-08 | 人看的输出 | `到 laptop（直连，往返 38 ms）：下载 42.1 Mbit/s，上传 18.3 Mbit/s`；没有往返时不写往返 | `nexus-cli` 单测 `speedtest_output` `PASS` |
| FP-R196-09 | 首页格式化 | 42.06 → `42.1`；0.06 → `0.1`；0.01 → `<0.1`；不知道 → `—`；刚刚/3 分钟前/2 小时前/1 天前；38/150/400 ms 圆点绿/黄/橙 | `SpeedPanelTest` `PASS` |
| FP-R196-10 | VPN 连上到对端后打开首页 | `m1_latency` 显示 `N ms`，`m1_throughput` 显示「未测」或上次结果，`m1_speedtest` 可点 | 外壳 `javac` 通过；`tools/android_proxy_e2e.py` 只断言未连接态（AOSP，CI，本地 `NOT_RUN`）；连着对端与真机 `NOT_RUN` |

## 边界

- 延迟是节点往返（`NodeInfo` 请求的往返，与 `nexus ls` 一致），包含对端处理时间，不代表任意应用的延迟。
- 吞吐是经 Nexus 通道（直连或中继）到那台设备的一条流的实测，受对端上行、中继带宽与拥塞控制影响；不是到公网的速度。
- 路径只区分直连/中继；经转接节点的连接在设备列表里也显示为中继（列表里没有转接这一项）。
- 测速会真实消耗流量（默认各 4 秒）；在计费网络上不自动测，只有用户点了才测。
