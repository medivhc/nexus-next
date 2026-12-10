# 入网可选中继（R180）

## 背景

2026-12-10 真机诊断日志（小米 23078RKD5C，v0.6.7）：手机用「默认中继」，home relay 落在欧洲公共中继 `euc1`，日志里多次 `Ping timeout`；其他设备发回手机的包经它转发，在国内移动网络上会悄悄卡住，表现为连上十几秒后对端「5 秒内没有回应」。手机此前没有任何界面能换中继（只有自动化启动参数 `relay`）。

## 行为

见 [FEATURES.md R180](../../FEATURES.md)。Stitch 稿 `56599fbf78ba4e75855fa3fb307f8e5c`。

## 验收（Given / When / Then）

| 编号 | 场景 | 期望 | 证据 |
| --- | --- | --- | --- |
| FP-R180-01 | 输入 `HTTP://Relay.Example.COM:3343/`、`https://x/ping` | 规范为 `http://relay.example.com:3343`、`https://x`；无 scheme、ftp、无主机、端口非数字/越界、带用户名时拒绝并给中文原因 | `RelayChoiceTest` `PASS` |
| FP-R180-02 | 保存的列表含坏行、重复 | 读回时跳过坏行、去重保序；选中的地址被删后回到默认 | `RelayChoiceTest` `PASS` |
| FP-R180-03 | 测速 3 次，部分失败 | 取成功的中位数；全失败显示「不通」；分级 <150 绿、<400 黄、其余橙 | `RelayChoiceTest` `PASS` |
| FP-R180-04 | 默认行 | 显示四个公共地区里最快的一个与延迟；都不通时说明 | `RelayChoiceTest` `PASS` |
| FP-R180-05 | VPN 运行中选新中继并「使用所选中继」 | 外壳记 `relay.selected`，服务记 `relay.apply` 并用新中继重建核心；`vpn.started` 的 `relay` 为新地址 | Android 外壳 `javac` 编译通过；AOSP/真机 `NOT_RUN` |
| FP-R180-06 | VPN 未运行时选择 | 下次启动用所选中继；自动化启动参数 `relay` 仍优先 | 代码审查；AOSP `NOT_RUN` |
| FP-R180-07 | 明文 `http://` 中继测速 | 用套接字直接 `GET /ping`，不受网络安全配置的明文限制 | 真机 `NOT_RUN` |

## 边界

- 只选一个中继传给核心；入网后名册里的锚点中继仍由核心按 R127 加入候选池。
- 测速是 HTTP `/ping` 的往返（含 TCP/TLS 建连），只说明到中继的可达性与大致延迟，不代表经中继到对端的应用延迟。
- 公共中继各地区地址与 `vendor/iroh/src/defaults.rs` 保持一致。
