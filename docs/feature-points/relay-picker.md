# 入网可选中继（R180）与离开并重新加入（R181）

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

## R181 离开并重新加入

背景（2026-12-10）：管理员批准另一台节点时用了手机的名字，名册里手机的旧节点被替换；手机本地仍以为已入网，其他设备一律回应「发出请求的设备不在名册里」，手机上看到全部离线，App 里也没有离开当前网络的入口（「忘记网络」不能删当前和原始网络）。Stitch 稿 `ed54d1caaa09408c9da72658d1be9955`。

| 编号 | 场景 | 期望 | 证据 |
| --- | --- | --- | --- |
| FP-R181-01 | 已入网、无设备在线、至少一台最后的探测结果是「不在名册」 | 状态 `not_joined`，`evicted=true`，标题「这台手机已不在网络里」，正文提示离开并重新加入 | `vpn_state` 单测 `PASS` |
| FP-R181-02 | 只是离线/超时；或仍有设备在线；或同一设备后来又在线 | 不算失效 | `vpn_state` 单测 `PASS` |
| FP-R181-03 | 从原始网络离开，新名字 `redmi-note` | 新身份目录为空且为当前，名字为新名字；原始网络目录内容不删、仍在列表 | `NetworkProfilesTest` `PASS` |
| FP-R181-04 | 从非原始网络再次离开 | 旧身份目录删除、从列表移除 | `NetworkProfilesTest` `PASS` |
| FP-R181-05 | 选择已变化 / 持有根密钥 / 空名字 / 有进行中的入网申请 | 拒绝，不改动身份 | `NetworkProfilesTest` `PASS`（入网申请沿用 R122 检查） |
| FP-R181-06 | 点「离开并重新加入」 | VPN 停止并完全退出后换身份、界面重建并自动启动 VPN、显示新加入码 | 外壳 `javac` 编译通过；AOSP/真机 `NOT_RUN` |

边界：不撤销管理员端的旧成员记录（本机做不到），提示管理员用 `nexus device revoke`。原始网络目录在应用根目录里，和其他应用文件混在一起，所以只是不再选用。

## R182 自动优先网络自有中继

背景（2026-12-11 手机日志）：v0.6.8 手机选「默认（公共中继）」入网，名册下发的中继池里有上海中继，但 iroh 选 home 只看延迟且「粘」在原 home，home 一直是 usw1 / euc1；国内移动网络到这些地址常常建连超时，对端经 home 回包，10–20 秒后全部「5 秒内没有回应」。

| 编号 | 场景 | 期望 | 证据 |
| --- | --- | --- | --- |
| FP-R182-01 | 自有中继 a、b 都正常 | 优先集合 = [a, b]（配置顺序） | `pool::preferred_tests::own_relays_that_are_not_quarantined_are_preferred_as_home` `PASS` |
| FP-R182-02 | a 被健康检查移出；再 b 也移出；没有自有中继 | [b]；空集合（恢复原行为）；空集合 | 同上 |
| FP-R182-03 | 这次测到公共中继和自有中继 | 只有自有中继能当 home，公共中继不能 | `pool::preferred_tests::home_selection_only_considers_measured_own_relays` `PASS` |
| FP-R182-04 | 只测到公共中继（自有中继不通）；或没有优先集合 | 公共中继可以当 home（不断网） | 同上 |
| FP-R182-05 | 原 home 是公共中继，自有中继测到了 | 不粘在原 home，本轮换到自有中继 | `net_report` 代码路径（vendor iroh 不是工作区成员，单测放在 `nexus-fabric-iroh`）；真机 `NOT_RUN` |

边界：只影响 home 选择（别人经哪个中继找到本机），不影响到对端的路径（仍由对端 home 决定）。优先集合是整个进程共享的（同一进程只有一个端点）。

