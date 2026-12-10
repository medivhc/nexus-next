# R174 连接诊断日志

来源：2026-12-09 实测，手机（小米/HyperOS）连上个人网络后立刻断开，现有日志看不出原因。目标是让每一次断开都留下“谁断的、为什么、当时走哪条路、系统做了什么”，并让用户在手机上一键把日志拿出来。

**未改线上协议**：诊断日志只在本机写和读；`nexus doctor` 读本人数据目录里的文件，Android 页面经 JNI 读同一文件。

## 记录什么

| 来源 | 文件 | 事件 |
| --- | --- | --- |
| 核心（桌面与手机相同） | `<数据目录>/diag.jsonl`（1 MB 轮换 `diag.1.jsonl`） | `daemon.start`/`daemon.stop`、`conn.open`/`conn.close`/`conn.dial_failed`/`conn.rejected`、`path.opened`/`path.selected`/`path.closed`、`relay.home.connected`/`relay.home.disconnected`/`relay.home.removed`、`relay.candidate.unhealthy`/`relay.candidate.recovered`、`peer.online`/`peer.offline`、`auth.deny`、`panic`、`runtime.exit`（Android）、`vpn.state`（Android） |
| Android 外壳 | `files/diag-shell.jsonl`（512 KB 轮换）+ logcat `NexusDiag` | `service.create`/`service.start_command`/`service.destroy`/`service.trim_memory`/`service.low_memory`/`service.task_removed`、`vpn.establish`/`vpn.started`/`vpn.start_failed`/`vpn.revoked`/`vpn.state`、`network`、`runtime.restart`/`runtime.restart_failed`、`process.exit`、`diag.export` |

每行 `{"t":毫秒,"src":"core|shell","kind":"…",…}`。对端只记节点号前 8 位与设备名；记网络地址（排查直连/中继需要）；不记请求内容、密钥、加入码。

## 验收

- FP-R174-01 断开原因分类：本机关闭、对端关闭/重置、空闲超时、协议错误分别给出 `by` 与中文原因 —— `nexus-fabric-iroh` `conn_diag::tests` `PASS`。
- FP-R174-02 文件轮换与读取：超过上限轮换一份，读取时旧文件在前、序号连续、坏行跳过 —— `nexus-fabric` `diag::tests` `PASS`。
- FP-R174-03 断开摘要：一小时窗口、排除本机主动关闭与启动后第一次探测就不在线、按对端统计次数/最短存活/最后原因 —— `diag::tests::drops_summary…` `PASS`。
- FP-R174-04 `nexus doctor`：安静时 OK、反复断开或短命连接 WARN（带日志路径与手机导出方法）、长连接偶发断开 INFO、崩溃 WARN —— `doctor::tests::recent_drops…` `PASS`。
- FP-R174-05 Android 状态变化：从已连接到重连中时记下运行时退出错误、核心不可达、恢复动作 —— `vpn_state::tests::transition_fields…` `PASS`；JNI 摘要 `diag_tests` `PASS`。
- FP-R174-06 报告拼装：核心与外壳事件按时间合并（同时刻核心在前）、只留最新、各段截断、含隐私说明 —— `android/tests/link/bewith/nexus/DiagReportTest.java` `PASS`（JDK）。
- FP-R174-07 真机：小米/HyperOS 上复现“连接后立刻断开”，从快捷方式打开诊断页、分享日志到聊天应用，报告里能看到断开原因与系统退出原因 —— `NOT_RUN`（等用户实测）。
- FP-R174-08 AOSP：打开诊断页、分享生成文件 —— `NOT_RUN`（未接入 product-v1 用例）。

## 用户怎么收集

1. 手机：长按 Nexus 图标 → 「诊断日志」（或通知里的「诊断」）→ 「分享日志」，发到电脑或聊天里；也可「保存到文件」。
2. 电脑（对端）：`nexus doctor` 看「recent_drops」；完整记录在 `~/.local/share/nexus/diag.jsonl`（或 `--data-dir`），systemd 下 `journalctl --user -u nexus | grep "nexus diag"`。
3. 有 adb 时：`adb logcat -s NexusDiag nexus`。

## 设计

Stitch 工作项目 `10588054358127838992`，屏幕 `6585d2455c2e4d2a84c3babf57df41d8`（2026-12-09，基线 `2a9c9d8`）。实现差异：稿里的底部五栏导航不在本页（本页是独立页面，从底栏「诊断」页最下方的「连接诊断日志」卡、快捷方式与通知进入）；页面用系统控件，未逐像素对齐。
