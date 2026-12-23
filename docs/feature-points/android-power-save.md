# 移动端省电四件套（R270）

来源：2026-12-23 真机实测（Redmi K60 Ultra 0.6.10，名册 12 台、6 台在线、5 台离线，anchor 侧看到 3 条并行路径）用户反馈“运行 Nexus 非常费电”。

## 四件套

1. **状态轮询去全名册探测**：Android 前台服务 `nativeVpnStatus` 改问 `CtlRequest::CachedList`（不探测，合并最近 probe 结果、`active_peers`、`last_seen`）。通知在线数写“约 N/M 台在线”，允许分钟级陈旧。`CtlRequest::List`（App 首页刷新、`ls`、`doctor`、`status --all`）仍实时探测。
   - 稳定状态轮询：平衡 60s、省电 180s、实时 10s；连接中/重连中 5s 起翻倍，封顶平衡/实时 60/30s、省电 120s（`busy_round` 由外壳传入）。
2. **传输层心跳接线电源模式**：`PowerPolicy` 的 `path_keep_alive_secs` / `path_idle_timeout_secs` / 连接级参数由 Android 运行时启动时下发到 `nexus-fabric-iroh::Config`，经 vendored iroh 的放宽接口设置（绕过上游 5s/15s 钳制）。归档：平衡 25s/125s、省电 60s/300s、实时 1s/5s（连接级 5s/30s）；桌面/服务器保持 1s/5s 与默认连接级参数。统一作用于 direct/relay 路径（iroh 端点级配置无法按路径区分；平衡档 25s 低于常见 30s UDP NAT 映射超时，省电档 60s 有意以直连可能重建换更少唤醒）。模式切换非传输参数即时生效，传输层心跳在下次运行时启动/重连生效。
3. **离线 peer 探测退避**：`probe` 失败连续计数按 15s 起翻倍、封顶 5min 计算下次允许后台探测时间；成功通信/入站联系通过 `note_contact` 立即重置。`List` / `RemoteStatus` 等显式探测面走 `ProbeMode::Explicit` 强制探测；后台面走 `ProbeMode::Background`（升级确认的在线探测）。退避期内返回最近结果与 `last_seen`，不改变在线判定语义。
4. **转接自动 tick 降频**：移动端自动转接 tick 周期按电源模式：平衡 30s、省电 90s、实时与桌面 5s（`NEXUS_TRANSIT_AUTO_PERIOD_MS` 环境变量仍可覆盖）。授权续期在 TTL 70% 检查点触发；省电 90s tick 下最迟 7min+90s 续期，距 10min TTL 仍有 ≥60s 提前量；收益门与 make-before-break 未改。

## 验收

- 纯逻辑单测（`covers: R270`）：`nexus-net-core` 轮询/退避/心跳档位与上限；`nexus-android::vpn_state` 轮询间隔与通知文案；`nexus-runtime::tests::power_save` 缓存不探测、后台退避、显式绕过、入站重置、转接 tick 档位与续期余量。
- 真机耗电 %/h、CPU/射频占比、修复后 A/B：`NOT_RUN`。
