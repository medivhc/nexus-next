# 移动端省电四件套（R270）

来源：2026-12-23 真机实测（Redmi K60 Ultra 0.6.10，名册 12 台、6 台在线、5 台离线，anchor 侧看到 3 条并行路径）用户反馈“运行 Nexus 非常费电”。

## 四件套

1. **状态轮询去全名册探测**：Android 前台服务 `nativeVpnStatus` 改问 `CtlRequest::CachedList`（不探测，合并最近 probe 结果、`active_peers`、`last_seen`）。通知在线数写“约 N/M 台在线”，允许分钟级陈旧。`CtlRequest::List`（App 首页刷新、`ls`、`doctor`、`status --all`）仍实时探测。
   - 稳定状态轮询：平衡 60s、省电 180s、实时 10s；连接中/重连中 5s 起翻倍，封顶平衡/实时 60/30s、省电 120s（`busy_round` 由外壳传入）。
2. **传输层心跳接线电源模式**：`PowerPolicy` 的 `path_keep_alive_secs` / `path_idle_timeout_secs` / 连接级参数由 Android 运行时启动时下发到 `nexus-fabric-iroh::Config`，经 vendored iroh 的放宽接口设置（绕过上游 5s/15s 钳制）。归档：平衡 25s/125s、省电 60s/300s、实时 1s/5s（连接级 5s/30s）；桌面/服务器保持 1s/5s 与默认连接级参数。统一作用于 direct/relay 路径（iroh 端点级配置无法按路径区分；平衡档 25s 低于常见 30s UDP NAT 映射超时，省电档 60s 有意以直连可能重建换更少唤醒）。模式切换经 `CtlRequest::SetPowerMode` 即时更新探测退避与自动转接 tick 等运行时策略；传输层心跳在下次运行时启动/重连生效。
3. **离线 peer 探测退避**：`probe` 失败连续计数按 15s 起翻倍、封顶 5min 计算下次允许后台探测时间；成功通信/入站联系通过 `note_contact` 立即重置。`List` / `RemoteStatus` 等显式探测面走 `ProbeMode::Explicit` 强制探测；后台面走 `ProbeMode::Background`（升级确认的在线探测）。退避期内返回最近结果与 `last_seen`，不改变在线判定语义。
4. **转接自动 tick 降频**：移动端自动转接 tick 周期按电源模式：平衡 30s、省电 90s、实时与桌面 5s（`NEXUS_TRANSIT_AUTO_PERIOD_MS` 环境变量仍可覆盖）。授权续期在 TTL 70% 检查点触发；省电 90s tick 下最迟 7min+90s 续期，距 10min TTL 仍有 ≥60s 提前量；收益门与 make-before-break 未改。

## 验收（2026-12-23，本地开发环境）

- 纯逻辑/组件单测（均带 `covers: R270`）：
  - `cargo test -p nexus-net-core --lib --tests`：`status_poll_and_busy_backoff_follow_power_mode`、`probe_failure_backoff_starts_at_15s_doubles_and_caps_at_5min`、`transit_auto_tick_follows_power_mode_and_desktop_stays_5s` 等 11 项 `PASS`。
  - `cargo test -p nexus-runtime --lib` 116 项 `PASS`，含 `tests::power_save` 3 项（缓存零探测、后台退避/显式绕过/入站重置、模式策略切换）与 `transit_auto::r270_tests` 2 项（环境覆盖优先、续期余量）。
  - `cargo test -p nexus-android --lib` 55 项 `PASS`（含 `poll_interval_follows_state_and_power_mode`、通知/快捷开关“约”文案）。
  - `cargo test -p nexus-cli --lib power_mode_tests`：移动端心跳档位注入传输层、桌面 `None` 保持 1s/5s `PASS`。
- 构建与检查：`cargo check --workspace --all-targets` `PASS`；`tools/check.py --no-license` 与 `--self-test` `PASS`（本机 python3.8 无 `tomllib`，用 `tomli` 兼容垫片运行）；Android `android/src` 全量 `javac -source 8 -target 8 -bootclasspath android-34/android.jar` `PASS`。
- 真机耗电 %/h、CPU/射频占比、修复后 A/B：`NOT_RUN`（需要真实手机与异网长时对照）。桌面/服务器传输层默认参数未变（`keepalive: None`），仅新增后台探测退避影响升级确认探测；桌面显式命令不受退避影响。
- 远端对端仍按桌面默认 1s/5s 发自己的心跳，手机侧只降低本机发送节奏；跨端实际射频唤醒收益需真机电流/耗电 A/B 验证，不能由单测推断。
