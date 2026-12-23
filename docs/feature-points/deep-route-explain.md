# R260 两段决策的深度路由解释（deep route explain）

状态：已实现（未改线上协议、未改规则执行、未改 fail-closed 行为；`nexus-net-core` 纯逻辑单测 `PASS`，`cargo check -p nexus-cli` `PASS`，CLI 参数解析与降级路径实测 `PASS`；真实 clash-rs 引擎的命中链关联 `NOT_RUN(real-device)`。）

## 背景：两段决策

当前本机代理引擎（clash-rs）跑完整订阅规则，nexus 决策链跑自己的规则与 `.internal` 硬约束。两条路径靠回环 SOCKS5 间接衔接，是**两段决策**：nexus 选出口 → clash 在组内选节点。对抗分析证明"把规则匹配收归 nexus"（A 路线）对含 RULE-SET/GEOIP 的真实订阅不成立（模式冲突、规则不可静态展开、fail-everything）。因此本需求不统一规则执行，只统一**诊断可见性**。

## 行为

- `nexus route explain <target> --deep`：在原有 nexus 决策说明之外，追加本地代理引擎侧的命中与两段一致性判定。
  - `[nexus 决策]`：命中规则/出口（沿用 `RouteExplain`）。
  - `[引擎命中]`：同一目标、时间窗口内的 clash 命中链（策略组 → 节点）与规则类型；无命中显示"未观测到"。
  - `[一致性]`：nexus 出口是否为本地代理引擎（Socks5）与 clash 是否命中，方向一致则"一致"，矛盾则"不一致（告警）"，多候选则"歧义"。
  - `--json` 输出结构化字段：`nexus`（rule/reason/listener/via_proxy_engine）、`engine`（host/chain/rule_type/at_ms）、`link`（一致性文本）。
- 关联用「目标 + 时间窗口」推断（默认 5s），**不引入跨进程连接 ID**，输出明确标注"非同一连接 ID、无法配对显示未观测"。证据不足时给中性结论，不伪造一致性。

## Given / When / Then

- Given nexus 决策走 Socks5 出口、clash 在 5s 内有同目标命中：When `--deep`，Then 输出 `[一致性] 一致`，并列出 clash 链。
- Given nexus 决策是 Direct/Reject/Exit 但 clash 有同目标命中：When `--deep`，Then 输出 `[一致性] 不一致（告警）`。
- Given clash 引擎未运行、未开启记录或窗口外：When `--deep`，Then `[引擎命中] 未观测到`、`[一致性] 未观测到`，不编造。
- Given 窗口内同目标有多个不同命中且与决策时间差并列：When `--deep`，Then `[一致性] 歧义`。
- Given 目标不是 `主机:端口`：When `--deep`，Then 返回 invalid_input，不发出控制请求。

## 边界与不变量

- 不改 wire 协议、不加 `CtlRequest` 变体（复用 `RouteExplain`）；不改规则匹配与 fail-closed。
- 纯逻辑层 `nexus_net_core::deep_link` 不读时间（由调用方注入）、不碰网络与文件、不用异步运行时，符合 `AGENTS.md` 分层。
- 不宣称"一次决策"：文档如实描述为两段。
- 关联是推断，不是连接级证据；`route explain --deep` 与 `route explain` 的预测性质相同，不冒充实测发包证据（沿用 R119/R120 的口径）。
- 数据结构对将来可能的"规则收归 nexus"（A 路线）保持兼容：届时第二段变为"组=出口执行器"，一致性判定仍成立。

## 覆盖

- `covers: R260`：`crates/nexus-net-core/src/deep_link.rs` 的 `tests`（一致/不一致/未观测/窗口外/歧义/就近配对 6 项）。
