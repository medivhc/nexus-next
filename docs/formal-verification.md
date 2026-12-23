# 形式验证与确定性仿真回放（试点）

## 范围与边界

- `specs/ctl_tcp.tla`（R279）：本机控制入口 `flock` 实例锁 + `ctl.sock.tcp` marker 生命周期的有界模型。TLC 检查安全不变量：最多一个活实例且持锁（`SingleOwner`）、marker 只能指向活实例自己的 port/key（`MarkerPointsToLiveOwner`）；`LiveOwnerMarkerRepaired` 的最终自愈依赖公平环境（外部不会无限覆盖 marker），不入 TLC 的 property 配置，由 `crates/nexus-cli/src/ctl_tcp.rs` 的回归测试覆盖。
- `specs/relay_home.tla`（R252/R254/R269）：relay home 优先档选择与隔离判定的抽象模型。TLC 检查：有未隔离非 loopback 候选时 loopback 不进入优先集（`NoLoopbackPreferredWithExternal`）、有可用候选时候选集非空（`PreferredNonEmptyWhenEligible`）、`should_quarantine` 布尔契约（`QuarantineContract`，作为定理/ASSUME 静态枚举检查）。
- 模型是人工抽象，不是实现代码：状态转换逻辑改动时，改动 R 的 feature-point 文档必须写明是否更新 `specs/*.tla`，PR 评审需核对模型与代码一致性。TLA+ 找不到模型与代码漂移，只负责验证设计状态机。

## 本地运行

```bash
# 只做静态检查（不需要 Java/TLA+ 工具）
tools/formal_check.sh --static-only

# 有 TLA+ 工具时跑 TLC（将 tla2tools.jar 路径传进来，或放到
# $HOME/.cache/nexus/tla2tools.jar、target/formal/tla2tools.jar）
TLA2TOOLS_JAR=/path/to/tla2tools.jar tools/formal_check.sh
```

找不到 Java 或 `tla2tools.jar` 时脚本输出 `NOT_RUN: ...`（不伪装 PASS）；`--strict` 会返回非零，便于 CI 强制。TLC 的临时目录由脚本创建并清理，`specs/` 下不允许残留 `*.bin` / `*TTrace*`。

## 属性测试与确定性种子回放

- `crates/nexus-wire/tests/framing_properties.rs`：任意 4 字节帧头、任意输入字节喂给 `FrameDecoder` 不 panic；`u64` 编码帧可完整往返。
- `crates/nexus-drive-core/tests/model.rs`（已有）：分块流式模型等价性等 proptest，固定种子进 PR。
- 仿真场景：`crates/nexus-testkit/src/lib.rs` 的 `default_seeds()` 已支持 `NEXUS_SIM_SEED=n` 只跑一个指定种子复现、`NEXUS_SIM_SEEDS=k`（默认 20）；场景失败时 `SeedHint` 会打印 `仿真场景失败，种子 = N。复现：NEXUS_SIM_SEED=N cargo test <测试名>`。`run_sim` 每个种子跑两遍并断言事件轨迹一致。本试点只补文档与上面的帧属性测试，不重复造种子机制。
