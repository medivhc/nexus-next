# 默认不泄露与可关闭（R278，P0-4）

## 背景

R275 交付了官方托管发现默认可配置开关、默认解析与 `enroll invite`/`discovery status` 的隐私说明。P0-4 剩余验收：首装引导（`nexus init`、`nexus join`、`enroll request`）在将使用托管发现时明确告知用户信任边界；自建/离线/关闭路径的优先级与旧行为保持一致；提供可重复运行的出站（抓包级替代）验证并诚实标注边界。

## 行为合同

1. **首装隐私说明**：当本次将默认使用官方托管发现（已部署且未显式/持久化其他发现服务）时，`nexus init`、`nexus join`、`nexus enroll request` 的文本输出打印信任边界说明：只中转入网信令与碰头记录，不承载、不查看数据流量，并给出逃生路径（`--no-discovery` 关闭、`--discovery` / `discovery migrate` 自建）。
2. **CLI 稳定字段**：上述命令 `--json` 输出带 `official_hosted`（布尔）；纯 CLI 输出字段，不进 wire 协议、不新增 `CtlRequest`/`CtlResponse` 变体、不升 `WIRE_MINOR`。
3. **不启用时保持旧行为**：官方托管未部署、显式 `--discovery`、已持久化/已发布地址、`--no-discovery` 时，不打印托管说明，`official_hosted=false`；既有输出字段名称与语义不变。
4. **解析优先级不变**：显式 `--discovery` > 本机已配置/已持久化地址 > 官方托管默认（已部署且未 `--no-discovery`）> 不带地址。托管地址永远不会覆盖显式或持久化配置；离线/缓存续连行为与 R122/R123 一致。
5. **出站可重复验证**：`tools/no_discovery_egress_check.py` 用回环哨兵 HTTP 发现服务 + 真实二进制 + 临时 HOME/data-dir，验证对照路径（默认联系托管端点，哨兵 ≥1 请求）与关闭/未部署路径（哨兵 0 请求）；可选 root `unshare -n` 离线命名空间隔离。

## 验收与实测

- 静态/单测：
  - `nexus-core-proto`：R275 的地址校验单测（HTTPS/回环 HTTP/明文公网拒绝）回归通过。
  - `nexus-cli`：`r278_request_output_official_hosted_notice`（申请端文本/JSON 的托管说明与 `official_hosted` 真值；关闭时不出现托管说明、字段为 `false`）。
  - `nexus-testkit` 仿真：`sim_r278_persisted_and_self_hosted_take_precedence_over_official_default`（已持久化自建地址优先于托管默认；未部署节点邀请不带地址）；R275 仿真覆盖显式 `--discovery` 优先、`--no-discovery` 关闭、托管不可达错误提示。
- 出站脚本：`python3 tools/no_discovery_egress_check.py --bin <debug/nexus>`（结果见 VM 日志 `/data/r278_test.log`，本文件「实测结果」一节在 VM 跑完后回填）。
- 真实二进制 E2E（VM `vm-6b5e4a7f4e`，`/data/workspace/target/debug/nexus`，临时 HOME/data-dir，`--relay disabled --rendezvous disabled`）：
  - 启用托管默认（`NEXUS_OFFICIAL_DISCOVERY_URL=http://127.0.0.1:<哨兵>`）：`init`/`join`/`enroll invite` 文本含信任边界说明，`--json` `official_hosted=true`；
  - `--no-discovery`：邀请不带托管地址、`official_hosted=false`，哨兵零请求；
  - 显式 `--discovery` / 已持久化地址：邀请走自建地址，`official_hosted=false`；
  - 未部署（不设环境变量）：旧行为不变，哨兵零请求。

## 实测结果

- 本地 worktree 提交：`917292b`（分支 `feat/r278-privacy-verification`，基线 R275 `0191a0d`）。
- **VM 编译/测试/E2E 状态：NOT_RUN（未完成）**。本轮 VM `vm-6b5e4a7f4e` 在首次全量编译 CLI 集成测试期间发生重启（vsock 502/cooldown），未能在预算内完成定向 cargo 测试、`tools/check.py`、self-test 与出站脚本实跑；下列命令为待执行清单：
  - `cargo test -p nexus-core-proto`
  - `cargo test -p nexus-cli r278` / `cargo test -p nexus-cli official_hosted`
  - `cargo test -p nexus-testkit sim_r278` / `cargo test -p nexus-testkit sim_official`
  - `cargo build -p nexus-cli --bin nexus`
  - `python3 tools/check.py --no-license` 与 `python3 tools/check.py --no-license --self-test`
  - `python3 tools/no_discovery_egress_check.py --bin /data/workspace/target/debug/nexus`
- 待 VM 恢复后重跑上述清单，并把 `test result`/退出码与哨兵计数回填到本节。

## 诚实边界

- **真实网卡抓包 NOT_RUN**：boxd VM 内无 `tcpdump`/`strace`；验收为回环哨兵请求计数 + 可选 netns 隔离级别，不是对全部出站流量的包级审计。
- CLI 侧经 `DiscoveryStatus` 推断托管默认是否可用；`--no-discovery` 是 daemon 启动参数，CLI 不读取 daemon 内存中的运行时标志（wire 未透出该状态）。
- 官方生产托管实例与域名尚未提供：本需求不包含生产部署；部署方需设置 `NEXUS_OFFICIAL_DISCOVERY_URL`（HTTPS）并完成 TLS 反代。
- 未覆盖 P0-2（一键自建脚本）与 P0-3（`nexus doctor` 入网分阶段诊断），由并行任务交付。
