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
  - `nexus-cli`：`r278_request_output_official_hosted_notice`（申请端文本/JSON 的托管说明与 `official_hosted` 真值；关闭时不出现托管说明、字段为 `false`）；回归用例 `official_hosted_invite_and_discovery_status_notice`（邀请端文本/JSON 的托管说明与 `official_hosted` 真值）。
  - `nexus-testkit` 仿真：`sim_r278_persisted_and_self_hosted_take_precedence_over_official_default`（已持久化自建地址优先于托管默认；未部署节点邀请不带地址）；R275 回归仿真 `sim_official_hosted_discovery_default_opt_out_and_explicit_override` 覆盖显式 `--discovery` 优先、`--no-discovery` 关闭、托管不可达错误提示。
- 出站脚本：`python3 tools/no_discovery_egress_check.py --bin <debug/nexus>`。
- 真实二进制 E2E（VM `vm-6b5e4a7f4e`，`/data/workspace/target/debug/nexus`，临时 HOME/data-dir，`--relay disabled --rendezvous disabled`）：
  - 启用托管默认（`NEXUS_OFFICIAL_DISCOVERY_URL=http://127.0.0.1:<哨兵>`）：`init`/`join`/`enroll invite` 文本含信任边界说明，`--json` `official_hosted=true`；
  - `--no-discovery`：邀请不带托管地址、`official_hosted=false`，哨兵零请求；
  - 显式 `--discovery` / 已持久化地址：邀请走自建地址，`official_hosted=false`；
  - 未部署（不设环境变量）：旧行为不变，哨兵零请求。

## 实测结果

分支 `feat/r278-privacy-verification`，父提交为 R275 `d980b9e`，基线 main `88e1117`。下列命令在 VM `vm-6b5e4a7f4e`（源码 `/data/workspace`）上实跑，汇总日志 `/data/workspace/logs/r278_gate.log`；出站脚本另留有独立日志 `/data/workspace/logs/r278_egress.log`。

| 命令 | 结果 |
| --- | --- |
| `cargo check --workspace --all-targets` | EXIT=0（无 error，仅既有的 workspace manifest 告警） |
| `cargo test -p nexus-core-proto` | 78 / 3 / 2 / 4 / 8 / 7 passed，0 failed，EXIT=0 |
| `cargo test -p nexus-cli --test enrollment official_hosted` | 2 passed（`r278_request_output_official_hosted_notice`、`official_hosted_invite_and_discovery_status_notice`），6 filtered，EXIT=0 |
| `cargo test -p nexus-testkit --test enrollment_runtime sim_r278` | 1 passed（`sim_r278_persisted_and_self_hosted_take_precedence_over_official_default`），3 filtered，EXIT=0 |
| `cargo test -p nexus-testkit --test enrollment_runtime sim_official` | 1 passed（R275 回归 `sim_official_hosted_discovery_default_opt_out_and_explicit_override`），3 filtered，EXIT=0 |
| `cargo build -p nexus-cli --bin nexus` | EXIT=0，产物 `/data/workspace/target/debug/nexus`（ELF 校验正常，`nexus 0.6.12`） |
| `python3 tools/check.py --no-license` | 检查通过：需求追溯 227/227 条已实现并有测试，EXIT=0 |
| `python3 tools/check.py --no-license --self-test` | 自检通过：9 类故意制造的违规都被拦住，EXIT=0 |
| `python3 tools/no_discovery_egress_check.py --bin /data/workspace/target/debug/nexus` | 四条路径全部 PASS，EXIT=0（明细见下） |

出站三路径 + netns 明细（回环哨兵，临时 HOME/data-dir）：

1. **对照路径**：哨兵收到 1 个请求，默认路径确实联系托管端点；邀请 `discovery_url` 为哨兵地址、`official_hosted=true`。
2. **`--no-discovery`**：`init`/`invite` 全程哨兵 0 请求，邀请不带托管地址、`official_hosted=false`。
3. **官方托管未部署**（不设环境变量）：哨兵 0 请求，行为与旧版一致。
4. **netns 离线隔离**（`unshare -n`，VM 内为 root、存在 `unshare`）：隔离命名空间内哨兵 0 请求，邀请因端点不可达而失败（未带托管地址），判定 PASS。

> netns 备注：VM 内未安装 `ip`/`ifconfig`，隔离命名空间内回环接口无法显式 up；但新 netns 默认隔离，哨兵不可达，验收仅依赖「隔离后零请求」这一判定，不依赖回环可用。

## 诚实边界

- **真实网卡抓包 NOT_RUN**：boxd VM 内无 `tcpdump`/`strace`；本次 netns 隔离已跑通（PASS），但整体验收仍是「回环哨兵请求计数 + netns 隔离」级别，不是对全部出站流量的包级审计。
- CLI 侧经 `DiscoveryStatus` 推断托管默认是否可用；`--no-discovery` 是 daemon 启动参数，CLI 不读取 daemon 内存中的运行时标志（wire 未透出该状态）。
- 官方生产托管实例与域名尚未提供：本需求不包含生产部署；部署方需设置 `NEXUS_OFFICIAL_DISCOVERY_URL`（HTTPS）并完成 TLS 反代。
- 未覆盖 P0-2（一键自建脚本）与 P0-3（`nexus doctor` 入网分阶段诊断），由并行任务交付。
