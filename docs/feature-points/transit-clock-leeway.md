# 转接凭证时钟容差：签发节点时钟偏快不误拒（R195）

来源：2026-12-16 真机实测。基线 `main@022c9e2`，分支 `fix/transit-clock-leeway`。未改线上协议（凭证格式不变，只改校验）。

## 现象与根因

- 发起方时钟比所有远端慢约 0.85 秒（实测 hermes-wb +847ms、tencent-vps +818ms、anchor +808ms、cubebox +898ms，均为相对发起方的偏移）。
- 转接凭证由转接节点签发，`issued_at` 是转接节点的时间；发起方 `SignedTransitCapability::verify`（`crates/nexus-core-proto/src/connectivity.rs`）此前零容差：`now < issued_at` 即 `NotYetValid`（「转接凭证尚未生效」）。
- 凭证回到发起方时 `issued_at` 仍在约 0.55 秒的未来，必然被拒，重试多少次都一样；换时钟不落后的节点发起则成功。不是策略传播延迟，等多久都不会自己好。

## 设计决定

| 问题 | 决定 | 理由 |
| --- | --- | --- |
| 容差放哪 | 校验侧 `verify`，不改签发 | 签发回退 `issued_at` 会让凭证记录的时间不真实，且旧版发起方仍零容差；校验侧一处修复覆盖所有签发方 |
| 容差多大 | 30 秒（`TRANSIT_CAPABILITY_CLOCK_LEEWAY_MS`） | 与 agent 凭据 `authz::CERT_NOT_BEFORE_SKEW_MS` 既有取值一致；覆盖实测 0.85 秒约 35 倍，足够 NTP 校准范围内的偏移；只占凭证最长有效期（15 分钟）的 1/30。60 秒没有实测依据，只会把提前接受窗口翻倍 |
| 过期侧是否对称 | 不对称：`not_after` 严格 | 凭证签发后立即校验、默认有效期 10 分钟，校验方时钟偏快几十秒不会让新凭证误判过期；给过期侧容差只会把可用窗口延长到签发方意图之外。与 agent 凭据 `not_before` 放宽、`not_after` 严格的既有做法一致 |
| 提前接受是否越权 | 否 | 凭证是转接节点响应本次请求、当场授权后签发的；容差内接受不等于在授权决定之前放行。签名、网络、最长有效期校验不变 |
| 空窗口 | `not_after <= issued_at` 判 `Expired` | 生效侧容差下，倒置窗口否则可能被接受；此前零容差时它恒被拒绝，保留该不变量 |
| 编号 | R195 | `main@022c9e2` 已登记到 R194（共 194 条）；开放 PR 标题/正文未见 R195 占用（2026-12-16 查）。合并时若撞号由主线统一调整 |

## 功能点

### R195 转接凭证时钟容差

| 编号 | Given | When | Then | 证据 |
| --- | --- | --- | --- | --- |
| FP-R195-01 | 签发方时钟快 850ms / 1s / 恰好 30s，凭证有效期 10 分钟 | 发起方以本机 `now` 校验 | 通过 | `nexus-core-proto` 单测 `transit_capability_tolerates_issuer_clock_ahead_within_leeway`（虚拟时间） |
| FP-R195-02 | `issued_at` 在未来 30s + 1ms | 同上 | `NotYetValid` 拒绝 | 同上单测 |
| FP-R195-03 | `not_after` 恰到 / 已过 30s（容差内） | 同上 | `Expired` 拒绝（过期侧无容差） | 同上单测 |
| FP-R195-04 | `not_after` 在未来 1ms | 同上 | 通过 | 同上单测 |
| FP-R195-05 | `not_after <= issued_at` 的空窗口，`issued_at` 在容差内 | 同上 | `Expired` 拒绝 | 同上单测 |
| FP-R195-06 | 真机网络，发起方时钟慢约 0.85 秒 | 本沙箱发起 `transit connect`（via tencent-vps / anchor / 自动选） | 成功，不再报「转接凭证尚未生效」 | `NOT_RUN`（待合并部署后真机验收） |

真机验收步骤（`NOT_RUN`）：升级发起方（本沙箱 htch-m33）daemon 到含本修复的版本后，依次运行 `transit connect hermes-wb --via tencent-vps`、`transit connect hermes-wb --via anchor`、`transit connect hermes-wb`（自动选），三者均应成功；修复前三者均被拒 `denied: 转接凭证尚未生效`（exit 105）。
