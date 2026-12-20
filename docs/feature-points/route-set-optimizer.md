# R255 规则集等价优化器（P1 预览 + P2 应用）

状态：已实现（纯逻辑 + CLI 预览/应用；未改 wire 协议、未改规则执行与 fail-closed；`nexus-net-core` 单测 `PASS`，`cargo check -p nexus-cli` `PASS`，`--apply`/`--rollback` 端到端实测 `PASS`；真机/公网落地 `NOT_RUN`。见方案 `route-optimizer-proposal.md`）。

## 背景

`nexus route audit` 能发现重复/遮蔽/过宽规则，但只报告不修复；规则表随使用积累死规则与可合并规则，越用越乱。本需求在纯逻辑层新增**语义等价**优化器，给出可执行的优化建议与等价性证据。

## 行为（P1 预览）

- `nexus route optimize`：读取当前规则表与默认出站，输出：
  - 规则数变化（如 `8 → 5 条，可精简 3 条`）
  - 逐条变更（`normalize` / `remove-shadowed` / `merge-cidr`）
  - 等价性判定（通过/未通过）
  - `--json` 输出结构化字段（`original_count`/`optimized_count`/`saved`/`equivalent`/`changes`/`optimized`）
- 默认只读预览，不改动规则表。
- `nexus route optimize --apply`：仅当等价性通过时，复用现有 `CtlRequest::RouteImport{rules, replace:true}` **原子替换整表并自动保存 LKG**（无需新增 wire 请求）；输出成功信息并提示 `nexus route rollback` 可回滚。等价性未通过时拒绝应用、规则表不变。

## 优化操作（保守）

| 操作 | 说明 | 安全性 |
| :--- | :--- | :--- |
| O1 规范化 | 域名小写/去尾点、CIDR 掩码归一 | 绝对安全 |
| O2 删死规则 | 删除被前序**同出口**规则完全遮蔽的规则 | 安全（第一条匹配语义下，出口不变） |
| O3 合并 CIDR | 相邻同前缀、同出口、可上合并为超网的两条 | 条件安全（严格判定相邻半区） |
| O4 重排 | — | 不做（第一条匹配语义下通常改变行为） |

## 等价性

- `equivalent(before, after, default)`：对构造的样本目标集（每条规则的 matcher 代表值 + 边界值 + 默认目标），用 `decide_with_default` 比较出口语义（`outbound_of`）。
- 结构化保证：O2 只删被同出口前序规则遮蔽的规则，O3 只在严格相邻时合并——变换本身保持出口不变，样本验证是防御性复核。
- 不等价时 `equivalent=false`，调用方应放弃优化（CLI 明确提示"已放弃优化，不要应用"）。

## Given / When / Then

- Given 规则表含被前序同出口规则遮蔽的规则：When `route optimize`，Then 输出 `remove-shadowed` 变更、`equivalent=true`。
- Given 被遮蔽规则出口不同：Then 不删除（出口不同会改变行为），`equivalent=true`。
- Given 两条相邻同出口 CIDR（如 10.0.0.0/24 + 10.0.1.0/24）：Then 输出 `merge-cidr` 为 10.0.0.0/23。
- Given 干净规则表：Then 输出"无需优化"，`changes` 为空。
- Given 拓扑/规则无变化：Then 命令只读，不产生任何 CtlRequest 写操作。

## 边界与不变量

- 纯逻辑层 `nexus_net_core::route_optimizer` 不读时间、不碰网络与文件、不用异步运行时（符合 `AGENTS.md` 分层）。
- 不改 `Matcher`/`AuditKind` 变体顺序（postcard 兼容）。
- 不触碰 Reject/R107 固定出口/`.internal` 硬约束（优化只在规则表内做等价变换）。
- O4 重排不做（`第一条匹配` 语义下不安全）。
- 应用走现有 `RouteImport{replace:true}` 事务（原子替换 + LKG），不自建写入路径；等价性在 CLI 侧保证（optimizer 已验证）。
- 不等价时拒绝应用，避免部分写入；`--apply` 失败时提示检查 `route ls` 确认状态。

## 覆盖

- `covers: R255`：`crates/nexus-net-core/src/route_optimizer.rs` 的 7 项单测（noop / 删遮蔽 / 保不同出口 / 合并相邻 CIDR / 不合并非相邻 / 规范化 / 不等价防御检测）。
