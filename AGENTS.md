# Nexus Next — Agent 协作与开发规约

> **只是要在一台机器上安装、运行 Nexus（不是开发本仓库）**：按 [docs/install-for-agents.md](docs/install-for-agents.md) 执行，下面的开发规约不适用。

本文件是仓库级 Agent 入口，适用于 Claude Code、Codex 以及其他能够读取仓库的编程 Agent。目标是**从真实 GitHub 状态续接开发、按需求编号交付、尽可能安全并行、基于证据验收**，而不是把某次会话里的待办当成永久事实。

## 1. 每次任务开始：先恢复当前事实

1. 在动手前获取最新 `main`、开放的 Issues/PR、分支与相关 CI 结论；报告当前基线 SHA。**不可因为本文件、旧对话、Issue 创建时的描述或历史 PR 文案而假定功能仍未实现。**
2. 按顺序查阅：
   - [FEATURES.md](FEATURES.md)：产品可观察行为、稳定 R 编号与权威的“已实现/待实现”状态。
   - [docs/requirements-matrix.md](docs/requirements-matrix.md)：R 编号与 Issue/PR、验收缺口的关联**快照**；若与 GitHub 当前事实不符，应校正，而非盲从。
   - [docs/roadmap.md](docs/roadmap.md) 与 `docs/feature-points/`：里程碑与 Given/When/Then 验收标准。
   - 相关 Issue、PR、代码、测试、`docs/ci-selective-policy.md`：确定真实开发范围与测试门禁。
3. 先核对当前是否已有相同实现、开放 PR 或可复用的测试，避免重复开发；特别注意**已合并代码与尚未合入的测试脚本可能分属不同 PR**。
4. 必须区别四种状态：**需求已定义**、**代码已实现**、**代码已合入**、**目标环境已验收**。不能由“PR 已关闭/已合并”“存在测试脚本”“CI 绿色”直接推断真机功能完整。
5. 有关联证据不足时如实写 `NOT_RUN` / `BLOCKED(real-device)` / `FAIL`，不要补造测试、指标、截图、运行时长和通过记录。

## 2. 需求是主键，Issue 是工作，PR 是交付

- 新需求：先确认是否已有 R 编号；没有时，先在 `FEATURES.md` 定义可观察行为和唯一的新 R 编号，并在 `docs/feature-points/` 给出可检验的验收条件；然后创建/关联 Issue。**不得仅因提了一个 Issue 就视为新增产品需求。**
- 已有需求：保持 R 编号稳定，不为重构、回归测试或修 bug 随意重复编号。Issue 可以跨多个需求，也可以将一个需求拆为多个实施 Issue，但必须明确映射。
- 每个实施 PR 应关联对应 R 编号与 Issue、说明改动范围、实际执行的测试及尚未覆盖的环境。禁止把“实现代码”和“用真实网络验证”混成同一个未加说明的完成状态。
- `FEATURES.md` 中每条 `- 状态：` 是实现状态的唯一权威来源；`docs/requirements-matrix.md` 是索引，不独立决定需求状态。代码/验收状态变化时，同步矩阵、相应 Issue、PR 及证据链接；如果只是补测试，保留原来的功能实现状态。
- 既有 `tools/check.py` 使用 `covers: Rxx` 做需求到测试的基础追溯。新增或修改相关测试时维护 `covers`，保证编号存在、覆盖有意义；`covers` 不是某个硬件环境通过的证明。
- 功能点级追溯：feature-point 文档中声明的 `Fxxx-n` / `FP-Rxxx-nn` 需要被测试的 `covers` 行覆盖（例如 `// covers: R279 F279-1, F279-2`）。历史 R 暂列在 `tools/check_trace_baseline.json`，新 R 不要加入基线；未覆盖的功能点会被 `python3 tools/check.py` 拦下，确需真机验收的写 `NOT_RUN` / `BLOCKED(real-device)` 并在验收表说明，而不是假造测试。
- `TODO` / `FIXME` / `HACK` 必须带 `Rxx` 或 `#issue` 号；无票据号的临时补丁注释由 `tools/check.py` 拦截。
- 未确定的扩展（如完整 DoH/DoQ、完整 IPv6 AAAA/FakeIPv6、跨设备策略分发）不得假定被现有 R 定义全部覆盖；必须先明确行为与边界，再新增需求。
- 涉及用户界面或交互的需求，先依 [Stitch 设计先行流程](docs/design/stitch-workflow.md) 更新受影响页面的工作稿并登记版本，之后才改实现。历史 19 屏是参考，不覆盖最新确认的需求；无交互变化的修复、内部重构及回归测试不必等设计稿。

## 3. 当前开发入口（只作导航，每次运行必须复核）

- [#62](https://github.com/medivhc/nexus-next/issues/62)：Product V1 跨平台管理 UI、服务/链路诊断（R119–R121 已由 [PR #65](https://github.com/medivhc/nexus-next/pull/65) 合入 `main`，后续验收与收尾仍以当前 Issue 状态为准）。
- [#47](https://github.com/medivhc/nexus-next/issues/47)：R107 固定地域/出口约束及 R108 实测自适应选路的运行时闭环、无真机安全 E2E。
- [#43](https://github.com/medivhc/nexus-next/issues/43)：Android 单 VPN 的最终真机/异网验收（[PR #46](https://github.com/medivhc/nexus-next/pull/46) 的 AOSP 双应用/切网回归已合入 `main`，**不要重复从零编写同用途探针**）。
- R122–R123（审批入网与官方兼容/自建发现服务）已由 [PR #67](https://github.com/medivhc/nexus-next/pull/67) 合入 `main@c150f07`（设计稿见 [PR #66](https://github.com/medivhc/nexus-next/pull/66)）；**官方生产托管发现服务尚未部署**，上线前不可宣称线上默认可用。
- 上述号码只是导航，**不强制所有任务都从某个 Issue 开始，也不能把本页的状态当成实时事实**。按用户明确指派的目标和当前优先级选择任务。

## 4. Lead Agent 与并行执行

默认采用 **一个 Lead Agent + 按需 2–4 个执行 Agent**，在有足够独立工作与执行资源时并行；任务过少时不必人为增加 Agent。每条线使用**独立 git worktree/分支/PR**，明确责任人、输入接口、可修改文件、退出条件和验证产物。

并行分工建议：

| 轨道 | 可先行工作 | 依赖与冲突约束 |
| --- | --- | --- |
| A — Android 验收（#43/#47） | 审核/复用 PR #46、独立 UID 探针、网络命名空间、抓包、DNS/TCP/UDP、故障注入 | 尽量不修改统一路由核心；发现生产缺陷另建修复 PR |
| B — R107 固定出口（#47） | 出口身份/地域/健康资源、统一策略约束、TCP/UDP 运行时接线 | **独占** `nexus-runtime` 的共享决策链设计与核心改动 |
| C — R108 测量（#47） | PathMonitor、样本质量、滞回单测、`tc netem` 测试夹具 | 可并行开发测量；**真实选路接线必须等 R107 硬约束接口稳定** |
| D — Web/审批（#50/#51） | R78 浏览器 WebSocket/VNC；R95–R99 审批状态机、协议/界面 | 网页远控与即时审批需进一步拆开独立分支；共享 `nexus-wire` 或 Web 基础代码时先协调 |

**并行不是并行合并。** Lead Agent 维护依赖图、接口契约和共享文件所有权，先评审/冻结跨模块接口，再让执行 Agent 以独立 PR 并行交付；集成按依赖顺序进行。禁止两个 Agent 同时直接推送同一分支，或同时修改同一处核心运行时/协议而无协调。

`FEATURES.md`、`docs/requirements-matrix.md`、`docs/roadmap.md` 的最终状态同步由 Lead Agent **串行**处理；执行 Agent 在 PR 中提供“应更新的 R 条目与证据”，避免竞争写入。若需更新共享文档，事先约定归属，不要在后续合并时覆盖他人结果。

## 5. 网络安全与运行时设计红线

- **先选合法出口，再选到该出口的路径**。R107 的 `region`、`fixed_exit`、`stable_egress` 属于硬约束；R108 只能在满足约束的候选集合中优化路径。出口身份 `exit_identity` 与路径 `path_id` 不得混淆。
- 在任何失败、冷启动、样本过期、UDP 不可用、切换或异常重连时，**不得因优化而跨出口/跨地域漂移或未经授权降级 Direct**。对 `Reject`、未知/冲突 UID、`.internal`、上游失败、DNS 失败必须保留 fail-closed 边界。
- Android 单 VPN/TUN、显式 HTTP/SOCKS5、TCP/UDP 应尽量共享一次可审计的策略决策；若因协议差异无法共享，必须有对等的安全断言。
- 性能改善必须通过真实目标、同条件对照、样本新鲜度和可复现故障注入证明；不能把 Ping 更低自动写成应用延迟更低，也不能声称任意 TCP 流可无损迁移。
- 不得把 redroid/AOSP 模拟器与 Linux netns 测试称为真机测试；功耗、蜂窝切换、Doze/OEM 后台与真实异网仍单独验收。

## 6. 开发、测试与合并门禁

1. 先写可失败的行为断言，再实现最小改动。优先复用仓库现有 Rust 模块、测试夹具和 E2E 脚本。
2. 运行与改动影响匹配的最小必要测试：至少检查 `python3 tools/check.py` 和 `python3 tools/check.py --self-test` 的适用性；相关 crate 定向测试、Clippy/平台构建/端到端按修改范围选择，并参考 `docs/ci-selective-policy.md`。不为节省时间跳过安全关键门禁，也不无谓地重复全量构建。
3. 测试报告需区分“实际运行”与“计划运行”，记录命令、基础提交、环境、日志或 CI URL、失败案例、负向验证、剩余风险。以 `PASS(sim)`、`PASS(redroid)`、`PASS(AOSP)`、`PASS(real-device)`、`FAIL`、`NOT_RUN`、`BLOCKED(real-device)` 明确环境。
4. 每个执行 Agent 交付独立 PR 与验收摘要；Lead Agent 做**独立交叉验收**、检查冲突与 CI，再按依赖决定合并。**未经用户明确授权，不主动合并功能 PR、跳过门禁或强推 main**；仓库文档类直接修改也仅在用户明确授权时进行。
5. 最终对用户报告：完成的 R 编号、Issue/PR/commit、哪些测试**确实**运行与结果、未通过/待验证项、下一步依赖。不得将“提了 Issue”“提了 PR”“合并了代码”表述为全部完成。

### 6.1 网络与跨平台改动的预检

- Web、WASM 共享依赖、vendored iroh/noq 或 Cargo 依赖树受影响时，提交前先跑 `bash tools/build-web.sh --check`；它只检查 WASM 目标，不能替代 CI 的真实浏览器打包与 E2E。环境缺依赖时标 `BLOCKED`，不能用原生编译结果代替。
- R127 的新请求恢复和**原连接、原流连续性**必须分列。公网验收按 [组网现场验收](docs/feature-points/relay-field-acceptance.md) 执行；原流续接、重拨或仅现有回环回归不能作为公网通过证据。
- 外部模型审查是只读补充，不是合并门禁替代品。按 PR 模板记录实际审查的 base/head SHA、模型、范围、发现与处置、对应回归证据；未执行写 `NOT_RUN`。只传经授权的最小差异；禁工具执行，不上传密钥、不贴原始日志。凭据通过仓库外的秘密存储加载，已暴露密钥由所有者轮换。

## 7. 续接 Agent 的推荐工作顺序

`获取最新 main 与开放 PR → 核对需求矩阵/功能点 → 查重与确定工作边界 → 识别依赖并行/串行拆分 → 独立 worktree 实施 → 定向测试及负向验证 → 独立验收 → 关联 PR/Issue 与测试证据 → Lead 串行同步 FEATURES/矩阵 → 汇报仍待验收项`

用户没有指定下一项时，优先处理**已经明确、可独立验收且不与其他在途 PR 重复**的任务；重大设计取舍需要报告决策依据，不能在不知现状时自动重构整个项目。

## 迭代时先跑最短验收

- 开发修订不必等上一提交的完整 CI 结束。保持证据绑定具体提交；新提交用 [快速验收工作流](.github/workflows/fast-acceptance.yml) 先验证改动路径：共享管理页 Chromium、真实本机管理 IPC、Android APK 或已接入的入网专项。
- 进入交付或请求合并前，对最终提交保留完整 Required CI 和目标环境验收。快速通过不等于可发版；无关基线失败单列，不阻止继续修本功能，也不标成通过。

## 8. 规则必须有自动检查（效能原则）

- 新的文字规范/流程规则，必须同时给出可执行的检查、测试、lint 或 CI job；找不到自动检查的规则不要写成硬性要求，改为评审提示或删除。
- 每次现场/真实 bug 修复至少沉淀一项可重复执行的守卫：回归测试、`tools/check.py` 规则（含 `--self-test` 负向用例）、clippy/clippy.toml 规则或带预算的基准检查。
- 已有规则的执行入口：
  - 分层依赖、纯逻辑层禁用 API、需求 `covers` 追溯、许可证：`python3 tools/check.py` 与 `--self-test`。
  - 影响范围与测试选择：`tools/ci_plan.py`（CI）与 `tools/verify_changed.py`（本地）。
  - 产物体积/性能预算：`tools/budget_check.py`、`docs/measurements/budgets.json`。
  - 格式、编译、clippy、L1–L3：`tools/ci.sh`、`.github/workflows/ci.yml`。
  - 并发/协议状态机试点规格：`specs/*.tla` 与 `tools/formal_check.sh`（见 `docs/formal-verification.md`）。
- 外部模型/AI 审查是只读补充，不是合并门禁替代品；优先把 token 花在实测、回归测试和形式验证上。
- 任务卡遵循 `.github/ISSUE_TEMPLATE/agent-task.md` / PR 模板：目标、可判定完成条件、证据、已知线索、真实限制；不写“具体怎么做”和“猜的原因”。
