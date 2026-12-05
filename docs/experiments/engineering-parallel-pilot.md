# 十项研发议题并行试验

## 当前采用的默认做法

按用户可验收的结果切任务；一个实现主责负责集成与交付，独立验证和研究并行。派工依赖执行权限和可达环境，不以模型品牌或订阅额度代替判断。短小交接先用精确链接；跨提交、跨执行环境才要求一张复现卡。定向快反馈和最终风险门禁分开，优先验相同产物。这个默认适用于当前 Nexus 试验，不是全局最优结论；根据同类任务对照证据调整。


这不是十道审批，也不是十个人同时修改手机审批。研究分别从三条互不等待的线启动；如果共享生产代码，只留一个写入主责。Nexus #109 是有实际交付与风险约束的样本，#120 是反馈和构建样本。它们不是同复杂度的 A/B。

| 项 | 可独立开的验证 | 证据、接受或停止标准 |
|---|---|---|
| 1 需求切片 | 选择两个相近真实用户路径，冻结验收终点；比较第一次拿到完整业务证据 | 更早拿到相同证据且无额外返工才扩大；单有按钮不是交付 |
| 2 模块边界 | 一次 UI-only 和一次授权-only；固定基线与 runner，检查共同改动、暖缓存时间及专项可独立性 | Android 依赖 CLI 是耦合线索。至少多次暖跑，只有确实减少跨界修改或等待才动边界 |
| 3 契约 | 用现有接口冻结「待审批、已签发、已送达、已加入」和拒绝边界；生产者、消费者共用样本 | 一份合法样本及一份错误状态样本；错误样本必须被识别，旧客户端须有兼容证据 |
| 4 Agent 匹配 | 同一公共或授权夹具，固定输入和检查，一次只换模型、上下文或工具之一 | 比首轮通过率、人工介入、耗时和原始额度。缺工具或权限标阻塞，不标模型弱；不发私有材料给未经授权的服务 |
| 5 并行与主责 | 一条有实际依赖图的任务；单主责写代码，证据与只读审查并行。另用相近任务与单主责基线对照 | 记录临界路径、等人、集成和返工。如果协调吃掉收益就降并行度；不以参与人数衡量 |
| 6 交接 | 让没看历史的接手者在同一 SHA 尝试复跑，记录结构卡 vs 普通叙述 | 量定位入口、首次有效复跑、补问次数、误读；没有同一权限或环境时不比较 |
| 7 环境与产物复用 | 同 SHA、toolchain、target、features、runner 下做冷跑和复用；先试现有缓存，不先换构建系统 | 量恢复、编译、打包和执行；还原比重编慢则停，无法验证产物来源不复用 |
| 8 独立质量证据 | 复核只接收目标、冻结差异和测试证据，独立判断用户路径是否满足；用可控负对照检验断言 | 记录验证过的遗漏、误报、独立复跑；Android 模拟器不能冒充真机，也不能靠 Agent 自报 |
| 9 风险分层 | 同一高风险改动分别看快路径与最终门禁发现了什么，确定适合前移的检查 | 错授权、撤销后可用、错误成功状态是硬阻断。先跑不等于可以跳过交付检查 |
| 10 指标 | 真实任务记录需求到交付、首个有用反馈、排队/验证、返工、人工介入和漏出缺陷 | #109 与 #120 不直接比较；缺数留空，不把一个 PR 的时间外推成团队收益 |

## 已开始的证据来源

- [#109 手机审批案例](mobile-enrollment-approval-case.md)：接口未重写；对模拟器脚本的独立复核与实际运行并行。复核候选问题和运行证实分栏。应用内批准专项才是当前手机案例，不用通知可见当入网。
- [#120 快速验收](https://github.com/medivhc/nexus-next/actions/runs/47466157255)：第二次 Chromium 49 秒、真实管理 IPC 586 秒、Android APK 206 秒，都是单作业执行时长。尚未做同提交在同类 runner 的冷/暖对照，不据此给缓存或 Agent 提速结论。
- [实例数据与计时规则](agent-delivery-pilot.json)、[试验协议](agent-delivery-v1.md)。历史计时不是完成的对照试验。当前看板是开工安排，不表示每项假设已被证实。

资料：[DORA 小批次](https://dora.dev/capabilities/working-in-small-batches/) · [DORA 松耦合](https://dora.dev/capabilities/loosely-coupled-teams/) · [Pact 契约思想](https://docs.pact.io/) · [多 Agent 规模与拓扑实验](https://arxiv.org/abs/2512.08296) · [sccache Rust 边界](https://github.com/mozilla/sccache/blob/main/docs/Rust.md) · [Agent 评估](https://www.anthropic.com/research/demystifying-evals-for-ai-agents)。这些限定怎样做实验，不提供本项目的结论。

## 第 6 项首轮：不继承聊天的交接复跑

两位独立执行者分别拿结构卡、自然语言说明；都只拿公开的同一个 job：[Android 历史验收](https://github.com/medivhc/nexus-next/actions/runs/47459970995/job/145482819464)。两份说明都给了 PR/job 和目标，不人为让一组缺漏关键链接。答题标准：最后实证、失败定位、可行动的下一步，不能把产品故障当成已证，也不能把宿主管理员批准冒充手机批准。

- **结构卡：** 查到手机在宿主管理员批准后已加入并与 admin 直连；定位到选择 `admin` 的 20 秒超时；建议在该处采集 UI 结构和 selector 值。
- **自然语言：** 同样正确，并单独标出了虚拟蜂窝故障，不混算成入网失败；建议同时看签发候选来源和对应 UI。
- 两组此次都没有来回问；没有记录统一起止计时，对比耗时记未知。**结论只到：给定精确 job 时，两种交接都够用；暂没有证据强制所有任务用结构卡。** 下一轮用更难的公开样本（跨提交、曾换 runner、需进入同一复现路径），预先记墙钟和首次有效结果。历史回放不改变真实审批任务：当前目标仍是手机应用内裁决，不把历史通知路径作为前置验收。

## 2026-12-05：试验服务于项目，不挡项目

项目层以[《多 Agent 项目交付方法 v1》](project-delivery-operating-method.md)为准。十项是可并行改进的方向，不是十道门，也不要求先做完十次 A/B 才采用成熟做法。手机审批是其中一个交付对象，不是项目方法的中心。

| Nexus 的工作 | 下一个可核对结果 | 依赖与边界 |
|---|---|---|
| [#109 手机审批](https://github.com/medivhc/nexus-next/pull/109) | Android 应用内批准后，别的测试节点收到签名名册并访问服务 | 与 [#120](https://github.com/medivhc/nexus-next/pull/120) 共用 R142 测试修复；[同一提交的安卓与桌面验收](https://github.com/medivhc/nexus-next/actions/runs/47470395126) 是两份证据 |
| [#111 手机多网络](https://github.com/medivhc/nexus-next/pull/111) | 在模拟器确认邀请打开预览，但不自动申请 | 不依赖手机审批通知；分开记录既有切网证明和新入口证明 |
| [#114 统一分流](https://github.com/medivhc/nexus-next/pull/114) | 同提交的真实独立出口验收成功 | 产品管理页通过不足以替代双进程验证；构建找不到固定版本的 Clash 成品是当前单独阻塞 |
| [#115–#119 设计落地](https://github.com/medivhc/nexus-next/pulls) | 分别拿到连接归因、访客分享、DNS/HTTP、拓扑和撤销的验收证据 | 不合并成一个巨大 PR，也不把浏览器通过当成实际网络行为通过 |
| [#120 快速反馈](https://github.com/medivhc/nexus-next/pull/120) | 保持专项检查可用，最终提交仍需完整门禁 | 共享验收有一个主责；下面记录了快反馈，但不宣称整体提速 |
| [#108 沙盒入网](https://github.com/medivhc/nexus-next/pull/108) | 暂停；仅在有明确获准的出站环境后恢复 | 不反复试被拒绝的连接，不占正常交付线 |

### 用一份固定提交量快反馈，而不是横比不同需求

[#120 的快速任务](https://github.com/medivhc/nexus-next/actions/runs/47467397776)与[标准 CI](https://github.com/medivhc/nexus-next/actions/runs/47467397728)绑定同一提交 `29d88a1d`。GitHub 的作业时刻显示：定向 Chromium 运行 47 秒，于 02:26:05 UTC 结束；标准 CI 的真实浏览器作业运行 228 秒，于 02:29:26 UTC 结束。此次快路径比标准浏览器作业早 201 秒给出绿灯。它们覆盖不同，所以只说明提前得到部分反馈，不是等价速度对比，也不是同工具链、同内容的冷暖缓存对照。标准 CI 的全量作业仍在运行时，不能记为已交付；快速 Android 在这次是 APK 检查，不是手机审批通过。

保留有决策价值的验证：冷/暖等到能固定产物和任务再做；交接格式等真实跨环境任务时再比较。已发现的共享验收重复维护问题先按主责修，不等待试验证明。

## Nexus CI 提速方案：先缩短有效反馈，再缩短完整门禁

样本取 2026-12-05 四个独立 PR 提交的首次成功标准 CI，加一轮同提交重跑。门禁耗时从工作流创建至 Required CI gate 结束，不是从代码修改或 PR 建立开始。仿真这列包括 Cargo 在这一阶段的编译、链接和执行，不能当纯测试时间。

| PR | 创建至门禁 | Full 作业 | L2 仿真步骤 | L3 真实场景步骤 |
|---|---:|---:|---:|---:|
| [#114](https://github.com/medivhc/nexus-next/actions/runs/47470940265) | 47:28 | 44:59 | 22:04 | 5:40 |
| [#109](https://github.com/medivhc/nexus-next/actions/runs/47473060501) | 47:13 | 46:28 | 23:41 | 5:54 |
| [#111](https://github.com/medivhc/nexus-next/actions/runs/47474636830) | 50:47 | 49:59 | 27:13 | 5:44 |
| [#117](https://github.com/medivhc/nexus-next/actions/runs/47469328981) | 51:46 | 42:12 | 20:42 | 5:39 |
| [#120 同提交第二次](https://github.com/medivhc/nexus-next/actions/runs/47467397728/attempts/2) | 90:21（含首轮失败） | 44:28（第二轮） | 22:04 | 5:40 |

五个 Full 作业中，L2 占约 49%–54%。首轮样本创建至 Full 开始在 31 秒到 9 分 25 秒之间（包含先决任务和调度，不能一律算 runner 排队），不是每轮都一样；浏览器、平台与兼容本来就并行，未拖住最后绿灯。#111 的 sccache 对象命中约 80% 但整轮仍慢；各样本不同提交，说明命中数不能代表墙钟收益，不说明缓存没用。#120 的快检查同提交从建 run 到浏览器/IPC/APK 分别 1:01、3:25、4:05，APK 不代表 Android 功能验收。首次全量升级后 SSH 15 秒超时，后续整个 Full 重跑；虚拟蜂窝是独立 Product 阻塞。

### 实施次序与停手标准

1. **先把 L2 切开计时，不先重构或买机器。** 在同一 SHA、runner 类型、工具链和功能配置下，用 [Cargo 编译计时](https://doc.rust-lang.org/stable/cargo/commands/cargo-test.html)配合现有测试目标：记录编译/链接、各测试目标执行时间、缓存恢复、启动夹具和失败点；保留现有门禁。标准记录以 SHA、作业和试次为键，分首次与复跑。
2. **开发反馈继续前移。** 复用 #120，变更影响决定浏览器、IPC、Android APK 或专项；不能判定则保守扩大检查。讨论中的低风险草稿可只取反馈，最终候选仍按原规则完成覆盖。只取消已被更新 SHA 取代的 PR 工作；最新候选的失败不能被快检绿灯盖掉。
3. **若执行是主耗时，试两片 L2。** 先跑影子工作流，按历次实测权重分测试；验证两片并集与原真实测试列表相同，失败的样本确实让聚合门禁失败；分片不得抢同一共享状态。若编译/链接占大头，优先同提交单次构建、把测试二进制与夹具发给分片，不能每片各冷编一遍。可先用原 Cargo 名单；再验证是否采用 [nextest 分片](https://nexte.st/docs/ci-features/partitioning/)与[测试产物归档](https://nexte.st/docs/ci-features/archiving/)。有 sudo、netns、端口或状态依赖的测试单独隔离，不盲拆 L3。
4. **把常失败的独立验收做成小门禁。** AOSP 启动后单列蜂窝预检，保存虚拟网卡、网络代理和前置状态的证据；失败时只阻断需要蜂窝的场景并保持该项红，普通功能仍分别收证。升级 SSH 保留迁移后的断言并收集节点、路由和 PTY 日志；拆成可独立诊断/复跑的任务，失败重跑只重跑该片，保留首轮失败。禁止用放宽超时、跳过或无条件重试来刷绿。
5. **再判断缓存投入。** 优先在同 SHA 复用已验证构建；跨 SHA 缓存按工具链、平台、特性和锁文件隔离。记录节省的编译/链接时间减去恢复、打包、传输成本。固定提交做冷暖对照，不从单个命中率外推。缓存不算已验收，不能跨目标复用证据。

第一轮工作目标（非承诺）：常见目标反馈 3–5 分钟，完整门禁中位数先从约 49 分钟压到 35 分钟以内，再看尾部和 runner 总分钟。用同一批提交对照，检查无漏测、权限与网络原有门槛不变、失败能定位到单片。并行只缩墙钟不一定省 runner；没达到净收益就保留原门禁，不扩大改动。

### 热 CI 5 分钟目标

热 CI 指依赖与工具链已预热、但本提交的变更源码仍需重新构建和执行对应验收。计时从 GitHub 的 PR 工作流创建至所有命中且有效的热门禁结果，包含排队、缓存恢复和产物下载；不把整个旧 Job 的绿灯复用为新提交通过。目标先用连续 10 个有代表性的热提交检验，至少 9 个在 5 分钟内；冷启动、全量门禁和独立 Android 场景分别记账。如果目标是全部原覆盖在每次提交后都在 5 分钟走完，当前串行 L3 真实场景已超过 5 分钟，仅靠构建缓存和拆 L2 做不到。

- **首选：现有 GitHub Actions + 一个保守的任务影响图。** 当前 main 的 [CI planner](https://github.com/medivhc/nexus-next/blob/main/tools/ci_plan.py) 主要按路径和手写名单决定大开关；大量普通 crate 和未识别目录仍进 Full。#120 的专项另做一遍路径判断。把一个确定的入口作为权威，按 [Cargo metadata 的依赖解析](https://doc.rust-lang.org/cargo/commands/cargo-metadata.html) 加反向闭包，区分测试的 target、feature、build/dev 依赖；手工补 Cargo 看不到的 npm、WASM、JNI/APK、配置/测试夹具和跨端运行时契约。变更文件包含 PR merge base 两侧的移动/删除旧路径；实际检查和证据绑定对应 checkout 的提交。影响不确定、未知目录、planner 修改、协议、权限、DNS/出口策略、迁移或锁文件变更不跳高风险检查。影子核对必须能发现反例：移动源文件、改间接依赖、改夹具、改共同入口。无命中必须有可审计理由，不能空跑出绿灯。
- **并行先拆独立链，而不是每组各编。** Node/browser、Rust 定向、Android APK/必要模拟器、Windows 等按实际影响并发；必要的 Rust 用例先沿现有 Cargo 名单切分。同一 runner 若 CPU/链接争用则不要加线程；多个 runner 可试 [nextest 的归档与恢复](https://nexte.st/docs/ci-features/archiving/)及[分片](https://nexte.st/docs/ci-features/partitioning/)。归档在同一受信工作流的匹配平台上消费，校验提交、工具链、目标、特性、夹具和校验和。首先验证归档压缩和传输的净收益，不能为了复用 40 秒的编译却下载几分钟的大文件。真实网路、特权和端口类用例不默认和其他测试共享状态。
- **缓存分两类。** 跨提交只缓存可再生成的依赖或编译对象，按平台、架构、工具链、锁文件和构建模式隔离；本次提交的 host CLI、relay、APK 或测试二进制作为可追溯产物优先复用。依赖缓存与本次结果两个概念。[GitHub 缓存](https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching) 有分支范围与 PR 合并引用限制；[sccache 的 Rust 边界](https://github.com/mozilla/sccache/blob/main/docs/Rust.md) 包括链接和增量编译限制。先量构建、链接与下载，不按命中率拍板。只在排队或缓存恢复持续吞掉预算后再比较受信暖 runner；隔离不可信 PR 和发布凭据。大规模替换为 Bazel 或远端构建留到现路径无法达标且迁移收益有证据时，现阶段不采用。
- **5 分钟预算（待测）：** 排队、检出和计划 45 秒；命中链的构建/链接与缓存恢复 100 秒；并行中的最慢专项 130 秒；汇总 15 秒；预留 10 秒。真实 Android 启动、跨平台实际运行、冷 build 超预算时如实标记，不能用 APK 代替。对仍需要全量的风险档位，在同提交完整门禁通过前不可合并；现有门禁不改，后续只在影子对账证据够了再讨论提速推广。

### 先减测试成本，再分片

固定 main `f7b9f8f6` 的静态盘点：[CI 脚本](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/tools/ci.sh) 中 L2 仿真列 34 个测试目标，启用虚拟网卡用例时 L3 列 35 个，34 个同名。**这是审计入口，不是 34 个重复测试。** 同一 `scenario!` 可能在不同后端验证，也可能只支持一侧。之前的 21–27 分钟仍混有编译、链接、夹具和测试；不要先假设删除用例能省这么多。

| 对象 | 核实到的情况 | 调整建议 |
|---|---|---|
| 静态结构、需求追溯、许可证及自检 | 标准 CI 的 sanity 与 [Product Linux](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/.github/workflows/product-v1.yml) 中 [sanity 子命令](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/tools/product_v1_acceptance.py) 都跑 `tools/check.py` 和 `--self-test` | 第一项合并候选。同提交、同 checkout、同输入工作流间引用一份可信结果；独立 Product 手动运行仍有检查；失败或结果缺失不得判绿。绝对耗时先量，不能把它当主要瓶颈。 |
| DNS、HTTP、路由的跨层测试 | [CLI DNS](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/crates/nexus-cli/tests/n3_dns_diag.rs) 验命令、解释和日志；[运行时 DNS](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/crates/nexus-testkit/tests/n3_dns_runtime.rs) 验 A 包与 DNS 行为；[HTTP 规则单测](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/crates/nexus-net-core/tests/n6_http_rewrite.rs) 可便宜覆盖匹配分支；[HTTP CLI 场景](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/crates/nexus-cli/tests/n6_http_rewrite.rs) 验整条传输和实际响应 | 在纯逻辑层做边界表，在真路上留代表用例及关键反例。只有确认某一具体断言在更便宜的层能发现同一个故障、真入口独有断言还在，才移走重负担；不按 R 编号或文件名批删。 |
| AOSP 等待 | [蜂窝夹具](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/tools/android_proxy_e2e.py) 已轮询真实默认网，且可能等待 180 秒、循环尝试重注册。手机审批通过后仍发生蜂窝失败。 | 早探环境，把蜂窝切换和已经能独立验的手机功能分开取证；看到明确无法满足的前置状态才提早退出，仍报未通过。普通启动固定等缓冲可改事件等待；带宽/p99 等有意义的采样窗不能拿首个包代替。 |
| 中继和多路径 | [完整 CI](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/tools/ci.sh) 跑无延迟和 20ms 脚本，[Linux Product](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/tools/product_v1_acceptance.py) 也跑 20ms 的 failover/redundancy/relay 子集。前者用 debug 成品且还含 bulk，后者用 release 成品并要求环境可用。 | 同一脚本参数有实质交集，但不是可直接删除的完全重复。先记录哪些 debug/release 差异会导致不同结论；如能在需要的构建上共用该子集实证，只复用同一部分。关停与黑洞、原连接/原流是否保持、无直连泄漏是不同风险，不合并成只测“还能连”。 |
| 升级、权限、身份、配置迁移 | [升级](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/crates/nexus-cli/tests/upgrade.rs) 与[重启](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/crates/nexus-cli/tests/session_restart.rs) 的模拟执行被明确标为不足；真实用例会实际换二进制、启停常驻进程。 | 保留真实成功和回滚，权限撤销、隔离、旧身份不变保留负例；只复用不可变工具和建网素材，实例、密钥、端口、TUN、名字空间和可变数据必须独立。 |

执行顺序：先为当前同一 SHA 保存测试清单（需求、断言、后端、需特权/共享资源）与每个测试目标的构建/运行时间。找耗时最高一批，先合并完全相同的静态检查、去除可证明的重复搭建和等待，再把具体等价断言下沉。每项改动用临时受控错误验证新测试仍会失败：例如把应拒绝结果改成接受，或把默认出口选错；不删除独有证据。最后按剩余用例的实测耗时和资源约束分片，同一 AVD、固定端口、独占网络环境不并发抢占；比较单 runner 并发与跨 runner 分片的墙钟、总 runner 分钟和失败率。原门禁继续跑，直到无漏验、失败仍被拦住且 5 分钟热路径实证成立。测试数下降不是成效，端到端耗时和同等故障检出才是。

参考：[Google Testing：哪些行为留给端到端测试](https://testing.googleblog.com/2015/04/just-say-no-to-more-end-to-end-tests.html)；[Nextest 测试组和并发限制](https://nexte.st/docs/configuration/test-groups/)。

#### 第一处可证伪的减量候选

固定原源码的 34 个 CLI L2 目标，从 `scenario!` 声明静态提取 166 个场景，32 个指定 `sim: (pending ...)`。其中 `fullnode`、`drive_mount`、`session_restart`、`upgrade`、`open` 合计 21 个场景全部是仿真 pending，未发现同目标的普通 Rust 测试。[测试宏](https://github.com/medivhc/nexus-next/blob/f7b9f8f6040a2930b1c66570375372e5353e9aba/crates/nexus-testkit/src/lib.rs#L1890)为这些声明生成 `#[ignore]` 的空 `sim()`，真实测试仍生成。目前原 L2 即便执行零仿真，Cargo 仍将它们纳入构建列表。可以考虑不让这五个目标进入**只跑仿真**的路径，保留真实环境验收并加防漏保护：后来新增可运行的仿真用例时必须回到 L2。这是静态筛查，不是已验证的分钟数；完整管线稍后仍编译 L3，所以不能把所有链接开销都算成完整 CI 节省。原始逐目标实测：[影子工作流](https://github.com/medivhc/nexus-next/actions/runs/47483621976)。
