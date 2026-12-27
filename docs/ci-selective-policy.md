# Nexus Next CI 影响分析与分层门禁

## 目的与基线

2026-11-23 PR #9，workflow run 45178939398（ubuntu-24.04）：

| Full CI 内步骤 | 时间（秒） |
| --- | ---: |
| L0 结构检查 + 自检 | 11.1 |
| Clippy all-targets | 350.2 |
| cargo test --no-run | 1266.3 |
| L1 两组单测 | 233.5 |
| L2 仿真 | 79.7 |
| L3 本机中继 | 264.1 |
| L3 真实场景 | 203.2 |
| L3 手册、兼容自检、满载与多路径 | 125.0 |

Clippy + compile-only 共 1616.5 秒，占脚本步骤总耗时 2533.1 秒的 63.8%。Full CI Job 墙钟约 44 分 39 秒；历史基线为 28–46 分钟。编译缓存 Rust 命中率仅 0.19%，不能据此断言 sccache 在暖缓存下无效，要观察多个后续提交。

## 执行策略

工作流 .github/workflows/ci.yml 保留五类原有检查，并新增 Test impact plan 和 **Required CI gate**。每次 workflow 都运行 L0 sanity 和 gate；其余任务由 tools/ci_plan.py 按 PR 改动路径保守决定：

| 修改范围 | Smoke | Full L0–L3 | 真实跨版本 | 浏览器 |
| --- | --- | --- | --- | --- |
| 仅文档（Markdown、docs/ 下常见文档与图片；`docs/manual.md` 除外） | – | – | – | – |
| `docs/manual.md`（L3 用户手册照着执行） | ✓ | 仅 `l3-infra` | – | – |
| Web UI、web E2E、nexus-web | ✓ | – | – | ✓ |
| nexus-web-core（L2/L3 的浏览器场景直接跑它） | ✓ | 全部分片（依赖闭包到核心） | ✓ | ✓ |
| nexus-web-ssh（share_ssh 场景 + 网页 SSH） | ✓ | 全部分片（开发依赖到核心） | ✓ | ✓ |
| nexus-drive-core（驱动模拟与真实 Drive 场景） | ✓ | 全部分片（依赖闭包到核心） | ✓ | ✓ |
| nexus-proxy-core、nexus-proxy、nexus-dataplane、nexus-mesh、nexus-mesh-core、nexus-mobile-core（独立库，不进 nexus 二进制） | ✓ | 仅 `l1-core` | – | – |
| nexus-sys-real、nexus-sys、nexus-fabric-sim、nexus-testkit、nexus-sys-sim（核心/测试基座） | ✓ | 全部分片 | 按原规则 | 按原规则 |
| `nexus-web`（纯浏览器） | ✓ | – | – | ✓ |
| `nexus-android`（native Full L0；无独立 test shard） | ✓ | L0 | – | – |
| `android-forest/`（未证明独立门禁） | ✓ | ✓ | ✓ | ✓ |
| 所有工作流（包括新增或独立工作流） | ✓ | ✓ | ✓ | ✓ |
| nexus-core-proto、nexus-wire、nexus-term-proto、nexus-net-core、nexus-runtime、nexus-fabric、nexus-fabric-iroh、nexus-cli | ✓ | 全部分片 | 按原规则 | 按原规则 |
| 新 crate、tools/ 下未知脚本（fail closed，未登记默认全跑） | ✓ | ✓ | ✓ | ✓ |
| Wire、协议、CLI、Runtime、Fabric 与核心网络 | ✓ | ✓ | ✓ | ✓ |
| Cargo.lock / vendor / CI 配置与计划 | ✓ | ✓ | ✓ | ✓ |
| 新目录、未知类型 | ✓ | ✓ | ✓ | ✓ |
| push 到 main、每日 schedule、workflow_dispatch | ✓ | ✓ | ✓ | ✓ |

PR 的 Full CI 仍执行 Clippy、L1、L2、L3，但跳过独立的 cargo test --no-run：实际执行的测试会自行编译；未执行的 test targets 的编译覆盖由 **main / nightly / manual** 的完整运行保留。L0 检查在 PR 中由强制 sanity Job 完成，避免重复。**这不是删除测试能力**，而是改变运行时机。

兼容性 Job 只有找到相同 wire major 的已发布 tag 时才能执行真正的新旧版本混跑；如果找不到，原 Job 会 success + notice（这是原有行为，不能视为验证了实际兼容）。发布前要人工检查 tag 发现结果，不能仅检查绿色状态。

## 门禁与风险

- tools/ci_plan.py 若无法计算 merge-base diff，计划 Job 失败；未知改动默认跑全部。禁用 Git rename detection，以同时保留删除源路径和新增目标路径；移动代码到 docs 不得隐去源代码变更。传递反向依赖（含 dev/build）不仅提升 test shards，也提升 smoke/full/compat/web/platform 通道。
- tools/ci_gate.py 验证每个应执行的 Job 为 success；不应执行的 Job 必须明确 skipped；任何失败、取消、未按计划执行、非法布尔输出、非法/重复/未知分片名均失败；`needs` 的键集合必须恰好是 plan/sanity/smoke/ci-lint/ci-build/ci-test/compat/web/platforms，多一个少一个都失败。`groups=[]` 时 `ci-test` 必须 skipped；`full=false` 时不得选择任何分片。非 PR 门禁独立要求全部通道与全部分片，不信任空矩阵或部分矩阵。
- **Full CI 分片**：`full=true` 时 `ci-lint` 与 `ci-test` 立即并行执行；`ci-test` 的 matrix 由 `tools/ci_impact.py` 根据改动 crate 的传递反向依赖闭包选择 `groups`，再用 `fromJSON(needs.plan.outputs.matrix_groups)` 展开，只创建需要的 `l1-core`/`l2-sim-a`/`l2-sim-b`/`l3-core-a`/`l3-core-b`/`l3-core-c`/`l3-real-a`/`l3-real-b`/`l3-infra` shard。独立库 crate（如 `nexus-proxy*`、`nexus-dataplane`、`nexus-mesh*`、`nexus-mobile-core`）只跑 `l1-core`，不再触发全部 L2/L3；核心二进制路径、未知 crate、根配置、CI 配置继续 fail-closed 全分片。每个 shard 直接编译并执行自己拥有的 `tools/ci.sh` 步骤，不再等待一个集中的编译 job。`ci-lint` 跑 L0 与全量 clippy；`ci-build` 只在 main/nightly/manual 运行，保留原有的 compile-only 覆盖并保存供后续运行的 target cache，PR 模式下明确跳过（original PR 行为）。步骤到分片的唯一映射在 `tools/ci_shards.py`，新增步骤未登记时 sanity/脚本都会失败，不静默漏测。`sched_bench`、`multipath` 等全局资源步骤固定在独占的 `l3-infra` 分片；`l3-real-a`/`l3-real-b` 在运行各自场景前按精确 cargo test 命令预编译并 `setcap`，避免测试阶段重建二进制丢掉 CAP_NET_ADMIN。
- **必须在 GitHub 的 main 分支保护 / ruleset 中将 Required CI gate 设为必需检查**，建议同时保留 Fast sanity (no compilation)。不要只依赖按需执行的 Full CI (tools/ci.sh)：被条件跳过的 Job 不能替代 Gate 对覆盖范围的校验。
- 合并规则更新前，不应以“跳过的 Full CI 是绿色”作为放行理由。本门禁与选路脚本由 PR 内容控制，旨在防止工程误配，不是针对恶意 PR 的可信隔离或不可篡改验收。
- concurrency.cancel-in-progress 只在 pull_request 事件时取消同一 ref 的旧 run；push 到 main 与 nightly schedule 不互相取消。gate 用 `if: ${{ !cancelled() }}`，被取代的 run 不再跑 gate 变红。
- 仅根目录文档与 docs/ 下的 `.md` 算文档跳过；crate 内的 `.md` 不跳过（可能被 `include_str!` 内嵌或另有他用）。
- nexus-web 的 Clippy 覆盖在 smoke Job 里（`cargo clippy -p nexus-web`）：planner 把 nexus-web 的 PR 只派给 smoke+web，`ci-lint` 的 `clippy --all-targets` 在 PR 模式下跑不到它。

## 本地改动→验收计划器（tools/verify_changed.py）

路径分类与风险通道抽在 `tools/change_plan.py`，由 `tools/ci_plan.py` 与 `tools/verify_changed.py` 共用；`ci_plan.py` 保留原有命令行与导入名（`Plan`、`classify`、`changed_files`），CI 行为不变。

`tools/verify_changed.py` 把本地改动映射为定向验收步骤，默认 dry-run：

    python3 tools/verify_changed.py --base origin/main           # 打印计划
    python3 tools/verify_changed.py --base origin/main --json    # JSON 计划
    python3 tools/verify_changed.py --base origin/main --run     # 执行并落盘证据
    python3 tools/verify_changed.py --paths-json '["crates/nexus-wire/src/lib.rs"]'

- **改动路径**：`--base` 取 `<base>` 到工作区的 `git diff`（含分支已提交与工作区未提交修改）再加未跟踪文件；`--paths-json` 直接回放路径，便于测试。
- **受影响 crate**：直接改动的 crate 加上按 `crates/*/Cargo.toml` 依赖（含 `dev-dependencies` 与 `target.*` 表）计算的反向闭包。未知目录、根配置、CI、vendor、tools 脚本、未知 crate 目录 fail closed，视为整个 workspace 受影响。
- **Rust 步骤**：L0 `python3 tools/check.py` 与 `python3 tools/check.py --self-test`；受影响 crate 的 `cargo clippy [--workspace | -p ...] --all-targets -- -D warnings`；受影响 crate 的定向 `cargo test --locked --quiet -p <crate>`。`nexus-cli` 只改 `tests/<target>.rs` 时只跑对应 `--test <target>`，改 `src/` 时跑 `--lib --bins` 加同名的真实测试 target 与显式映射（`management.rs` → `management`、`management_settings`，`ui_server.rs` 同），上游波及但未直接改 cli 时只跑 `--lib --bins`；`nexus-android` 用 `--lib`；`nexus-web-ssh` 额外跑 `nexus-cli --test share_ssh`；`nexus-wire` 的 `--test compat` 由协议步骤单独负责，不重复运行。
- **Web / Android / 协议附加检查**：Web 通道跑 `node --test web/*.test.mjs`（按仓库实际文件枚举）；WASM 相关 crate、根依赖或 `tools/build-web.sh` 改动再加 `bash tools/build-web.sh --check`；`apps/nexus-management` 改动加 `npm --prefix apps/nexus-management test`。Android 路径加 `cargo test --locked --quiet -p nexus-android --lib`；协议通道加 `cargo test --locked --quiet -p nexus-wire --test compat`。浏览器 E2E、Android APK/模拟器（`tools/fast_android_ci.sh`）、`tools/compat_check.py`、`tools/platform_check.py`、`tools/manual_check.py` 需要已构建二进制或专用环境，列为“附加建议”，不自动执行。
- **证据**：`--run` 顺序执行全部步骤（失败也继续跑完以保留完整证据），写入 `target/verify/<sha>.json`（每步 `command`/`exit_code`/`duration_s`，以及 `sha`、改动路径、风险通道、`env` 环境标签）与 `target/verify/<sha>.log`（完整输出）；任一步骤非零退出时本命令返回非零。
- **定位**：本地计划器只做定向预检，不替代 Required CI gate 与目标环境验收；需要全量 L0–L3 时仍跑 `bash tools/ci.sh`。

单测：

    python3 -m unittest discover -s tools -p 'test_verify_changed.py' -v

## 本地验证与复核

无需 Rust 的 policy 单测：

    python3 -m unittest discover -s tools -p 'test_ci_plan.py' -v

不访问 GitHub 的策略回放：

    python3 tools/ci_plan.py --event pull_request --paths-json '["web/index.html"]'
    python3 tools/ci_plan.py --event pull_request --paths-json '["crates/nexus-wire/src/lib.rs"]'

完整验证：bash tools/ci.sh（默认模式没有任何跳过）。PR 模式：NEXUS_CI_PR_MODE=1 bash tools/ci.sh（只能与独立 sanity + gate 组合用于 CI）。

## 观测与后续收敛

每次记录 plan 输出、各 Job 排队/执行时间、PR 反馈时间、CI 失败类别，以及 Full CI 的每个阶段耗时。`tools/ci.sh` 会把每个步骤的 `{name, seconds, status, command}` 追加到 `target/ci/timings-<group>.jsonl`，由 workflow 作为 artifact 上传（失败时也上传分片日志）。至少对 5–10 次包含 Rust 改动的 PR 比较暖/冷缓存，并针对一次相同输入（非并行）做 PR 模式与完整模式对照。目标是普通文档/Web PR 不再等 44 分钟；网络/协议变更仍保留高风险测试。**在没有数据证明覆盖和耗时收益前，不应继续删除 L2/L3、兼容性、多路径与浏览器回归。**

### Full CI 构建与缓存说明

- CI 设置 `CARGO_PROFILE_DEV_DEBUG=0`（只应用于 CI job，不改本地 `Cargo.toml` 的 dev profile，保留 debug assertions），减少 test binary 的链接和缓存传输开销。
- `ci-build`（仅 main/nightly/manual）保留 compile-only 覆盖并保存精确 target cache，按 `git rev-parse HEAD`（PR 为合并提交）、Rust/Cargo 版本、OS/架构、CI profile 和 `Cargo.lock` 标识。同次或重跑可恢复精确缓存，不使用 target 前缀回退或修改 mtime；跨提交主要依赖 sccache。`Swatinem/rust-cache` 仅负责 cargo registry/git。各 shard 直接执行 Cargo 检查和构建，关键 L3 路径不允许因缺少辅助二进制、权限、网络实验前置条件而静默跳过。
- 默认本地入口 `bash tools/ci.sh`（`NEXUS_CI_GROUP=all`）仍按原顺序运行全部步骤，不依赖 GitHub Actions 的权重；如果分片执行有问题，可直接回退 workflow 到单 `ci` job 调用同一脚本，测试覆盖不变。
- 当前不降低 `opt-level`、不关闭 debug assertions，避免行为变化和时序测试失真；后续优化必须单独以实测前后耗时和测试覆盖证据评估。

## 机器红线预算（2026-12-23 增补）

- `docs/measurements/budgets.json` 是产物体积与性能基线的版本化配置；`tools/budget_check.py --config-only` 和 `--self-test` 在 sanity 中运行，不需要编译产物。
- 有构建产物时运行 `python3 tools/budget_check.py --json`：超预算 FAIL；产物未构建 NOT_RUN；`required: true` 缺失 FAIL；benchmark 有实测但无基线/无实测分别 NOT_CONFIGURED / NOT_RUN。
- 新增基线用 `python3 tools/budget_check.py --record-artifact <id> <path>` 在当前环境记录，并在 PR 中写明产物路径与平台；性能基准通过 `--measurements-json` 传入同一环境采集的数据比较。


## 夜间全量与 main 增量（默认关闭）

- 每天中国时间 03:17（UTC cron `17 19 * * *`）触发 Core CI 和 Product V1；GitHub 调度在默认分支执行，可能延迟。schedule/manual 均为全量，Core 包含九个 test shard、compile-only、lint、smoke、兼容、浏览器及 Windows；Product 包含 Linux 网络、Android AOSP 全部十个可选场景（加三个固定场景）及双平台桌面。PR 仍按风险选路；Product V1 每个 PR 都有明确 Required Product V1 gate，未选择的 job 必须 skipped。共享/未知原生 compat 风险保守选择全套 Product 场景；Product gate 独立复算计划，并要求 Android job 的实际执行回执恰好包含三个固定场景和全部选中场景，缺失、重复、额外或失败都拒绝。
- main push 的增量模式仅在仓库变量 `NEXUS_MAIN_IMPACT_ENABLED=true` 时启用；默认/缺失为 OFF。启用前必须确认 Required CI gate 与 Required Product V1 gate 被分支保护强制要求、分支最新且无绕过合并。当前代码不设置此变量或分支保护。启用后每个 push 至少 sanity 与真实 smoke；传递依赖影响仍扩大风险通道，未知路径或全风险范围保留全量（含 compile-only）。
- push 采集事件 before/after 两个 commit 的净变更，校验 SHA、目标 checkout、before 祖先及禁用 rename detection；force push、全零/缺失 SHA、不可读取 commit、非祖先或 diff 失败一律全量回退。checkout 与事件 after 不同直接失败；不能拿错版本的测试冒充全量。独立 gate 使用完整历史重新核验触发 SHA、before/after、祖先与净变更并重新计算所有通道和分片；同时核验 selection_mode 与 event/opt-in/force；schedule/manual及全量回退不可少通道或分片。
- 并发组使用事件类型和非 PR run_id；GitHub 可能替换同组 pending run，即使 cancel-in-progress=false，所以不能让 push 覆盖另一个 push 或夜间全量。PR 同号旧运行仍可取消。
- 夜间失败保留日志和产物，不自动发布，不把已通过的独立局部测试视作夜间全量成功。


## Standalone review provenance

This CI-only candidate uses main `d90bb46e68afb2f25c7e7727963e0f4cda850351` without carrying the Android Workspace production stack. It combines the reviewed fail-closed CI paths from #359 (`9042f6fb9a7500b68be539a04e2b0fdec08171c8`) and nightly/opt-in changes from #366 (`9add71f207608632f16cb11d55c4f5fe39e66543`), taking the newer versions on overlaps. It also includes test-only Android navigation from #372 (`fdadbbceebd5b5acc1fc224133e02c86a77ac633`) plus combined delegated approval navigation and scoped Product network diagnostic receipts/test fixtures from #364 (`fea6364ab1a7eca8fad702091403a4b6009eaf6b`). The CI sanity job explicitly executes their local regressions. No production Workspace, network or Android app code is copied from #364. Existing Product acceptance cases and multipath criteria remain required; a real R57 failure still fails the run. Main impact remains disabled unless separately activated after full acceptance and branch protection validation. This is a source integration, not a test-result claim.

Local source validation: 66 CI planner/gate/Product selector unit tests passed using actual main manifest dependency inventory in memory; 18 Android navigation/Product diagnostic regressions passed using exact fixture class source in memory. Five filesystem-writing Git/tempfile tests were not executed on the read-only review environment; formal hosted CI remains required. No real AOSP, netns or performance result is claimed.
