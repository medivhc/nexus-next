# 定时维护 Routines 方案

本文落地 Boris 工作流里的“定时维护（Routines）”三类任务：**死代码清理**、**模糊测试**、**依赖与 CI 健康巡检**。
基线 `main@cbe4e60`（2026-12-24）。**本 PR 只写方案与示例片段，不新增 `.github/workflows/` 文件，也不执行任何定时任务**；
任何一项接入都应在后续独立 PR 中增加 workflow/脚本、更新门禁说明并用一次 `workflow_dispatch` 实跑留证。

## 0. 实查现状（决定方案起点）

| 类别 | 仓库里已经有什么 | 缺口（实查） |
| --- | --- | --- |
| 静态/结构检查 | `tools/check.py` 校验架构层级、需求 `covers` 追溯、`TODO`/`FIXME`/`HACK` 票据号、依赖许可证；`--self-test` 自检 9 类违规拦截。`tools/check.py:1-20,258-330` | 没有独立的死代码扫描任务；`#[allow(dead_code)]` 与无引用的 `pub` API 不会被现有检查统一报告 |
| 属性测试（proptest） | workspace 依赖 `proptest = "1"`；5 个 crate 使用，8 个测试文件：`crates/nexus-core-proto/tests/properties.rs`、`tests/webauthn.rs`、`crates/nexus-drive-core/tests/model.rs`、`crates/nexus-net-core/tests/names.rs`、`tests/proxy.rs`、`tests/upstream.rs`、`crates/nexus-term-proto/tests/session.rs`、`crates/nexus-wire/tests/framing_properties.rs` | **没有 `fuzz/` 目录，没有 `cargo-fuzz` / libFuzzer 目标，也没有持续语料库**；`framing_properties.rs` 只有默认 Proptest 随机字节覆盖 |
| 形式化/变异/夜间 | `crates/nexus-core-proto/kani/decide_soundness.rs`（Kani 目录存在）；`tools/nightly.sh` 已写大量种子（`NEXUS_SIM_SEEDS=1000`）、`PROPTEST_CASES=10000` 与 `cargo mutants` | `tools/nightly.sh` 未接入 `.github/workflows/`；现有 schedule 只有 `.github/workflows/ci.yml` 每日 `17 2 * * *`（UTC）跑完整 CI，不跑 `tools/nightly.sh` |
| CI/测试/预算 | `.github/workflows/ci.yml`：PR 选择性门禁 + main/nightly 全量；`tools/ci-fast.sh`、`tools/ci_plan.py`、`tools/verify_changed.py`、`tools/budget_check.py`、`tools/formal_check.sh`、`.github/workflows/fast-acceptance.yml`、`product-v1.yml` 等 | 没有每周依赖重复/Advisory 巡检；未接入 `cargo-deny`/`cargo-audit`/`cargo-outdated` 等外部工具；`tools/budget_check.py` 需产物，产物缺失时只能如实 `NOT_RUN` |
| 定时触发 | `.github/workflows/ci.yml` 有 `schedule` 和 `workflow_dispatch`；`real-network.yml` 仅 `workflow_dispatch` | 三类 routine 均无既有 workflow；需要新增后才会有运行记录 |

## 1. 通用护栏（三类任务共用）

1. **只报告或开草稿 PR，不直接改默认分支、不直接删除、不自动合并**：
   - 默认 `GITHUB_TOKEN` 权限只给 `contents: read`，产物写 Step Summary / artifact；需要开 issue 或 PR 时再用最小额外权限（见示例）。
   - 自动化分支命名 `routine/<class>/<YYYYMMDD>`；PR 默认 draft，必须由人审阅后合入。禁止 force push、禁止直接 push `main`、禁止打标签/发版。
   - 不修改 `FEATURES.md`、`docs/requirements-matrix.md`、`docs/roadmap.md` 的需求状态（Lead 串行同步）；不在 routine 里改写验收结论或 R 编号。
2. **误删/误改防护**：
   - 删除、依赖升级、测试调整都只能作为候选交给 PR；要求给出文件:行、调用点搜索、编译/测试证据与风险说明。
   - 任何自动化改动都必须经过与普通 PR 相同的 Required CI gate；不得用 `--no-verify`、不得削弱测试/门禁、不得删除失败测试来变绿。
3. **flaky 与失败隔离**：
   - 固定检出 `main` 的 SHA 运行并在报告里记录 SHA、run URL、命令、退出码与日志 artifact；失败先区分代码回归、环境/网络/配额、flaky。
   - 对失败重试最多 1 次，重试前后的日志都保留；仍失败就开 issue 附复现命令，不静默跳过、不改容差隐藏 flaky。
   - 如果某个 routine 自身不稳定，只能通过单独 PR 暂停对应 schedule job 并链接 issue；已有测试不得删除，只能保留复现并标 `NOT_RUN`。
4. **配额**：
   - 每个 routine 每周最多 1 个自动 PR、同一时刻最多 2 个未关闭的 routine PR；超过则只更新报告/issue。
   - 每个 job 设 `timeout-minutes` 与 `concurrency`，每个 fuzz 目标设固定时间/内存上限；外部网络命令加 `timeout 10`（CI 步骤中可用 `timeout 10s ...` 包裹）。
   - 不自动批量更新依赖/格式化全仓/重写 lockfile；一份 PR 只做一类、一个模块（见各节）。
5. **秘密与证据脱敏**：
   - 报告和 artifact 不包含恢复码、`nxa1-` agent 凭据、加入码、Vault 明文、Cookie/token、未脱敏抓包或完整原始日志；需要引用时脱敏并放到受控存储。
   - routine 使用仓库自动提供的短期令牌，不引入长期个人 PAT；不把秘密写进 workflow 文件或命令回显。
6. **触发形态（示例，本次不新增文件）**：
   三类都用 `schedule` + `workflow_dispatch`，不要用 `pull_request` 触发写操作。示例：

```yaml
# 示例片段：后续 PR 才创建 .github/workflows/routines.yml；本 PR 不落地。
# 仅示意触发分流；各 job 的检查步骤按第 2/3/4 节实现，只读写 $GITHUB_STEP_SUMMARY / artifact。
name: Maintenance routines
on:
  schedule:
    - cron: '0 4 1 * *'      # 每月 1 日 04:00 UTC：死代码清理报告
    - cron: '0 3 * * 0'      # 每周日 03:00 UTC：属性/模糊测试
    - cron: '30 5 * * 1'     # 每周一 05:30 UTC：依赖与 CI 健康巡检（尽量避开每日 02:17 nightly）
  workflow_dispatch:
    inputs:
      routine:
        type: choice
        required: true
        options: [dead-code, fuzz, dependency-ci]
permissions:
  contents: read
  actions: read  # Routine C 读最近 7 天 CI 运行结论需要；只跑 A/B 时可去掉
concurrency:
  group: nexus-routine-${{ inputs.routine || github.event.schedule }}
  cancel-in-progress: false
jobs:
  route:
    runs-on: ubuntu-24.04
    outputs:
      routine: ${{ steps.pick.outputs.routine }}
    steps:
      - id: pick
        env:
          DISPATCH: ${{ inputs.routine }}
          SCHEDULE: ${{ github.event.schedule }}
        run: |
          key="${DISPATCH:-$SCHEDULE}"
          case "$key" in
            dead-code|"0 4 1 * *") id=dead-code ;;
            fuzz|"0 3 * * 0") id=fuzz ;;
            dependency-ci|"30 5 * * 1") id=dependency-ci ;;
            *) echo "未知 routine 触发：$key" >&2; exit 1 ;;
          esac
          echo "routine=$id" >> "$GITHUB_OUTPUT"
  dead-code:
    needs: route
    if: needs.route.outputs.routine == 'dead-code'
    runs-on: ubuntu-24.04
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      # 第 2 节：只读扫描与报告；需要开草稿 PR 的独立 job 再显式申请
      # contents: write + pull-requests: write，并且只允许推 routine/* 分支，禁止 auto-merge。
  fuzz:
    needs: route
    if: needs.route.outputs.routine == 'fuzz'
    runs-on: ubuntu-24.04
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      # 第 3 节：只读属性测试/模糊测试与报告。
  dependency-ci:
    needs: route
    if: needs.route.outputs.routine == 'dependency-ci'
    runs-on: ubuntu-24.04
    timeout-minutes: 45
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      # 第 4 节：只读依赖与 CI 健康巡检。
```

## 2. Routine A：死代码清理

### 频率与触发
- **每月一次**：`schedule` 建议 `0 4 1 * *`（UTC，月初）；加 `workflow_dispatch` 手动触发。
- 首次接入先跑只读报告（不建分支），人工确认候选质量后再允许草稿 PR。

### 执行内容（只读候选发现 + 报告）
1. 在固定 SHA 上跑现有静态门禁，先排除本来就红的基线：
   - `python3 tools/check.py`
   - `python3 tools/check.py --self-test`
   - `cargo clippy --locked --all-targets -- -D warnings`（`dead_code` 警告在这里变成错误；若 Full CI 已有同步骤可复用其日志）
2. 扫描显式豁免与无引用候选：
   - `git grep -nE '#\[allow\(dead_code\)\]|TODO|FIXME|HACK'`
   - 对每个 `#[allow(dead_code)]`/函数/模块，尝试去掉豁免并跑 `cargo clippy --locked --all-targets -- -D warnings` 或对应 `cargo check`，结合 `git grep -n '<符号名>'` 搜索调用点、测试、文档与 feature 开关。
3. **候选必须写明证据**：文件:行、为什么认为无用、去豁免后的编译器输出、调用点搜索（含 `#[cfg(...)]`/feature）结果、建议保留/删除/仅报告；只凭 grep 没有调用点不能直接判死。

### 产出形态
- 默认产出：一份报告（issue 或 PR body/摘要）列候选、证据和风险等级；不动代码。
- 可选：单个**草稿 PR**只删除一小批（建议 ≤200 行、单一 crate/主题），PR 描述附命令结果；必须通过完整 Required CI 与人工审阅。
- **禁止**：自动直接在默认分支删除、自动 `git rm` 无审阅、自动合并；禁止删除 `vendor/`、平台 `cfg` 分支、兼容/迁移代码、测试夹具或安全门槛代码（例如 `tools/check.py` 的检查、fail-closed 断言）；删除对外 API 必须先有弃用/迁移 issue 和人工决定。

### 护栏
- 误删防护：先编译验证再去豁免；只凭静态搜索不删公开 API；一次只处理一个主题；保留 `cargo test --locked -p <受影响 crate>` 与 `python3 tools/check.py` 通过证据。
- 配额：每月最多 1 个清理 PR；未审阅的清理 PR 达 2 个即暂停开新 PR，只更新报告。
- 不触碰：`FEATURES.md`、`docs/requirements-matrix.md`、`docs/roadmap.md`；不删需求追溯/测试覆盖。

## 3. Routine B：模糊测试 / 属性测试

### 频率与触发
- **每周一次**：`schedule` 建议 `0 3 * * 0`（周日 UTC）；加 `workflow_dispatch`。先在只读 job 跑现有属性测试，稳定后可再考虑把 `tools/nightly.sh` 的变异测试纳入人工触发。
- 首次接入不直接上全套 `cargo-fuzz`；按下面“两阶段”执行。

### 现有资产与第一阶段（无需新增工具）
先复用现有 `proptest` 属性测试并提高随机样本数（与 `tools/nightly.sh` 同源）：
- `crates/nexus-wire/tests/framing_properties.rs`：任意 4 字节帧头不 panic、任意字节喂 `FrameDecoder` 不 panic、`u64` 编码/解码往返。
- `crates/nexus-core-proto/tests/properties.rs`、`tests/webauthn.rs`：资源/能力模式匹配与名册收敛、WebAuthn 属性。
- `crates/nexus-net-core/tests/proxy.rs`、`names.rs`、`upstream.rs`：代理/名字/IP 解析器任意字节不 panic。
- `crates/nexus-term-proto/tests/session.rs`、`crates/nexus-drive-core/tests/model.rs`：终端会话与分块/清单属性。
- `crates/nexus-core-proto/kani/decide_soundness.rs`：已有 Kani 目录，可作为独立形式验证线索，但本方案不假定 CI 装有 Kani。

示例步骤（命令均来自仓库现有测试/脚本形态）：

```bash
PROPTEST_CASES=10000 cargo test --locked -p nexus-core-proto --test properties --test webauthn
PROPTEST_CASES=10000 cargo test --locked --release -p nexus-term-proto
cargo test --locked -p nexus-wire --test framing_properties
cargo test --locked -p nexus-net-core --test proxy --test names --test upstream
cargo test --locked -p nexus-drive-core --test model
```

失败时记录测试名、命令、随机种子/最小化输入（若 proptest 输出）并开 issue；能固化到测试的补一条回归断言。

### 第二阶段：从零建立 `cargo-fuzz` 最小路径（需后续 PR 新增文件）

现状是**没有 `fuzz/` 目录、没有 `cargo-fuzz` 依赖或目标**；以下是建议的最小新增路径，不在本 PR 落地：

1. 新增 `fuzz/Cargo.toml` 与 `fuzz/fuzz_targets/`，固定 `cargo-fuzz`/nightly 工具链版本，目标只调用无网络、无文件系统副作用的公开纯逻辑 API，并设置输入最大长度与超时/内存上限。
2. 优先目标（按风险/收益）：
   - **wire 帧解析（最高优先）**：`nexus_wire::{body_len, FrameDecoder, decode_body}` 的任意字节/增量分帧输入，断言不 panic、长度不越界；现有 `framing_properties.rs` 已覆盖同一接口，可复用为种子回归思路。
   - **网络协议解析**：`nexus-net-core` 的 SOCKS5/HTTP/代理/名字解析（与 `tests/proxy.rs`、`names.rs` 同一批逻辑）。
   - **持久化/网络编码解码**：名册、入网/邀请、join code 的 postcard 解码（确认对应 pub 接口；不把 I/O 纳入 fuzz 目标）。
   - **Drive 清单/分块解析**与终端输入序列，后续按时间预算扩展。
3. 语料与复现：语料/崩溃样例放 artifact 或独立 `fuzz/corpus/<target>/`，记录运行时长、种子、commit；崩溃输入最小化后成为永久回归测试或种子。首次接入先短时间（每个 target 固定分钟数）跑通，再按收益调整，不默认长时间占用 runner。
4. 建议命令形态（接入后的 workflow 中；当前不可直接运行）：

```bash
# 后续 PR 新增 fuzz/ 后才可执行；示例仅说明形态
cargo +nightly fuzz run frame_decoder -- -max_total_time=300 -timeout=5 -rss_limit_mb=2048 -max_len=8192
```

### 产出形态
- 失败：开 issue/报告，附可复现输入（脱敏）、最小化结果、命令与 run URL；可开草稿 PR 把该输入变成回归测试/修复（人工审阅）。
- 通过：只在 Step Summary 写测试/目标、样本数、耗时与 SHA；不自动提交语料、不改代码、不自动合并。
- flaky/非确定：同一输入重复复现两次确认；若为环境/资源问题单独标 flaky 并开 issue，不能把失败测试删掉或静默 `ignore` 成绿色。

### 护栏
- 目标隔离：不放网络、密钥、真实数据目录；不把 fuzz 目标编进常规二进制；`fuzz/` 内部不能绕过 `tools/check.py` 的架构边界（纯逻辑层约束仍适用）。
- 资源配额：每个 target 限时间/内存/最大输入；单次 routine 总预算建议 ≤30 分钟；失败太多时只保留首个最小复现，不并发风暴。
- 产出配额：每周最多 1 个修复/回归草稿 PR；最多 2 个 routine PR 同时开启；不自动合并、不自动改依赖版本。

## 4. Routine C：依赖与 CI 健康巡检

### 频率与触发
- **每周一次**：`schedule` 建议 `30 5 * * 1`（周一 UTC，尽量避开现有每日 `ci.yml` 的 `17 2 * * *` 启动窗口；全量 CI 可能运行较久，若仍重叠以独立只读运行与下方 concurrency 为准）；加 `workflow_dispatch`。
- 只读巡检现有 `main` 最近 7 天的 scheduled/main CI 运行结论（失败、取消、flaky、超时）与本仓库静态门禁；不主动触发昂贵全量测试，需要时附 `workflow_dispatch` 建议。

### 执行内容（只读检查 + 报告）
1. 本地/CI 凭证可复现的基础门禁（与 `.github/workflows/ci.yml` 的 sanity 一致或子集）：
   - `python3 tools/check.py`
   - `python3 tools/check.py --self-test`
   - `bash -n tools/ci.sh tools/ci-fast.sh`
   - `python3 -m unittest discover -s tools -p 'test_ci_plan.py' -q`
   - `python3 -m unittest discover -s tools -p 'test_budget_check.py' -q`
   - `python3 tools/budget_check.py --self-test`
   - `python3 tools/budget_check.py --config-only`
   - `tools/formal_check.sh --static-only`
   - 有构建产物时再跑 `python3 tools/budget_check.py --json`；产物不存在按脚本输出如实记 `NOT_RUN`，不报假 PASS。
2. 依赖健康（当前可实查的项）：
   - `cargo metadata --locked --format-version 1` 的许可证/分层由 `tools/check.py` 检查；
   - `cargo tree --locked --duplicates` 查看重复依赖版本并写入报告（仅报告，不自动改）；
   - 检查 `Cargo.lock`/`vendor/` 是否偏离 `main`（`git diff --stat origin/main -- Cargo.lock Cargo.toml 'crates/*/Cargo.toml' vendor`）。
3. **尚未接入的工具（如实标注）**：仓库当前没有 `cargo-audit` / `cargo-deny` / `cargo-outdated` / Dependabot 配置或已固定版本的 CI 步骤。后续 PR 若要接入，必须固定工具版本与 advisory 数据库来源，先只跑报告不自动改；首次未安装或数据库不可达写 `NOT_RUN`，不要写成 `PASS`。
4. CI 健康分析：
   - 读取最近 7 天 `main`/定时 CI 的运行结果（失败 job、取消、耗时、缓存命中/缺失），记录 run URL 与失败类别（代码回归/基础设施/网络外部依赖/flaky/超时）；外部公共 rendezvous 等非阻塞步骤不能单独冒充整体失败或通过（`.github/workflows/ci.yml` 中 public rendezvous 步骤是 informational）。
   - 任何新近变红先对照 `docs/ci-selective-policy.md` 的分层与 Required CI gate，不凭单次失败放宽门禁。

### 产出形态
- 一份 issue/Step Summary 报告：每项检查（命令、状态 PASS/FAIL/NOT_RUN/NOT_CONFIGURED、耗时、差异摘要、run URL）；依赖候选只给建议与风险，不直接改。
- 必要时开**草稿 PR**：仅针对可验证的低风险依赖/配置修复（例如修一个失败的自检步骤），必须附 `python3 tools/check.py`、相关单测与 Full CI 证据；**不自动合并**；安全相关的未修复 Advisory 不在公开 issue 暴露细节，按 `SECURITY.md` 第 6 节协调。
- 依赖升级不自动执行 `cargo update` 全量刷新，不自动合并 Dependabot 类 PR；涉及 `vendor/` 的改动必须单独说明上游补丁理由。

### 护栏
- 误改防护：不自动改 `Cargo.lock` 之外还改业务源码；不删许可证白名单/例外；不绕过 `tools/check.py --self-test`；不自动改 CI gate/分支保护。
- flaky 隔离：CI 失败重试最多 1 次并保留两次 run URL；flaky 单列 issue 跟踪，不把偶发失败写成长期 PASS，也不通过 skip 步骤解决。
- 配额：每周最多 1 个依赖/CI 草稿 PR；同时最多 2 个未关闭 routine PR；单次 job 超时建议 30–45 分钟，网络/外部查询命令加 `timeout 10`。

## 5. 落地顺序与未运行声明

1. **本次 PR（仅文档）**：新增本方案与 `SECURITY.md`、verify 文档；**未新增 workflow、未执行任何 routine、未接入 `cargo-fuzz`/`cargo-audit`/`cargo-deny`**。
2. 后续 PR-1（可观测、零写入）：新增一个只读 `schedule` + `workflow_dispatch` workflow（权限 `contents: read`，先只写 Step Summary/artifact）覆盖三类检查；用一次手动运行记录真实输出与耗时。
3. 后续 PR-2（最小 fuzz 资产）：按第 3 节第二阶段新增 `fuzz/` 与 wire 帧目标，先在沙盒/CI 短跑留证；失败输入固化成回归测试。
4. 后续 PR-3（按需依赖工具与草稿 PR 自动化）：固定 `cargo-deny`/`cargo-audit` 等版本、配置 advisory 更新与配额，只为低风险修复开草稿 PR；明确不自动合并、不自动删除。

**当前状态：方案文档已完成；三类 routine 的定时运行均为 `NOT_RUN`（尚无 workflow/运行记录），cargo-fuzz 与 advisory 工具接入为未实现，按未来 PR 实跑后回填证据。**
