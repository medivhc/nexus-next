# acceptance-and-environment — 验收标注、隔离环境与最小验收集

本文件把三件事写成可执行条款：**什么证据才能标 `PASS`**、**怎么隔离启动环境**、**每类改动最少验哪些**。
配套的真实设备/现网矩阵见 [real-device-matrix](./real-device-matrix.md)。

## Sub-features
- 验收标签与证据门槛（`PASS(sim|redroid|AOSP|real-device)`、`PASS(real)`、`PASS(netns)`、`PASS(chromium)`、
  `NOT_RUN`、`BLOCKED(real-device)`、`FAIL`）。
- 隔离环境：本仓库没有 `NEXUS_HOME`；标准隔离入口是 `NEXUS_DATA_DIR` 或全局 `--data-dir`，另隔离
  `NEXUS_AGENT_SOCKET` 和 HOME/工作目录。
- 一键化启动脚本片段（复制到当前 shell 使用；不依赖已漂移的旧 helper）。
- 沙盒快车道（fast）与 full/真机（xc）分工。
- 按改动类型（CLI/daemon/Android/relay/web）的最小验收集。

## How to get to it (user POV)

### 1. 标注规则（证据门槛与报告口径，细化 AGENTS.md §6.3）

| 标签 | 什么证据才能标 | 典型环境 |
| --- | --- | --- |
| `PASS(sim)` | 纯逻辑/仿真/假传输/虚拟时钟测试真实运行且退出码 0；有命令、提交、测试名/断言输出 | `cargo test --lib`、`cargo test --test scenarios -- sim`、仿真后端 |
| `PASS(real)` | 同一主机上真实二进制/真实 OS 套接字/真实 iroh 回环/真实本地服务运行通过；**不含物理手机** | 本机多进程、`nexus` 真 IPC、真实 iroh 回环 |
| `PASS(netns)` / `PASS(container)` | Linux netns/veth/tc 或容器内运行通过，记录镜像/内核/命令；不能冒充真机 | `tools/enrollment_netns_e2e.py`、`.github/workflows/product-v1.yml` 的 `netns` job、Docker |
| `PASS(redroid)` / `PASS(AOSP)` | Android 容器或 AOSP 模拟器真实运行通过，记录镜像/ABI/系统版本；**仍不是真机** | redroid、AOSP emulator、`tools/android_*_e2e.py` |
| `PASS(chromium)` | 真实无头/有头 Chromium 驱动页面通过，记录构建产物和浏览器路径 | `web/` 单测、`tools/web-e2e/*.mjs`、管理页 |
| `PASS(real-device)` | 在**物理设备**（写明型号、Android/OS 版本、构建 SHA、网络环境）按用户路径执行通过；有 UI 截图/录音/抓包/JSON 证据 | 真实 Android 手机、真实 Wi-Fi/蜂窝、实际异网 |
| `NOT_RUN` | 尚未执行、前置条件不具备或环境缺少依赖；必须写明原因与剩余步骤 | 无真机、无 SDK、无 VPS、未触发 workflow |
| `BLOCKED(real-device)` | 实现与自动/模拟证据存在，但必须物理设备/真实网络/硬件才能确认，当前无法执行 | Android 真机功耗/蜂窝/Doze/OEM、真实无线调试 |
| `FAIL` | 实际运行过且失败；必须给出命令、退出码、日志位置，不得用“已知问题”掩盖 | 任何环境 |

**与 AGENTS.md §6.3 的标签关系（细化，不放松）**

本表是 [AGENTS.md](../../../../AGENTS.md) §6.3 既有标签集的细化，不新增通过口径、也不把任何模拟/容器/浏览器结果升级为真机。在单独 PR 把这些细化标签及自动检查同步进 AGENTS.md §6.3 之前，本表作为报告与评审口径（review hint），不单独作为新增硬门禁：

| 本表标签 | 对应 AGENTS.md §6.3 | 说明 |
| --- | --- | --- |
| `PASS(sim)` / `PASS(redroid)` / `PASS(AOSP)` / `PASS(real-device)` / `NOT_RUN` / `BLOCKED(real-device)` / `FAIL` | 同名 | 完全沿用既定标签 |
| `PASS(real)` | `PASS(sim)`（更细的环境说明） | 本机真实二进制/回环，仍非物理真机 |
| `PASS(netns)` / `PASS(container)` | `PASS(sim)`（更细的环境说明） | Linux netns/容器结果，必须记录环境，不能标真机 |
| `PASS(chromium)` | `PASS(sim)`（更细的环境说明） | 真实浏览器驱动结果，必须记录浏览器路径与产物，不能标真机 |

**判定红线**
- 模拟器、redroid、AOSP、netns、loopback、GitHub runner、`PASS(real)` 的本地多进程**一律不能标成**
  `PASS(real-device)`；有部分通过就按场景拆分标签，未测项保留 `NOT_RUN` / `BLOCKED(real-device)`。
- 只有“代码已合入/PR 绿色/存在测试脚本/启动成功”不能标 `PASS`；`covers: Rxx` 只证明追溯，不是环境通过。
- 每个 `PASS` 证据至少包含：提交 SHA（和脏状态）、环境标签、执行命令或 UI 步骤、退出码/关键 JSON 字段或
  截图/日志路径、时间；安全相关还要有负向用例（拒绝/超时/篡改/重放至少一项）。
- 不补造测试、指标、截图、通过记录；缺什么写 `NOT_RUN`，不要用估计值填 `rtt_ms`/`ttfb_ms`。
- 测试报告区分“实际运行”与“计划运行”；计划中的步骤不算证据。

### 2. 环境隔离标准写法（`NEXUS_HOME` 不存在）

实查 `crates/nexus-cli/src/lib.rs` 的全局 `--data-dir`、`crates/nexus-cli/src/main.rs:420-433` 的
`NEXUS_DATA_DIR` 与 `crates/nexus-cli/src/daemon.rs` 的 `--agent-socket`/`NEXUS_AGENT_SOCKET`：
**本仓库没有 `NEXUS_HOME` 环境变量**。如果你习惯把 `NEXUS_HOME` 当根目录，在本仓库映射为
`NEXUS_DATA_DIR`（每节点一个）或每条命令的 `--data-dir`。

标准隔离片段（每个节点一个数据目录，互不共享；Agent 入口也隔离）：

```sh
# 一键准备本次 verify 根目录（只创建在 /tmp 下，不碰 ~/.local/share/nexus）
verify_env() {
  local root="${1:-/tmp/nexus-verify-$(date +%Y%m%d-%H%M%S)}"
  mkdir -p "$root/laptop" "$root/home" "$root/evidence/cli" "$root/evidence/web"
  export NEXUS_VERIFY_ROOT="$root"
  export NEXUS_BIN="${NEXUS_BIN:-target/release/nexus}"
  printf 'RUN_ROOT=%s\nNEXUS_BIN=%s\n' "$root" "$NEXUS_BIN"
}
verify_env

# 前置：web/dist 必须已构建（tools/build-web.sh），否则 laptop daemon 因缺 index.html 直接退出，
# 后续命令全报 daemon_unreachable——先查 daemon.log 再怀疑片段。
# 先启动两个隔离常驻程序（init/join/approve 都经本机 ctl 通道发给 daemon，必须先起 daemon）
"$NEXUS_BIN" --data-dir "$NEXUS_VERIFY_ROOT/laptop/data" daemon --name laptop \
  --anchor-dev 127.0.0.1:8080 --page-dir web/dist --no-discovery \
  --agent-socket "$NEXUS_VERIFY_ROOT/laptop/agent.sock" \
  > "$NEXUS_VERIFY_ROOT/laptop/daemon.log" 2>&1 &
echo $! > "$NEXUS_VERIFY_ROOT/laptop/daemon.pid"
"$NEXUS_BIN" --data-dir "$NEXUS_VERIFY_ROOT/home/data" daemon --name home \
  --relay http://127.0.0.1:8080 --no-discovery \
  --agent-socket "$NEXUS_VERIFY_ROOT/home/agent.sock" \
  > "$NEXUS_VERIFY_ROOT/home/daemon.log" 2>&1 &
echo $! > "$NEXUS_VERIFY_ROOT/home/daemon.pid"

# 就绪判断：init/join 之前只查 ctl 可达（status 能返回合法 JSON），不断言 online
# （未入网时 online 语义不成立）；带重试消除 daemon 刚起的竞态
for node in laptop home; do
  for i in $(seq 1 50); do
    out=$("$NEXUS_BIN" --data-dir "$NEXUS_VERIFY_ROOT/$node/data" status --json 2>/dev/null) \
      && printf '%s' "$out" | jq -e 'type == "object" and (has("error") | not)' >/dev/null && break
    # 注意：不能写成 status | jq -e ...——daemon 未起时 status 无 stdout，jq 空输入退出码为 0，会假就绪
    [ "$i" = 50 ] && { echo "$node ctl 未就绪" >&2; exit 1; }
    sleep 0.2
  done
done

# 建立网络：init 的 --json 输出含 recovery_code；只写 0600 私有文件，脱敏后再进 evidence
umask 077
INIT_JSON=$("$NEXUS_BIN" --data-dir "$NEXUS_VERIFY_ROOT/laptop/data" \
  init --name laptop --skip-recovery-check --json)
printf '%s\n' "$INIT_JSON" | jq -e '.recovery_code' >/dev/null
printf '%s\n' "$INIT_JSON" | jq -r '.recovery_code' > "$NEXUS_VERIFY_ROOT/laptop/recovery-code.txt"
printf '%s\n' "$INIT_JSON" | jq 'del(.recovery_code)' > "$NEXUS_VERIFY_ROOT/evidence/cli/init-laptop.json"
unset INIT_JSON

# home 申请入网；必须由管理设备 device approve 后才真正入网
JOIN_JSON=$("$NEXUS_BIN" --data-dir "$NEXUS_VERIFY_ROOT/home/data" join --json)
JOIN_CODE=$(printf '%s\n' "$JOIN_JSON" | jq -r '.code')
unset JOIN_JSON
"$NEXUS_BIN" --data-dir "$NEXUS_VERIFY_ROOT/laptop/data" device approve "$JOIN_CODE" \
  --name home --json > "$NEXUS_VERIFY_ROOT/evidence/cli/approve-home.json"
unset JOIN_CODE
"$NEXUS_BIN" --data-dir "$NEXUS_VERIFY_ROOT/laptop/data" ls --json \
  > "$NEXUS_VERIFY_ROOT/evidence/cli/ls-laptop.json"
# online 断言放在 init/approve 之后（status --json 用 online，不是 code），同样带重试
for node in laptop home; do
  for i in $(seq 1 50); do
    out=$("$NEXUS_BIN" --data-dir "$NEXUS_VERIFY_ROOT/$node/data" status --json 2>/dev/null) \
      && printf '%s' "$out" | jq -e '.online == true' >/dev/null && break
    [ "$i" = 50 ] && { echo "$node 未 online" >&2; exit 1; }
    sleep 0.2
  done
done
# 隔离 HOME 时还可以给每个进程加：HOME="$NEXUS_VERIFY_ROOT/$node"（避免默认数据目录/配置被读到）
```

- `--json` 的 `init`/`rotate-root`/`recover --from-shares` 必须显式 `--skip-recovery-check`（否则退出 102）；
  终端交互运行请按提示抄写恢复码。`--json` 输出里的 `recovery_code` 会直接进 stdout/日志，务必重定向到
  `0600` 私有文件或剥离后再保存证据；不要把恢复码存进证据仓库或 Vault（`vault put` 会拒绝恢复码）。
- Agent 凭据访问本机时，调用方需要同时隔离 `NEXUS_AGENT_SOCKET`（与 daemon 启动的 `--agent-socket` 一致），
  否则会连到用户真实入口；验收结束按上面写入的 PID 文件（`$NEXUS_VERIFY_ROOT/*/daemon.pid`）杀进程，禁止 `pkill nexus`。
- 真机/现网节点也必须各自用独立 `--data-dir`/`NEXUS_DATA_DIR`；不要把验收数据写进用户日常数据目录。
- 沙盒（不能开 Unix 域套接字、仅允许 IPv4 回环 TCP）另按 [sandbox-node](../../../../docs/sandbox-node.md)：
  显式 `NEXUS_DATA_DIR` + `NEXUS_LOCAL_CONTROL_TCP=1`，只跑允许的 `--local-only`/回环验证；控制入口 marker
  权限 `0600` 且带 HMAC 双向认证，清理前先确认旧 daemon 已停止。

### 3. 沙盒快车道 vs full vs 真机（xc）分工

| 阶段 | 在哪跑 | 做什么 | 不能代替什么 |
| --- | --- | --- | --- |
| 沙盒 fast（日常） | 当前 Linux 沙盒/容器 | `python3 tools/check.py`、`python3 tools/check.py --self-test`、`python3 tools/verify_changed.py --base origin/main --run`；按改动追加 `bash tools/ci-fast.sh [包…]`；Web 依赖改动跑 `bash tools/build-web.sh --check` | 不代替 Full CI、真实网络、真机和浏览器 E2E |
| Full CI（合并前） | GitHub Required CI / 同提交完整环境 | `bash tools/ci.sh`（L0–L3，含 full clippy、L2/L3、手册、兼容自检）；`--locked` 构建；读取 CI 日志/artifact | 不足以清掉 `BLOCKED(real-device)`（功耗、真实蜂窝/OEM 后台等） |
| 真机 / xc（目标环境） | 用户真机或指定真机工作站（本仓库没有名为 `xc` 的命令/脚本；`xc` 仅指执行真机验收的机器代号） | 按 [real-device-matrix](./real-device-matrix.md) 做覆盖安装、入网、终端 pairwise、ADB 发布配对；必要真实网络/蜂窝/后台观测；记录 `PASS(real-device)` | 不能反过来用沙盒/模拟器结果替掉；没有真机时写 `BLOCKED(real-device)` |

- 沙盒只跑 fast 不等于“可以跳过检查”：安全关键改动仍需定向单测 + 负向验证，合并前由 CI/目标环境补齐。
- `tools/verify_changed.py --run` 把证据写到 `target/verify/<sha>.json` 和 `.log`；报告引用 SHA 与证据路径。
- 任何网络命令在验收脚本/人工操作里都加超时（例如 `timeout 10 ...`）；不要用 `--no-verify` 绕过门禁。

### 4. 每类改动对应的最小验收集

“最小”指提交前至少实际运行并记录下列项；有可用环境时再加对应目标环境。下表命令/路径已对照仓库实查（2026-12-24 复核）。

| 改动类型 | 沙盒/本地必做（fast） | 定向/完整补充 | 目标环境（真机/现网） |
| --- | --- | --- | --- |
| CLI（`crates/nexus-cli` 命令/输出/参数） | `python3 tools/check.py`；`python3 tools/check.py --self-test`；`python3 tools/verify_changed.py --base origin/main --run`（会生成 clippy/test 计划）；`cargo test --locked -p nexus-cli --lib` | 改动命令对应集成测试（`--test <name>`）；改 `docs/manual.md` 可执行块后跑 `python3 tools/manual_check.py --bin target/debug/nexus`；改协议加 `--test compat` | 涉及真实服务/网络/手机时按矩阵测；无设备记 `BLOCKED(real-device)` |
| daemon/协议/运行时（`nexus-runtime`、`nexus-core-proto`、`nexus-wire` 等） | `python3 tools/check.py` + `--self-test`；`python3 tools/verify_changed.py --base origin/main --run`；`cargo test --locked -p nexus-runtime --lib`、相关纯逻辑包单测（可 `bash tools/ci-fast.sh nexus-runtime`）；安全边界改动加负向拒绝/重放/篡改单测 | `cargo test --locked --test scenarios -- sim` 及相关 L3 测试；`cargo clippy --locked --all-targets -- -D warnings` 或由 Full CI 覆盖 | 真实网络/对端版本混跑：`compat_check.py`；无真机/公网写 `NOT_RUN` |
| Android（`android/`、`crates/nexus-android`、APK 流程） | `python3 tools/check.py` + `--self-test`；`cargo test --locked -p nexus-android --lib`；本地 Java 纯逻辑按 `.github/workflows/android-network-profiles.yml` 的 `javac` 方式或由 CI 跑；构建 `tools/build-android.sh x86_64`（或真机 `arm64-v8a`）验证 APK 产出 | `tools/android_proxy_e2e.py --serial <专用AOSP>`、`tools/android_join_e2e.py`、`tools/android_management_e2e.py`、`tools/android_app_routing_e2e.py`、`tools/android_enrollment_e2e.py` 等（redroid/AOSP 需要专用设备/模拟器；条件不满足记 `NOT_RUN`） | 真机覆盖安装/入网/终端/ADB 发布/切网/Doze/OEM：按 [real-device-matrix](./real-device-matrix.md)；不能把 `PASS(redroid)`/`PASS(AOSP)` 改写成 `PASS(real-device)` |
| relay/路径/转接（`nexus-fabric-iroh`、`connectivity`、`route` 等） | `python3 tools/check.py` + `--self-test`；`python3 tools/verify_changed.py --base origin/main --run`；`cargo test --locked -p nexus-fabric-iroh --lib`；`cargo test --locked -p nexus-fabric-iroh --test connectivity`（回环真实后端）和/或 `--test relay` | `tools/relay_bench.py --check` 等（需要 root/netns/tc/iptables，条件不满足如实跳过/`NOT_RUN`）；`cargo test --locked -p nexus-runtime --lib` 定向策略单测；公网原流验收按 `docs/feature-points/relay-field-acceptance.md` | 真机/多主机/公网：记录路径、中继/转接、RTT、故障注入和是否原连接/原流；无公网双端写 `NOT_RUN` |
| Web（`web/`、`crates/nexus-web*`、`apps/nexus-management`、页面/WASM） | `python3 tools/check.py` + `--self-test`；`bash tools/build-web.sh --check`（WASM 目标/依赖检查，不能替代构建）；`node --test web/*.test.mjs`；管理页 `npm --prefix apps/nexus-management test` | 构建 `bash tools/build-web.sh` 后跑 `cd tools/web-e2e && npm install && node run.mjs --nexus ../../target/release/nexus --dist ../../web/dist`（真实 Chromium + WASM）；`tools/web-e2e/*.mjs` 页面专项；`tools/nexus_ui_check.py --bin target/debug/nexus --chrome <chrome>`（真实 `nexus ui`） | 浏览器真实手机/桌面：记录 `PASS(chromium)` 或浏览器环境；真机管理页按 Android 项；没有浏览器时写 `NOT_RUN`，不能用 `cargo check` 代替 |

## Driving it with verify-nexus
- 每提交完成前核对上表对应行，把命令与结果写进报告；证据路径指向 `target/verify/`、`$RUN_ROOT/evidence/` 或 CI URL。
- 仅文档改动（Markdown）：仍需能跑时跑 `python3 tools/check.py` 与 `--self-test`；本仓库 `check.py` 至少校验结构/追溯/许可证，文档效果按 PR 说明实查。
- 任何验证失败先区分代码失败、环境缺失（`NOT_RUN`/`BLOCKED(real-device)`）与 flaky（记录重试次数与原始失败，不静默重跑成绿）。

## Gotchas
- **没有 `NEXUS_HOME`**：不要写 `export NEXUS_HOME=...` 期待隔离；用 `NEXUS_DATA_DIR` 或 `--data-dir`。也不要把 `--data-dir` 和 `NEXUS_DATA_DIR` 混用给不同命令，否则 CLI 会连错/找不到套接字。
- **`status --json` 没有 `code`**：不要再用旧 helper 的 `.code == 0`；用 `.online == true`（本机状态 JSON 还有 `schema`/`name`/`role` 等）。
- **`init --json` 必须 `--skip-recovery-check`**：否则退出 102 且不改任何东西；交互终端则按提示回填恢复码。
- **`--json` 输出是契约**：`exec --json` 的退出码字段是 `exit_code`；`session ls --json` 的会话时间字段是 `created_at_ms`；`status --json` 用 `last_seen_ms`。测试不要凭记忆写旧字段名。
- **`build-web.sh --check` 只做跨目标 `cargo check`**：不等于页面构建或浏览器通过；Web 改动要实际构建/测试。
- **clean-up 不用 `pkill nexus`**：按 PID 文件杀本次 daemon，保留证据目录；否则可能杀掉用户自己的会话。
- **真机前先确认环境标签**：写报告时把 `PASS(sim|redroid|AOSP|real-device)`、`NOT_RUN`、`BLOCKED(real-device)`、`FAIL` 一字不改地对应到执行环境。
