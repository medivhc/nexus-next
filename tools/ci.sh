#!/usr/bin/env bash
# 每次提交都要通过的全部检查（测试方案中的 L0 到 L3），并报告各自的耗时。
#
# NEXUS_CI_GROUP 为空/"all" 时保持原来的本地全量顺序执行；GitHub Actions 用
# build/l0/l1-core/l2-sim-a/b/l3-core-a/b/c/l3-real-a/b/l3-infra 分组在不同 job 中执行。
# 分组映射在 tools/ci_shards.py 中集中维护，未登记的步骤会 fail closed。
set -euo pipefail
cd "$(dirname "$0")/.."
CI_GROUP="${NEXUS_CI_GROUP:-all}"
CI_LOG="${NEXUS_CI_LOG:-/tmp/nexus-ci.log}"
CI_TIMINGS="${NEXUS_CI_TIMINGS:-target/ci/timings-${CI_GROUP}.jsonl}"
mkdir -p "$(dirname "$CI_LOG")" "$(dirname "$CI_TIMINGS")"
source tools/ci_compile_evidence.sh

shard_includes() {
  local decision
  decision="$(python3 tools/ci_shards.py should-run "$CI_GROUP" "$1")" || {
    echo "CI shard 映射错误：$1" >&2
    exit 2
  }
  [ "$decision" = run ]
}

step() {
  local name=$1; shift
  if ! shard_includes "$name"; then
    return 0
  fi
  local start=$(date +%s.%N)
  local status=0
  run_ci_command "$name" "$@" > "$CI_LOG" 2>&1 || status=$?
  local elapsed=$(awk -v a="$(date +%s.%N)" -v b="$start" 'BEGIN { print a - b }')
  python3 tools/ci_shards.py record \
    --file "$CI_TIMINGS" --name "$name" --seconds "$elapsed" --status "$status" -- "$@" \
    >/dev/null 2>&1 || true
  if [ "$status" -ne 0 ]; then
    cat "$CI_LOG"
    echo "失败：$name"
    exit "$status"
  fi
  printf '%-28s %6.1f 秒\n' "$name" "$elapsed"
}
# PR checks run L0 in the mandatory independent sanity job.
# Standalone, nightly and main-branch runs retain the entire L0-L3 suite.
if [ "${NEXUS_CI_PR_MODE:-0}" = "1" ]; then
  echo "PR mode: L0 static checks are covered by the mandatory sanity job"
else
  step "L0 结构、追溯、许可证" python3 tools/check.py
  step "L0 检查脚本自检"       python3 tools/check.py --self-test
fi
step "L0 clippy"               cargo clippy --all-targets --quiet -- -D warnings
step "vendor iroh 路径选择单测" env CARGO_TARGET_DIR=target/vendor-iroh cargo test --locked --quiet --manifest-path vendor/iroh/Cargo.toml --lib socket::biased_rtt_path_selector::
# Same already-built vendor test binary and L0 ownership; never repeat on L3 shards.
step "vendor iroh DNS 预算格式" rustfmt --edition 2024 --config skip_children=true --check vendor/iroh/src/endpoint/bounded_default_dns.rs
step "vendor iroh DNS 预算回归" bash -o pipefail -c 'CARGO_TARGET_DIR=target/vendor-iroh cargo test --locked --quiet --manifest-path vendor/iroh/Cargo.toml --lib endpoint::bounded_default_dns::tests:: -- --test-threads=1 | tee /dev/stderr | grep -E "^test result: ok[.] 4 passed; 0 failed; 0 ignored;"'
# Only a validated partial impact matrix excludes this regression. Vendor and
# wire changes, unknown/global inputs and full backstops all run the full matrix.
# Standalone or malformed selection never skips the test.
if [ "$CI_GROUP" != l0 ] || [ "${NEXUS_CI_PR_MODE:-0}" != 1 ] ||
   [ "$(python3 tools/ci_shards.py vendor-noq "${NEXUS_CI_SELECTED_GROUPS:-}")" != skip ]; then
  step "vendor noq-proto 交互冗余回归" bash tools/ci_vendor_noq_regression.sh
else
  echo "vendor noq-proto regression excluded by partial impact matrix"
fi
# Build the helper binary first, then compile-only targets last so a saved
# target cache ends with the test-unified binary. PR shards compile only the
# targets they execute; main/nightly/manual retain compile-only coverage.
step "构建运行二进制"          cargo build --quiet -p nexus-cli --bin nexus
if [ "$CI_GROUP" = "build" ] || { [ "$CI_GROUP" = "all" ] && [ "${NEXUS_CI_PR_MODE:-0}" != "1" ]; }; then
  step "编译测试"              cargo test --no-run --quiet
fi
step "L1 纯逻辑"               cargo test --quiet -p nexus-core-proto -p nexus-wire -p nexus-term-proto -p nexus-net-core -p nexus-mesh-core -p nexus-mesh -p nexus-proxy-core -p nexus-proxy -p nexus-dataplane --features nexus-proxy/insecure-dns-lab,nexus-dataplane/insecure-dataplane-lab -p nexus-mobile-core -p nexus-drive-core -p nexus-sys-sim -p nexus-web-core
step "统一分流预览" cargo test --locked --quiet -p nexus-cli --test unified_route_preview --test mesh_v2_optin
step "L1 命令行与运行时单元"   cargo test --quiet -p nexus-cli -p nexus-runtime -p nexus-fabric-iroh --lib --bins
L2_SIM_A=(--test scenarios --test agent --test anchor --test proxy --test fullnode --test drive_sync --test drive_prefetch --test recover --test mcp --test session_restart --test open --test vault --test web_service --test network_runtime --test n6_http_rewrite --test web_approval --test exit_policy)
L2_SIM_B=(--test terminal --test web --test services --test exit --test drive --test drive_mount --test join_short --test root_rotate --test versions --test upgrade --test web_drive --test share --test web_hardware --test n3_dns_diag --test approval --test web_desktop --test adaptive_path)
L2_SIM_A_COMMAND=(cargo test --quiet "${L2_SIM_A[@]}" -- sim)
L2_A_RESIDUAL_COMMAND=(cargo test --quiet -p nexus-testkit --test network_runtime --test n3_dns_runtime)
L2_A_FORMAL=0
if [ "${NEXUS_CI_L2_A_GROUPED:-0}" = 1 ] && [ "$CI_GROUP" = l2-sim-a ]; then
  L2_A_FORMAL=1
  L2_SIM_A_COMMAND=(python3 -B tools/ci_l2_a_grouped_gate.py run target/ci/l2-a-grouped-receipt.json)
  # Exact original residual selection; only verbosity changes to record names.
  L2_A_RESIDUAL_COMMAND=(cargo test -p nexus-testkit --test network_runtime --test n3_dns_runtime -- --format pretty)
fi
step "L2 仿真场景 A"           "${L2_SIM_A_COMMAND[@]}"
step "L2 仿真场景 B"           cargo test --quiet "${L2_SIM_B[@]}" -- sim

step "L2 运行时网络（出口 UDP、DNS）" "${L2_A_RESIDUAL_COMMAND[@]}"
if [ "$L2_A_FORMAL" = 1 ]; then
  python3 -B tools/ci_l2_a_grouped_gate.py finalize-residual target/ci/l2-a-grouped-receipt.json "$CI_LOG"
fi
# 完整节点的场景要建虚拟网卡（CAP_NET_ADMIN）：不是 root 但能免密 sudo 时（例如 GitHub 的 runner），
# 给测试用的二进制加上这项能力；都不行时跳过这些场景并说明。
FULLNODE="--test fullnode"
REQUIRE_REAL=0
REQUIRE_ARGS=()
case "$CI_GROUP" in
  l3-real-a|l3-real-b|l3-infra)
    REQUIRE_REAL=1
    REQUIRE_ARGS=(--require)
    if [ "$(uname -s)" != Linux ]; then
      echo "Required L3 shard must run on Linux" >&2
      exit 1
    fi
    ;;
esac
SUDO=""
if [ "$(id -u)" != 0 ]; then
  if sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
  else
    echo "跳过完整节点的真实场景：不是 root，也不能免密 sudo（需要 CAP_NET_ADMIN 建虚拟网卡）"
    if [ "$REQUIRE_REAL" = 1 ]; then
      echo "Required L3 shard has no CAP_NET_ADMIN setup" >&2
      exit 1
    fi
    FULLNODE=""
  fi
fi
step "设备审批入网与发现服务" cargo test --locked --quiet -p nexus-cli -p nexus-testkit --test enrollment --test enrollment_runtime
step "L3 本机中继"             cargo test --quiet -p nexus-fabric-iroh --test relay
step "Product V1 服务、流量与本机管理" cargo test --locked --quiet -p nexus-cli --test service_health --test flow_diagnostics --test management --test management_settings
step "远程节点管理与策略发布"   cargo test --locked --quiet -p nexus-cli --test remote_node_management
step "实测第三批：端口组、分享 TCP 服务与恢复分片" cargo test --locked --quiet -p nexus-cli --test device_port_groups --test share_tcp --test recovery_shares
# 第四批收尾：此前没有任何 CI 步骤运行的测试文件（sim 与 real 两种都跑；只在真实后端的部分由各自的 pending 说明）。
step "补齐：此前未进 CI 的场景" cargo test --locked --quiet -p nexus-cli --test app_domain_rules --test app_join --test approval_reason --test autostart --test default_outbound --test desktop --test doctor --test managed_node_enhancements --test node_host_labels --test recovery_readiness --test relay_mesh --test web_live
step "补齐：连通诊断（iroh 后端）" cargo test --locked --quiet -p nexus-fabric-iroh --test connectivity
step "Drive 增删复制副本、本机转发与测速验收" cargo test --locked --quiet -p nexus-cli --test drive_delete --test drive_file_ops --test drive_replicas --test local_forward --test speedtest --test status_revisions
step "iroh 真实拨号与代理出口验收" cargo test --locked --quiet -p nexus-fabric-iroh --test egress_dial --test egress_proxy -- --test-threads=1
# R158：发布包附带 nexus ui 的页面。这里用本地二进制 + 最小页面拼包，检查查找顺序与服务；真实页面在 release.yml 打包后检查。
if [ "$CI_GROUP" = "l3-core-b" ]; then
  step "L3 core 发布包二进制校验" cargo build --locked --quiet -p nexus-cli --bin nexus
  test -x target/debug/nexus || { echo "Required release helper missing" >&2; exit 1; }
fi
step "nexus ui 发布包布局"      python3 tools/check_release_layout.py --bin target/debug/nexus
step "agent 结构化询问 ask_human（R139）" cargo test --locked --quiet -p nexus-cli --test ask_human
step "管理界面恢复分片页（R165）" cargo test --locked --quiet -p nexus-cli --test recovery_shares_ui
step "agent 收件箱（R140）" cargo test --locked --quiet -p nexus-cli --test agent_inbox
step "硬件签名审批与 Vault 签名释放（R137、R138）" cargo test --locked --quiet -p nexus-cli --test signed_approval
step "手机传感器（R141）" cargo test --locked --quiet -p nexus-cli --test phone_sensors
step "审批与询问的推送唤醒（R136）" cargo test --locked --quiet -p nexus-cli --test push_wake
step "分享 SSH 服务：浏览器内终端（R164）" cargo test --locked --quiet -p nexus-web-ssh -p nexus-cli --test client --test share_ssh
step "网页节点收件箱、推送、签名与上传验收" cargo test --locked --quiet -p nexus-cli --test web_inbox --test web_push --test web_signed_approval --test web_upload
L3_REAL_A=(--test scenarios --test agent --test web --test services --test exit --test drive --test drive_mount --test join_short --test root_rotate --test versions --test upgrade --test web_drive --test share --test web_hardware --test n3_dns_diag --test approval --test web_desktop --test adaptive_path)
L3_REAL_B=(--test terminal --test ssh --test anchor --test proxy)
if [ -n "$FULLNODE" ]; then
  L3_REAL_B+=(--test fullnode)
fi
L3_REAL_B+=(--test drive_sync --test drive_prefetch --test recover --test mcp --test session_restart --test open --test vault --test web_service --test network_runtime --test n6_http_rewrite --test web_approval --test exit_policy)
if [ -n "$SUDO" ] && { [ "$CI_GROUP" = "l3-real-a" ] || [ "$CI_GROUP" = "all" ]; }; then
  # Cargo test may rebuild the bin for the test feature set; prebuild the exact
  # targets and grant CAP_NET_ADMIN afterwards so fullnode restart keeps it.
  step "准备 l3-real-a 完整节点二进制" cargo test --no-run --quiet "${L3_REAL_A[@]}"
  test -x target/debug/nexus || { echo "Required fullnode helper missing" >&2; exit 1; }
  $SUDO setcap cap_net_admin+ep target/debug/nexus
fi
step "L3 真实场景 A"           cargo test --quiet "${L3_REAL_A[@]}" -- real
if [ -n "$SUDO" ] && { [ "$CI_GROUP" = "l3-real-b" ] || [ "$CI_GROUP" = "all" ]; }; then
  step "准备 l3-real-b 完整节点二进制" cargo test --no-run --quiet "${L3_REAL_B[@]}"
  test -x target/debug/nexus || { echo "Required fullnode helper missing" >&2; exit 1; }
  $SUDO setcap cap_net_admin+ep target/debug/nexus
fi
# The bound-owner helper is test-only. Run it through the existing real B
# scenario using exactly the Cargo-selected library test executable.
if [ "$(uname -s)" = Linux ] && shard_includes "L3 真实场景 B"; then
  step "R261 bound owner test helper" cargo test --locked -p nexus-cli --lib --no-run --message-format=json
  NEXUS_OWNER_DISPATCH_TEST_BIN=$(python3 -c 'import json,pathlib,sys; rows=[json.loads(x) for x in sys.stdin if x.startswith("{")]; hits=[r for r in rows if r.get("reason")=="compiler-artifact" and r.get("executable") and r.get("target",{}).get("name")=="nexus_cli" and r.get("profile",{}).get("test") and pathlib.Path(r["manifest_path"]).resolve()==pathlib.Path("crates/nexus-cli/Cargo.toml").resolve()]; assert len(hits)==1; exe=pathlib.Path(hits[0]["executable"]); assert exe.is_absolute() and exe.resolve()==exe and exe.is_file() and exe.is_relative_to(pathlib.Path("target").resolve()); print(exe)' <"$CI_LOG")
  export NEXUS_OWNER_DISPATCH_TEST_BIN
fi
step "L3 真实场景 B"           cargo test --quiet "${L3_REAL_B[@]}" -- real
unset NEXUS_OWNER_DISPATCH_TEST_BIN
if [ "$(uname -s)" = Linux ]; then
  step "Workspace 目录增量交付" cargo test --locked --quiet -p nexus-cli --test drive_delivery
  if [ "$CI_GROUP" = "l3-real-b" ]; then
    step "L3 real worker 二进制校验" cargo build --locked --quiet -p nexus-cli --bin nexus
    test -x target/debug/nexus || { echo "Required worker helper missing" >&2; exit 1; }
  fi
  step "R261 真实本机 worker 回执" python3 tools/job_worker_e2e.py --bin target/debug/nexus
fi
step "准备 l3-infra 辅助二进制" cargo build --locked --quiet -p nexus-cli --bin nexus
if [ "$CI_GROUP" = "l3-infra" ]; then
  test -x target/debug/nexus || { echo "Required infra helper missing" >&2; exit 1; }
fi
step "L3 用户手册"             python3 tools/manual_check.py
step "L3 新旧混跑（自检）"     python3 tools/compat_check.py --old-bin target/debug/nexus
# 需要 root、ip、tc；不满足时跳过（脚本自己说明原因）。
step "L3 满载测量"             $SUDO python3 tools/sched_bench.py --only-scheduled --attempts 3 "${REQUIRE_ARGS[@]}"
step "编译测试用中继"           cargo build --locked --quiet -p nexus-fabric-iroh --example local_relay
if [ "$CI_GROUP" = "l3-infra" ]; then
  test -x target/debug/examples/local_relay || { echo "Required relay helper missing" >&2; exit 1; }
fi
step "L3 多路径"               $SUDO python3 tools/multipath_check.py --r58-diagnostic "${REQUIRE_ARGS[@]}"
# Exercise the Python primitive and actual private Rust HTTP collector under
# the same isolated two-veth topology; build the test binary without sudo.
if [ "$(uname -s)" = Linux ] && { [ "$(id -u)" = 0 ] || [ -n "$SUDO" ]; } \
   && shard_includes "HTTP 显式网卡绑定实验"; then
  step "HTTP 显式网卡绑定实验" $SUDO python3 tools/drive_http_bound_paths.py
  cat "$CI_LOG"
  step "HTTP Rust 测试程序构建" cargo test --locked -p nexus-cli --lib --no-run --message-format=json
  NX_HTTP_TEST_BIN=$(python3 -c 'import json,sys; rows=[json.loads(x) for x in sys.stdin if x.startswith("{")]; hits=[r["executable"] for r in rows if r.get("reason")=="compiler-artifact" and r.get("executable") and r.get("target",{}).get("name")=="nexus_cli" and r.get("profile",{}).get("test")]; assert len(hits)==1,hits; print(hits[0])' <"$CI_LOG")
  step "Rust HTTP 显式网卡绑定实验" $SUDO python3 tools/drive_http_bound_paths.py --directory-bin "$NX_HTTP_TEST_BIN" target/debug/nexus
  cat "$CI_LOG"
else
  echo "跳过 HTTP 显式网卡绑定实验：需要 Linux root/CAP_NET_ADMIN（未验证）"
fi
# 有延迟的链路（需要 netem，GitHub 的 runner 上有；没有时跳过）。
step "L3 多路径（延迟）"       $SUDO python3 tools/multipath_check.py --delay-ms 20 --only failover,redundancy,relay,bulk --r58-diagnostic "${REQUIRE_ARGS[@]}"
echo "全部通过"
