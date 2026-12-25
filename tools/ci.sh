#!/usr/bin/env bash
# 每次提交都要通过的全部检查（测试方案中的 L0 到 L3），并报告各自的耗时。
set -euo pipefail
cd "$(dirname "$0")/.."
step() {
  local name=$1; shift
  local start=$(date +%s.%N)
  "$@" > /tmp/nexus-ci.log 2>&1 || { cat /tmp/nexus-ci.log; echo "失败：$name"; exit 1; }
  printf '%-28s %6.1f 秒\n' "$name" "$(awk -v a="$(date +%s.%N)" -v b="$start" 'BEGIN { print a - b }')"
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
# cargo test --no-run also compiles tests not executed by L1-L3.
# Keep compile-only coverage nightly/on main; PR compiles the actually executed suites.
if [ "${NEXUS_CI_PR_MODE:-0}" = "1" ]; then
  echo "PR mode: skip compile-only targets (nightly/main still compiles all)"
else
  step "编译测试"              cargo test --no-run --quiet
fi
step "L1 纯逻辑"               cargo test --quiet -p nexus-core-proto -p nexus-wire -p nexus-term-proto -p nexus-net-core -p nexus-mesh-core -p nexus-mesh -p nexus-drive-core -p nexus-sys-sim -p nexus-web-core
step "统一分流预览" cargo test --locked --quiet -p nexus-cli --test unified_route_preview
step "L1 命令行与运行时单元"   cargo test --quiet -p nexus-cli -p nexus-runtime -p nexus-fabric-iroh --lib --bins
step "L2 仿真场景"             cargo test --quiet --test scenarios --test terminal --test agent --test web --test anchor --test services --test proxy --test exit --test fullnode --test drive --test drive_sync --test drive_mount --test drive_prefetch --test join_short --test recover --test root_rotate --test mcp --test versions --test session_restart --test upgrade --test open --test web_drive --test vault --test share --test web_service --test web_hardware --test network_runtime --test n3_dns_diag --test n6_http_rewrite --test approval --test web_approval --test web_desktop --test exit_policy --test adaptive_path -- sim
step "L2 运行时网络（出口 UDP、DNS）" cargo test --quiet -p nexus-testkit --test network_runtime --test n3_dns_runtime
# 完整节点的场景要建虚拟网卡（CAP_NET_ADMIN）：不是 root 但能免密 sudo 时（例如 GitHub 的 runner），
# 给测试用的二进制加上这项能力；都不行时跳过这些场景并说明。
FULLNODE="--test fullnode"
SUDO=""
if [ "$(id -u)" != 0 ]; then
  if sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
    sudo -n setcap cap_net_admin+ep target/debug/nexus
  else
    echo "跳过完整节点的真实场景：不是 root，也不能免密 sudo（需要 CAP_NET_ADMIN 建虚拟网卡）"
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
# R158：发布包附带 nexus ui 的页面。这里用本地二进制 + 最小页面拼包，检查查找顺序与服务；真实页面在 release.yml 打包后检查。
step "nexus ui 发布包布局"      python3 tools/check_release_layout.py --bin target/debug/nexus
step "agent 结构化询问 ask_human（R139）" cargo test --locked --quiet -p nexus-cli --test ask_human
step "管理界面恢复分片页（R165）" cargo test --locked --quiet -p nexus-cli --test recovery_shares_ui
step "agent 收件箱（R140）" cargo test --locked --quiet -p nexus-cli --test agent_inbox
step "硬件签名审批与 Vault 签名释放（R137、R138）" cargo test --locked --quiet -p nexus-cli --test signed_approval
step "手机传感器（R141）" cargo test --locked --quiet -p nexus-cli --test phone_sensors
step "审批与询问的推送唤醒（R136）" cargo test --locked --quiet -p nexus-cli --test push_wake
step "分享 SSH 服务：浏览器内终端（R164）" cargo test --locked --quiet -p nexus-web-ssh -p nexus-cli --test client --test share_ssh
step "L3 真实场景"             cargo test --quiet --test scenarios --test terminal --test agent --test ssh --test web --test anchor --test services --test proxy --test exit $FULLNODE --test drive --test drive_sync --test drive_mount --test drive_prefetch --test join_short --test recover --test root_rotate --test mcp --test versions --test session_restart --test upgrade --test open --test web_drive --test vault --test share --test web_service --test web_hardware --test network_runtime --test n3_dns_diag --test n6_http_rewrite --test approval --test web_approval --test web_desktop --test exit_policy --test adaptive_path -- real
if [ "$(uname -s)" = Linux ]; then
  step "Workspace 目录增量交付" cargo test --locked --quiet -p nexus-cli --test drive_delivery
  step "R261 真实本机 worker 回执" python3 tools/job_worker_e2e.py --bin target/debug/nexus
fi
step "L3 用户手册"             python3 tools/manual_check.py
step "L3 新旧混跑（自检）"     python3 tools/compat_check.py --old-bin target/debug/nexus
# 需要 root、ip、tc；不满足时跳过（脚本自己说明原因）。
step "L3 满载测量"             $SUDO python3 tools/sched_bench.py --only-scheduled --attempts 3
step "编译测试用中继"           cargo build --quiet -p nexus-fabric-iroh --example local_relay
step "L3 多路径"               $SUDO python3 tools/multipath_check.py
# Exercise the Python primitive and actual private Rust HTTP collector under
# the same isolated two-veth topology; build the test binary without sudo.
if [ "$(uname -s)" = Linux ] && { [ "$(id -u)" = 0 ] || [ -n "$SUDO" ]; }; then
  step "HTTP 显式网卡绑定实验" $SUDO python3 tools/drive_http_bound_paths.py
  cat /tmp/nexus-ci.log
  step "HTTP Rust 测试程序构建" cargo test --locked -p nexus-cli --lib --no-run --message-format=json
  NX_HTTP_TEST_BIN=$(python3 -c 'import json,sys; rows=[json.loads(x) for x in sys.stdin if x.startswith("{")]; hits=[r["executable"] for r in rows if r.get("reason")=="compiler-artifact" and r.get("executable") and r.get("target",{}).get("name")=="nexus_cli" and r.get("profile",{}).get("test")]; assert len(hits)==1,hits; print(hits[0])' </tmp/nexus-ci.log)
  step "Rust HTTP 显式网卡绑定实验" $SUDO python3 tools/drive_http_bound_paths.py --directory-bin "$NX_HTTP_TEST_BIN" target/debug/nexus
  cat /tmp/nexus-ci.log
else
  echo "跳过 HTTP 显式网卡绑定实验：需要 Linux root/CAP_NET_ADMIN（未验证）"
fi
# 有延迟的链路（需要 netem，GitHub 的 runner 上有；没有时跳过）。
step "L3 多路径（延迟）"       $SUDO python3 tools/multipath_check.py --delay-ms 20 --only failover,redundancy,relay,bulk
echo "全部通过"
