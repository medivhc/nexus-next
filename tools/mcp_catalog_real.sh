#!/usr/bin/env bash
# Run only on an isolated Linux worker that allows Unix sockets and loopback.
# This fixture passes short-lived *synthetic* agent credentials via argv.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $(uname -s) != Linux ]]; then
    echo 'BLOCKED: requires a Linux test worker' >&2
    exit 2
fi

unset NEXUS_AGENT NEXUS_AGENT_SOCKET NEXUS_DATA_DIR NEXUS_REASON NEXUS_LOG
umask 077
log=$(mktemp)
trap 'rm -f -- "$log"' EXIT
case "$#"."${1-}" in
    0.) case_name=mcp_agent_discovers_only_readable_workspaces::real ;;
    1.--services) case_name=mcp_service_catalog_is_scoped_per_device::real ;;
    *) echo "usage: $0 [--services]" >&2; exit 2 ;;
esac
echo "revision=$(git rev-parse HEAD) case=$case_name"
NEXUS_TEST_MCP_NO_TRANSIT_UDP=1 cargo test --locked -p nexus-cli --test mcp -- \
    "$case_name" --exact --test-threads=1 --format=pretty --color=never | tee "$log"
# libtest also exits successfully on zero matches / ignored tests.
if ! grep -Fxq "test $case_name ... ok" "$log"; then
    echo 'FAIL: the exact real scenario did not pass' >&2
    exit 1
fi
echo "PASS(linux-local-processes): $case_name"
