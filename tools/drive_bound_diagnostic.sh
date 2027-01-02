#!/usr/bin/env bash
# Explicit, opt-in Linux diagnostic. Never run this on a production/host machine.
set -euo pipefail
usage() {
  printf '%s\n' "Usage: $0 --isolated-disposable-vm owner|paced|both /absolute/path/to/nexus" >&2
  exit 2
}
[[ $# == 3 && $1 == --isolated-disposable-vm ]] || usage
mode=$2
case "$mode" in owner|paced|both) ;; *) usage ;; esac
[[ $(uname -s) == Linux && $(id -u) == 0 ]] || {
  echo "Requires root inside an explicitly isolated, disposable Linux VM" >&2
  exit 2
}
for program in python3 ip unshare mount findmnt timeout realpath mktemp env; do
  command -v "$program" >/dev/null || { echo "Missing prerequisite: $program" >&2; exit 2; }
done
cli=$(realpath -e -- "$3")
[[ -f "$cli" && -x "$cli" ]] || usage
tools_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
parent_mnt=$(readlink /proc/self/ns/mnt)
parent_pid=$(readlink /proc/self/ns/pid)
parent_net=$(readlink /proc/self/ns/net)
parent_run=$(findmnt -n -o SOURCE,FSTYPE,TARGET -T /run)

# Create exactly one private root-owned scratch directory. No repository writes,
# host namespace names, host credentials, or shared build caches are used.
umask 077
scratch=$(mktemp -d /tmp/nexus-bound-diag.XXXXXXXX)
ready_marker="$scratch/private-pid1-ready"
nonce=$(tr -d "-" </proc/sys/kernel/random/uuid)
termination_unverified=0
launcher_pid=
stop_launcher() {
  local active
  active=$(jobs -pr; jobs -ps)
  # A trap may arrive immediately after & before $! is assigned below.
  # This script has at most one own background job; never target other PIDs.
  if [[ -z "$launcher_pid" && "$active" =~ ^[1-9][0-9]*$ ]]; then
    launcher_pid=$active
  fi
  if [[ -n "$launcher_pid" ]]; then
    if [[ "$active" == "$launcher_pid" ]]; then
      # Prefer stopping the exact private PID1 while unshare remains alive
      # to reap it; killing unshare first could orphan an unreaped PID1.
      if [[ $(jobs -ps) == "$launcher_pid" ]]; then
        kill -CONT "$launcher_pid" 2>/dev/null || true
      fi
      for ((i=0; i<40; i++)); do
        [[ -e "$ready_marker" ]] && break
        [[ $(jobs -pr; jobs -ps) == "$launcher_pid" ]] || break
        sleep 0.05
      done
      if [[ -e "$ready_marker" ]] && python3 -I "$tools_dir/drive_bound_namespace_stop.py" \
          "$launcher_pid" "$$" "$ready_marker" "$nonce" "$parent_mnt" "$parent_pid" "$parent_net"; then
        :
      else
        # Startup or identity/lifecycle proof failed. Existing kill-child
        # is emergency teardown only, not successful cleanup; preserve
        # scratch for inspection until operator discards the disposable VM.
        termination_unverified=1
        echo "Private PID1 stop not verified; discard isolated VM" >&2
        if [[ $(jobs -pr; jobs -ps) == "$launcher_pid" ]]; then
          kill -KILL "$launcher_pid" 2>/dev/null || true
        fi
      fi
    fi
    wait "$launcher_pid" 2>/dev/null || true
    launcher_pid=
  fi
}
interrupt() {
  local rc=$1
  trap - HUP INT TERM
  stop_launcher
  exit "$rc"
}
cleanup_scratch() {
  local rc=$?
  trap - EXIT HUP INT TERM
  stop_launcher
  if [[ $(readlink /proc/self/ns/mnt) != "$parent_mnt" || $(readlink /proc/self/ns/pid) != "$parent_pid" || $(readlink /proc/self/ns/net) != "$parent_net" || $(findmnt -n -o SOURCE,FSTYPE,TARGET -T /run) != "$parent_run" ]]; then
    echo "Parent namespace or /run mount changed" >&2
    rc=1
  fi
  if (( termination_unverified )); then
    echo "Private lifecycle uncertain; scratch retained until disposable VM deletion: $scratch" >&2
    exit 1
  fi
  if ! python3 -I - "$scratch" <<'PY'
import os, pathlib, shutil, stat, sys
p=pathlib.Path(sys.argv[1])
s=p.lstat()
if not (p.parent == pathlib.Path("/tmp") and
        p.name.startswith("nexus-bound-diag.") and
        p.resolve() == p and s.st_uid == 0 and
        stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o700):
    raise RuntimeError("refusing to clean unexpected scratch path")
shutil.rmtree(p)
PY
  then
    rc=1
  fi
  exit "$rc"
}
trap cleanup_scratch EXIT
trap 'interrupt 143' TERM
trap 'interrupt 130' INT
trap 'interrupt 129' HUP
mkdir -m 700 "$scratch/home" "$scratch/config" "$scratch/cache" "$scratch/data"

# There is no host routing/qdisc/module operation: /run is made writable only
# after entering a private mount namespace; all veth are created in owned netns.
# Start with a clean environment to exclude host Nexus identities/proxies.
set +e
env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
  HOME="$scratch/home" TMPDIR="$scratch" XDG_CONFIG_HOME="$scratch/config" \
  XDG_CACHE_HOME="$scratch/cache" XDG_DATA_HOME="$scratch/data" \
  PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
  NEXUS_BOUND_DIAG_PARENT_MNT="$parent_mnt" NEXUS_BOUND_DIAG_PARENT_PID="$parent_pid" \
  NEXUS_BOUND_DIAG_PARENT_NET="$parent_net" \
  unshare --mount --net --pid --fork --kill-child=KILL --mount-proc --propagation private -- bash -euo pipefail -c '
    [[ $(readlink /proc/self/ns/mnt) != "$NEXUS_BOUND_DIAG_PARENT_MNT" ]]
    [[ $(readlink /proc/self/ns/pid) != "$NEXUS_BOUND_DIAG_PARENT_PID" ]]
    [[ $(readlink /proc/self/ns/net) != "$NEXUS_BOUND_DIAG_PARENT_NET" ]]
    [[ $$ == 1 ]]
    umask 077
    # Publish an atomic nonce marker before any fixture-specific work.
    ready_marker=$4
    nonce=$5
    printf "%s\n%s\n%s\n%s\n" "$nonce" "$(readlink /proc/self/ns/mnt)" "$(readlink /proc/self/ns/pid)" "$(readlink /proc/self/ns/net)" > "$ready_marker.tmp"
    mv -- "$ready_marker.tmp" "$ready_marker"
    mount -t tmpfs -o size=16M,mode=0755,nosuid,nodev tmpfs /run
    [[ $(findmnt -n -o FSTYPE --mountpoint /run) == tmpfs ]]
    mkdir -m 0755 /run/netns
    # Capability preflight: exclusively owned throwaway namespace and veth.
    probe="nxbp$(tr -d "-" </proc/sys/kernel/random/uuid | cut -c1-8)"
    probe_created=0
    cleanup_probe() {
      local rc=$?
      if (( probe_created )); then
        local probe_pids
        probe_pids=$(ip netns pids "$probe") || return 1
        [[ -z "$probe_pids" ]] || return 1
        ip netns del "$probe" || return 1
      fi
      return "$rc"
    }
    trap cleanup_probe EXIT
    ip netns add "$probe"
    probe_created=1
    ip -n "$probe" link set lo up
    ip -n "$probe" link add nxp-a type veth peer name nxp-b
    ip -n "$probe" link set nxp-a up
    ip -n "$probe" link set nxp-b up
    ip -n "$probe" link show nxp-a
    probe_pids=$(ip netns pids "$probe")
    [[ -z "$probe_pids" ]]
    ip netns del "$probe"
    probe_created=0
    remaining=$(ip netns list)
    if grep -Eq "^$probe([[:space:]]|$)" <<<"$remaining"; then
      echo "Owned capability probe namespace remains" >&2
      exit 1
    fi
    trap - EXIT
    echo PRIVATE_NETNS_VETH_PREFLIGHT_PASS
    echo KERNEL_QDISC_NOT_RUN
    mode=$1
    tools=$2
    cli=$3
    "$cli" --version
    if [[ "$mode" == owner || "$mode" == both ]]; then
      timeout --signal=TERM --kill-after=60s 240s python3 "$tools/drive_bound_owner_acceptance.py" "$cli"
    fi
    if [[ "$mode" == paced || "$mode" == both ]]; then
      timeout --signal=TERM --kill-after=60s 240s python3 "$tools/drive_bound_paced_acceptance.py" "$cli"
    fi
  ' nexus-bound-diag "$mode" "$tools_dir" "$cli" "$ready_marker" "$nonce" &
launcher_pid=$!
wait "$launcher_pid"
rc=$?
launcher_pid=
set -e
exit "$rc"
