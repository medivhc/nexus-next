#!/usr/bin/env python3
"""R261: real local daemon/CLI worker receipts, no production identity or network."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from drive_delivery_two_nodes import Node, until

CAP = "job-fixture"
PAYLOAD = "synthetic-worker-input"


def require(value, label):
    if not value:
        raise RuntimeError(label)


def submit(node, key):
    row = node.cli("job", "submit", CAP, "--input", PAYLOAD, "--idempotency-key", key, "--ttl", "5m")
    require(row["status"] == "queued" and row["attempts"] == 0, "submit did not return queued")
    return row["id"]


def status(node, job_id, state, attempt, error=None):
    row = node.cli("job", "status", job_id)
    require(row["id"] == job_id and row["status"] == state and row["attempts"] == attempt, "unexpected job state")
    if error:
        require(row["error"]["code"] == error, "unexpected job error")
    return row


def worker(node, command, lease="60s", binary=None):
    prefix = node.prefix if binary is None else [str(binary), *node.prefix[1:]]
    return subprocess.run([*prefix, "job", "work", CAP, "--worker", "fixture-worker",
                           "--lease", lease, "--once", "--", *command],
                          cwd=node.root, env=node.env, stdin=subprocess.DEVNULL,
                          capture_output=True, timeout=35, check=False)


def mark_command(marker, delay=0, code=0):
    return [sys.executable, "-c", (
        "import pathlib,sys,time; "
        "p=pathlib.Path(sys.argv[1]); "
        "f=p.open('a'); f.write('x'); f.close(); "
        "time.sleep(float(sys.argv[2])); "
        "sys.stdout.write(sys.stdin.read()); "
        "sys.exit(int(sys.argv[3]))"
    ), str(marker), str(delay), str(code)]


def one_version(binary, root):
    node = Node(binary, root, "job-fixture")
    with node.daemon("loopback"):
        node.cli("init", "--name", "job-fixture", "--skip-recovery-check")
        success = submit(node, "success")
        mark = root / "success-marker"
        p = worker(node, mark_command(mark))
        require(p.returncode == 0 and mark.read_text() == "x", "normal worker failed or ran twice")
        status(node, success, "succeeded", 1)
        result = node.cli("job", "result", success)
        require(result["result_text"] == PAYLOAD, "result content mismatch")

        failed = submit(node, "failure")
        mark = root / "failure-marker"
        p = worker(node, mark_command(mark, code=4))
        require(p.returncode != 0 and mark.read_text() == "x", "nonzero child reported success")
        status(node, failed, "failed", 1, "exit_4")

        long_job = submit(node, "renewed")
        long_mark = root / "renewal-marker"
        p = worker(node, mark_command(long_mark, delay=7), lease="3s")
        require(p.returncode == 0 and long_mark.read_text() == "x", "long job did not renew its lease")
        status(node, long_job, "succeeded", 1)
        require(node.cli("job", "result", long_job)["result_text"] == PAYLOAD, "renewed result mismatch")

        expired = submit(node, "expired")
        mark = root / "expiry-marker"
        # A real daemon outage during execution, not an artificial sleep with
        # heartbeat disabled, is the negative renewal case.
        started = subprocess.Popen([*node.prefix, "job", "work", CAP, "--worker", "fixture-worker",
                                    "--lease", "3s", "--once", "--", *mark_command(mark, delay=12)],
                                   cwd=node.root, env=node.env, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 6
            while (not mark.exists() or mark.read_text() != "x") and started.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
            require(mark.exists() and mark.read_text() == "x", "worker never started")
        except BaseException:
            started.kill()
            started.communicate(timeout=5)
            raise
    # Daemon has actually been stopped by the context manager.
    try:
        started.communicate(timeout=15)
        require(started.returncode != 0 and mark.read_text() == "x", "lost heartbeat reported success")
    finally:
        if started.poll() is None:
            started.kill()
            started.communicate(timeout=5)
    # Ensure the authority's last possible 3s lease has elapsed.
    time.sleep(3.2)
    with node.daemon("loopback"):
        status(node, success, "succeeded", 1)
        status(node, failed, "failed", 1, "exit_4")
        status(node, long_job, "succeeded", 1)
        status(node, expired, "failed", 1, "outcome_unknown")
        require(node.cli("job", "result", success)["result_text"] == PAYLOAD, "restart lost result")
        worker(node, mark_command(mark))
        require(mark.read_text() == "x", "restart repeated ambiguous job")
    print("PASS: real local worker success, failed exit, renewed long task, lost heartbeat, no duplicate, restart")


def remote_owner_replacement(binary, root):
    # Three fresh data dirs on the same host. No public relay, real daemon
    # RPC, no production identity or network. Reuse display name, not key.
    authority = Node(binary, root / "authority", "job-authority")
    original = Node(binary, root / "original", "job-owner")
    replacement = Node(binary, root / "replacement", "job-owner")

    def join(client):
        code = client.cli("join", budget=90)["code"]
        authority.cli("device", "approve", code, "--name", client.name, budget=90)
        until("remote job authority reachable",
              lambda: client.cli("status", authority.name, budget=5).get("online"), seconds=60)

    def remote_submit(client):
        return client.cli("job", "submit", authority.name + "/" + CAP,
                          "--input", PAYLOAD, "--idempotency-key", "same-key", "--ttl", "5m")

    with authority.daemon("loopback"):
        authority.cli("init", "--name", authority.name, "--skip-recovery-check")
        with original.daemon("loopback"):
            join(original)
            first = remote_submit(original)
            require(first["status"] == "queued" and first["attempts"] == 0, "remote task not queued")
            require(first["owner"].startswith("v2:") and ":device:" in first["owner"], "unstable remote owner")
            require(remote_submit(original)["id"] == first["id"], "remote same-key retry produced another job")
            authority.cli("device", "revoke", original.name)
            revoked = status(authority, first["id"], "failed", 0, "owner_unverified")
            require(revoked["owner"] == first["owner"], "revoked task was reassigned")

        with replacement.daemon("loopback"):
            join(replacement)
            # Reusing the display name does not grant access to the old task.
            denied = subprocess.run([*replacement.prefix, "job", "status", first["id"],
                                     "--node", authority.name, "--json"], cwd=replacement.root,
                                    env=replacement.env, capture_output=True, timeout=35, check=False)
            require(denied.returncode == 105 and json.loads(denied.stderr)["error"] == "denied",
                    "replacement device was not denied old task")
            second = remote_submit(replacement)
            require(second["id"] != first["id"] and second["owner"] != first["owner"],
                    "same name/key reused revoked task identity")
            require(second["status"] == "queued" and remote_submit(replacement)["id"] == second["id"],
                    "replacement receipt is not stable")
            marker = authority.root / "remote-owner-marker"
            p = worker(authority, mark_command(marker))
            require(p.returncode == 0 and marker.read_text() == "x", "remote worker did not execute exactly one normal attempt")
            status(authority, second["id"], "succeeded", 1)
            result = replacement.cli("job", "result", second["id"], "--node", authority.name)
            require(result["result_text"] == PAYLOAD, "remote result mismatch")
            status(authority, first["id"], "failed", 0, "owner_unverified")
            # Four maximum-sized local inputs overflow an unpaged response.
            # Same capability as the remote task verifies filtering precedes sizing.
            payload = authority.root / "max-input"
            payload.write_bytes(b"x" * (256 * 1024))
            local_ids = []
            for i in range(4):
                row = authority.cli("job", "submit", CAP, "--input-file", str(payload),
                                    "--idempotency-key", f"large-{i}", "--ttl", "5m")
                local_ids.append(row["id"])
            listing = subprocess.run([*authority.prefix, "job", "ls", "--capability", CAP, "--json"],
                                     cwd=authority.root, env=authority.env, capture_output=True,
                                     timeout=35, check=False)
            require(listing.returncode != 0 and "单帧上限" in listing.stderr.decode(),
                    "oversized local listing did not return explicit frame-limit error")
            remote_listing = json.dumps(replacement.cli("job", "ls", "--node", authority.name,
                                                         "--capability", CAP))
            require(second["id"] in remote_listing and all(i not in remote_listing for i in local_ids),
                    "remote list did not isolate owners before applying the limit")
            status(authority, local_ids[0], "queued", 0)
            # Metadata pages traverse every visible record without carrying
            # input/result data, even though the legacy list cannot encode them.
            collected = []
            cursor = None
            for _ in range(8):
                args = ["job", "ls-page", "--capability", CAP, "--limit", "2"]
                if cursor:
                    args += ["--cursor", cursor]
                page = authority.cli(*args)
                require(page["schema"] == "nexus.job_page.v1" and len(page["jobs"]) <= 2, "bad page")
                for row in page["jobs"]:
                    require(set(row) == {"id", "capability", "status", "attempts", "created_at_ms",
                                         "updated_at_ms", "expires_at_ms"}, "page contains unexpected fields")
                    collected.append((row["created_at_ms"], row["id"]))
                cursor = page["next_cursor"]
                if not cursor:
                    break
            require(not cursor and collected == sorted(set(collected)), "page ordering/repetition")
            require(set(i for _, i in collected) == set(local_ids + [first["id"], second["id"]]),
                    "local metadata pages omitted tasks")
            page = replacement.cli("job", "ls-page", "--node", authority.name, "--capability", CAP, "--limit", "1")
            require([j["id"] for j in page["jobs"]] == [second["id"]] and page["next_cursor"] is None,
                    "remote page disclosed another owner")
            remote_payload = replacement.root / "max-input"
            remote_payload.write_bytes(payload.read_bytes())
            remote_ids = []
            for i in range(4):
                row = replacement.cli("job", "submit", authority.name + "/" + CAP, "--input-file",
                                      str(remote_payload), "--idempotency-key", f"remote-large-{i}", "--ttl", "5m")
                remote_ids.append(row["id"])
            collected = []
            cursor = None
            for _ in range(8):
                args = ["job", "ls-page", "--node", authority.name, "--capability", CAP, "--limit", "2"]
                if cursor:
                    args += ["--cursor", cursor]
                page = replacement.cli(*args)
                require(len(page["jobs"]) <= 2, "remote page overflow")
                collected.extend((j["created_at_ms"], j["id"]) for j in page["jobs"])
                cursor = page["next_cursor"]
                if not cursor:
                    break
                if len(collected) == 2:
                    wrong_scope = subprocess.run([*authority.prefix, "job", "ls-page", "--capability", CAP,
                                                  "--cursor", cursor, "--json"], cwd=authority.root,
                                                  env=authority.env, capture_output=True, timeout=35, check=False)
                    require(wrong_scope.returncode != 0 and json.loads(wrong_scope.stderr)["error"] == "invalid_input",
                            "remote cursor accepted with local scope")
            require(not cursor and collected == sorted(set(collected)) and
                    set(i for _, i in collected) == set(remote_ids + [second["id"]]), "remote page traversal mismatch")
            print("PASS: metadata pages traverse oversized local/remote lists in order, remote pages isolate owners")
            print("PASS: oversized legacy list rejected, remote ownership filter preserved, task status intact")
    print("PASS: real remote owner replacement, same-key isolation, revoked queued job quarantined, new owner result")


def quota_saturation(binary, root):
    # Ordinary direct mode must retain the existing count-only contract.
    default_node = Node(binary, root / "default", "quota-default")
    with default_node.daemon("loopback"):
        default_node.cli("init", "--name", default_node.name, "--skip-recovery-check")
        require("experimental job admission budget enabled" not in (default_node.root / "daemon.log").read_text(errors="replace"),
                "default daemon unexpectedly enabled experimental budget")
        payload = default_node.root / "max-input"
        payload.write_bytes(b"x" * (256 * 1024))
        default_ids = []
        for i in range(32):
            row = default_node.cli("job", "submit", CAP, "--input-file", str(payload),
                                   "--idempotency-key", f"default-{i}", "--ttl", "5m")
            default_ids.append(row["id"])
        require(len(set(default_ids)) == 32, "default admission changed with experimental quota")
    print("PASS: default direct queue accepts 32 max-size inputs without opt-in")

    # Only the explicit startup flag enables the experimental policy.
    node = Node(binary, root / "opt-in", "quota-fixture")
    flags = ["--job-admission-budget"]
    def expect_rejected():
        p = subprocess.run([*node.prefix, "job", "submit", CAP, "--input-file", str(payload),
                            "--idempotency-key", "quota-31", "--ttl", "5m", "--json"],
                           cwd=node.root, env=node.env, capture_output=True, timeout=35, check=False)
        diagnostic = p.stderr.decode("utf-8", errors="replace")[:512]
        print(f"quota synthetic rejection exit={p.returncode} stderr={diagnostic!r}", flush=True)
        require(p.returncode == 106, "quota must return the structured InvalidState exit")
        error = json.loads(p.stderr)
        require(error["error"] == "invalid_state" and "所有者字节" in error["message"],
                "quota admission did not return structured owner-limit error")

    with node.daemon("loopback", daemon_args=flags):
        node.cli("init", "--name", node.name, "--skip-recovery-check")
        require("experimental job admission budget enabled" in (node.root / "daemon.log").read_text(errors="replace"),
                "opt-in daemon did not announce budget enablement")
        payload = node.root / "max-input"
        payload.write_bytes(b"x" * (256 * 1024))
        accepted = []
        for i in range(31):
            row = node.cli("job", "submit", CAP, "--input-file", str(payload),
                           "--idempotency-key", f"quota-{i}", "--ttl", "5m")
            accepted.append(row["id"])
        expect_rejected()
    with node.daemon("loopback", daemon_args=flags):
        require("experimental job admission budget enabled" in (node.root / "daemon.log").read_text(errors="replace"),
                "restart lost experimental budget opt-in")
        expect_rejected()
        retry = node.cli("job", "submit", CAP, "--input-file", str(payload),
                         "--idempotency-key", "quota-0", "--ttl", "5m")
        require(retry["id"] == accepted[0], "saturated retry changed accepted receipt")
        marker = node.root / "quota-worker-marker"
        p = worker(node, mark_command(marker))
        require(p.returncode == 0 and marker.read_text() == "x", "saturation prevented accepted job settling")
        page = node.cli("job", "ls-page", "--limit", "128", "--capability", CAP)
        require({j["id"] for j in page["jobs"]} == set(accepted) and page["next_cursor"] is None,
                "quota admission silently evicted or added records")
        end = [j for j in page["jobs"] if j["status"] == "succeeded"]
        require(len(end) == 1, "expected a settled accepted task")
        result = node.cli("job", "result", end[0]["id"])
        require(result["result_text"] == payload.read_text(), "max-size result lost under quota")
    print("PASS: explicit CLI quota threshold after restart, retained same-key retry, accepted max-size settlement, no eviction")


def old_compat(new, old, root):
    # Both directions use different fresh data dirs, no unsafe downgrade of a live store.
    for daemon_bin, worker_bin, label in ((new, old, "old-worker"), (old, new, "old-daemon")):
        node = Node(daemon_bin, root / label, "job-compat")
        marker = node.root / "must-not-run"
        with node.daemon("loopback"):
            node.cli("init", "--name", "job-compat", "--skip-recovery-check")
            job_id = submit(node, label)
            p = worker(node, mark_command(marker), binary=worker_bin)
            require(p.returncode != 0 and not marker.exists(), "incompatible worker executed a command")
            status(node, job_id, "queued", 0)
            if label == "old-daemon":
                page = subprocess.run([str(new), *node.prefix[1:], "job", "ls-page", "--json"],
                                      cwd=node.root, env=node.env, capture_output=True, timeout=35, check=False)
                require(page.returncode != 0 and b"nexus.job_list.v1" not in page.stdout,
                        "new paginated CLI silently downgraded on old daemon")
        print("PASS: " + label + " rejected before execution")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", type=Path, required=True)
    parser.add_argument("--legacy-old-bin", type=Path, help="only a release with jobs but no local V2 claim")
    args = parser.parse_args()
    if os.name != "posix":
        parser.error("this fixture needs a Unix local daemon")
    binary = args.bin.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="nx-job-e2e-") as tmp:
        root = Path(tmp)
        one_version(binary, root / "current")
        remote_owner_replacement(binary, root / "remote-owner")
        quota_saturation(binary, root / "quota")
        if args.legacy_old_bin:
            old_compat(binary, args.legacy_old_bin.resolve(strict=True), root / "compat")


if __name__ == "__main__":
    main()
