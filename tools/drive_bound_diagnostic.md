# Experimental Linux owner-bound Workspace directory delivery

The F1 and F1.1 changes introduce a **manual, opt-in, local owner** primitive.
This is not a general-purpose multipath downloader or a remote Agent capability.
The default Workspace delivery command, commit/sync, Android private downloads
and their ordinary source-selection behavior are not intentionally changed.

## Owner operation

On Linux, the owner must select the exact pinned Workspace snapshot, eligible
HTTP sources, and local interface/peer for every eligible route. A source
manifest is not an authorization. The separately owned private policy file is
required, and `--approve-bound-egress` must be explicit on each invocation.

For illustration, after creating a Workspace `demo`, committing the files, and
obtaining the pinned content ID using
`nexus drive ls demo:/payload --at "$COMMIT"`, construct the following two
JSON files. Replace all uppercase placeholders with the actual immutable
commit/content IDs, numeric origin URL/port and real local interface. The
example documentation addresses are not public download servers.

`sources.json` (one manifest entry per eligible file; additional exact
HTTP sources may be listed in its array):

```json
{
  "payload": [
    {
      "kind": "http",
      "locator": "http://192.0.2.2:18881/content",
      "content": "CONTENT_ID"
    }
  ]
}
```

In the owner's existing private Nexus data directory (the same profile used by
the daemon/CLI), create `bound-egress-demo-policy.json`:

```json
{
  "version": 1,
  "workspace": "demo:/",
  "snapshot": "COMMIT_ID",
  "routes": [
    {
      "id": "payload-a",
      "file": "payload",
      "content": "CONTENT_ID",
      "url": "http://192.0.2.2:18881/content",
      "interface": "eth1",
      "endpoint": "192.0.2.2:18881"
    }
  ]
}
```

The policy belongs to the **local owner**, not the remote origin or an Agent.
The actual profile directory must be owner-private mode 0700; the policy must
be a regular file owned by that same owner, mode 0600, one hard link, and at most
64 KiB. Use a simple policy ID; avoid symlinks, shared directories and
privilege escalation solely to make delivery succeed. Ensure your current
operating-system permissions allow binding the approved interface. This
experimental entry is unavailable through generic remote/Agent control.

Example invocation with the actual profile:

```sh
nexus --data-dir "$NEXUS_PROFILE" drive deliver-bound demo:/ "$DEST" \
  --at "$COMMIT" --sources "$SOURCES" --policy demo-policy \
  --approve-bound-egress --json
```

Optionally use `--from "$BASELINE_COMMIT"` for verified reuse of an existing
baseline. The destination is staged and atomically published only after
verification. The source/policy set must match the exact eligible file routes
after donor reuse: absent, mismatched or additional routes are not grants.
There is no unbound HTTP, Workspace/CAS source fallback, DNS lookup, redirect,
ambient proxy, embedded credentials, query/fragment, or an unapproved alternate port in
strict mode. A literal IP allowed by the strict peer policy is required; HTTP
provides content verification but not transport confidentiality. HTTPS uses
normal certificate validation for the numeric IP (no hostname override,
certificate bypass or custom pin). Not all IPv6/HTTPS runtime cases have yet
been exercised.

Choose one execution mode:

- Serial: `--jobs 1` (default), without `--parallel-body-budget-mib`.
- Concurrent eligible files: `--jobs 2 --parallel-body-budget-mib 1` (example
  for the small diagnostic payloads; size the bounded body budget for your
  approved workload). A budget is required for jobs greater than one and
  rejected for jobs equal to one.
- Source racing: `--race` instead of concurrent jobs. Racing and jobs greater
  than one are mutually exclusive.

This version caps eligible routes at 256 and individual file bodies at 128 MiB.
It does not associate the same URL with several NICs, discover origins or
automatically select networks. It does not provide Android/5G binding, a
cloud-drive adapter, compression or general bandwidth scheduling. The owner
authority is checked at defined execution boundaries including before attempts
and publication; trusted same-UID policy changes and host/network-administration
changes are outside the threat model. This is not a continuous or atomic
revocation monitor.

A successful strict JSON report includes `bound_egress_receipts` for verified
winning files, with `path`, `route_id`, `interface`, `local`, `peer`,
`verified_bytes` and `elapsed_ms`. These are observations of the approved socket
binding/readback, socket addresses and verified content. They do not alone
prove independent physical links or a throughput improvement. Normal delivery
reports omit this optional strict receipt field.

## Reproduce the controlled diagnostic (explicit opt-in)

**Do not run the following on a production node, the host of other workloads,
or an ordinary user machine.** Use a newly provisioned disposable isolated
Linux VM, with the test operator controlling root inside that VM and the
mount/network/PID namespace and veth capabilities available. No external peers,
production credentials, live Workspace data, host networking rules, module
installation/loading, or kernel qdisc changes are requested by the script.
Do not elevate capabilities, alter the host, or weaken isolation to make it
work. If preflight fails, stop and report its exact error; a missing capability
is not a passing test. Root is required here to create test-only namespaces;
the product's ordinary non-root behavior is a separate acceptance gate.

Prerequisites: Bash, Python 3.9+ with Linux pidfd support, GNU core utilities, util-linux
(`unshare`, `findmnt`), iproute2 (`ip`), and the exact native Linux CLI under
test with its normal runtime libraries. Build or obtain it separately.
Run from the candidate repository, on the exact reviewed F1+F1.1 tree:

```sh
# Optional build, only in the already authorized isolated development VM:
cargo build --locked -p nexus-cli --bin nexus
# Check the exact candidate binary identity (record its SHA with the result):
sha256sum target/debug/nexus
# No default CI, release, or deployment actions are performed:
sudo bash tools/drive_bound_diagnostic.sh --isolated-disposable-vm both \
  "$(realpath target/debug/nexus)"
```

Use `owner` or `paced` instead of `both` for the individual diagnostics;
each fixture is capped at 240 seconds plus up to 60 seconds for termination/cleanup.
The launcher creates one root-owned mode-0700 scratch tree under /tmp and
scrubs ambient credentials/proxy settings. It enters private mount, initial network and PID namespaces (with a private
/proc), and privately mounts a temporary /run. The disposable PID namespace
leader terminates its remaining tasks on exit, including hard timeout or
interruption. On interruption, a nonce and exact namespace/PID identity marker
lets the wrapper stop the exact private PID1 via a pidfd while its direct
unshare parent remains alive to reap it. If no lifecycle proof is available,
kill-child is an emergency failure-only fallback; scratch is retained until
the disposable VM is discarded, never reported as successful cleanup. It tests the ability to create a uniquely
owned network namespace and veth, then creates fixture-specific receiver and
origin namespaces. Both numeric synthetic HTTP endpoints are on isolated
veth only. No routes, interface configuration or netns names on the VM's
initial network namespace are modified. The fixture daemon uses a temporary
identity in receiver loopback mode. Owned namespaces are explicitly checked for live PIDs before deletion,
then verified absent, and the root-owned scratch is removed. A surviving
process or a cleanup error is
a failed diagnostic; discard the disposable VM if cleanup cannot be confirmed.
The wrapper checks the parent mount, PID and network namespace identities
and original /run mount unchanged. Interrupted tests fail; their private PID
namespace is torn down even if a child escaped a fixture's ordinary timeout. It never runs `tc` or invokes a module loader. Kernel qdisc shaping is
explicitly **NOT_RUN**. The private namespace guard prevents accidental direct
fixture use; it is not a boundary against a malicious root administrator.

### Owner cases

`drive_bound_owner_acceptance.py` drives the actual local CLI with synthetic
versioned files. It checks parallel jobs across both veth, verified reuse,
unchanged history and empty directory, corrupt-source fallback, stalled-source
fallback, missing interface/source policy, missing policy route, unsafe
policy file permissions, missing owner approval and rejected Agent identity.
It records actual RX counters and verified endpoint/interface receipts.
Denied cases must return their exact expected nonzero status, emit no
success JSON, preserve the baseline and have less than 10% of a body on
either test interface; the prior tested candidate observed zero RX in all
five deny cases. The stalled-origin log must show exactly one losing origin with observed
EOF (`cancelled_eof: true`) before the overall owner diagnostic emits PASS;
command success alone is not enough. It also requires exactly one observed
corrupt-source body of the expected wrong hash from the approved origin.

### Paced directory cases

`drive_bound_paced_acceptance.py` uses the same 256 KiB synthetic content on
each of two files, the same pinned snapshot and baseline, exact explicit
source routes, and a 65,536 B/s application **body** pacer. Eight real CLI
trials, ABBA (jobs 1, 2, 2, 1) in each group:

1. independent: one application limiter per numeric endpoint;
2. shared: one equivalent limiter for both numeric endpoints.

Each trial checks the same 524,288 verified payload bytes, per-file SHA and
route receipts, actual interface RX growth, origin request/overlap and reuse
of the unchanged file, empty directory and unchanged commit history. Serial
requests must not overlap, and concurrent requests must overlap. The two
actual CLI parameter shapes are preflighted with missing approval before any
timed arm. The shared origin `scheduled_total` is cumulative limiter bytes,
not a separate per-origin traffic count. Use the actual interface counters and
per-file receipts for byte evidence. The script reports per-arm timings and
group medians/ratios; it does not pass/fail on an arbitrary speedup target.
Report both groups, including the case with little/no improvement. Do not
generalize two repetitions to all workload sizes.

Every result is labelled `CONTROLLED_DIAGNOSTIC_ONLY`. These are real HTTP
connections and per-interface counters, paced at application level in one
isolated VM. They are not kernel link shaping, across-device measurements,
physical independent NIC or cellular/Wi-Fi performance evidence.

## Earlier evidence and release gates

The predecessor fixtures used the exact native candidate formed from base
`ba738a44a7114d3ff5a4d0cc67a56c82e093ca7f` plus the two reviewed patches
(tree `821abf95a8c93551617ad8303df62a12fb2d078f`). The CLI native SHA-256 was
`c71232b7ff3b73991443ef00922bde20bbf2a548ff78545fcc4627e58f3b88d2`.
Three focused Rust units, eight owner cases, four isolated Rust HTTP route
cases and eight paced owner CLI trials passed on that candidate. Prior paced
serial/concurrent medians: independent 8.098/4.048 seconds (2.0004x);
shared 8.091/8.011 seconds (1.0100x). Same snapshot and verified bytes in
every arm. At the prior isolated VM kernel, TBF was unavailable; that is not
a failure of the application-layer diagnostic and not a kernel-shaping PASS.
These are archived development observations, not an assertion that the
repository companion wrapper has already run in CI.

**Still NOT_RUN for this feature:** ordinary non-root owner/profile and actual
OS binding permissions; true owner/profile change before first dial or
publication; invalid/replaced interface while operating; IPv6 and numeric
HTTPS with appropriate certificate/negative behavior; all eligible routes
fail and destination preservation/no publish. Also run existing Linux default
delivery modes/JSON, generic CLI, Android private download/registered HTTPS
and Windows/Android cross-compile and required CI on the current reviewed
base. Kernel qdisc/netns on a suitable isolated test host and independently
verified physical/cross-machine independent/shared bottleneck comparison are
required before a general faster-sync product claim. No automatic live
deployments or merge approval are implied by this diagnostic.
