# Supplemental local-owner F1.1 product gates

This addendum is for the manual Linux owner-bound directory primitive described in
`drive_bound_diagnostic.md`. It adds no production runtime, CI workflow, remote
Agent permission, public networking, or automatically trusted HTTPS origin.

## Actual isolated development evidence

The retained Linux candidate CLI `nexus 0.6.13` had native SHA-256
`c71232b7ff3b73991443ef00922bde20bbf2a548ff78545fcc4627e58f3b88d2`
(F1/F1.1 runtime tree `821abf95a8c93551617ad8303df62a12fb2d078f`;
corrected diagnostic-only tree `bad4e3836a681d4e14aa69d98fe722cddb624e50`).
It was reused and its exact native SHA and four runtime library hashes were
verified again in each disposable VM, without rebuilding. The isolated wrapper's
corrected pidfd-based private PID1 stop/reap path and normal exit were previously
tested. The following additional supplemental fixtures were run separately under
that same reviewed wrapper. Each guest was deleted and its temporary authority
revoked. These are bounded development observations, not a release or CI PASS.

### Ordinary owner with no capabilities

A dedicated unused UID/GID 30000 (checked against the guest's passwd, group and
process records), real/effective/saved/filesystem IDs all 30000, no supplementary
groups, all five capability masks zero (inherit/permitted/effective/bounding/
ambient) and NoNewPrivs=1. Owner-private profile mode 0700 and policy mode 0600.
No capability was granted to the ordinary CLI. On that particular test kernel,
ordinary `SO_BINDTODEVICE` set and readback succeeded for IPv4 and IPv6.

| Case | Actual CLI exit | Observed RX nx-a / nx-b | Result |
|---|---:|---:|---|
| Authorized IPv4 HTTP | 0 | 263451 / 0 | 262144 verified payload bytes |
| Authorized IPv6 HTTP | 0 | 263835 / 0 | 262144 verified payload bytes |
| Policy removed before invocation | 105 | 0 / 0 | Denied; no origin request; old destination kept |
| Profile filesystem owner changed before invocation | 105 | 0 / 0 | Denied; no origin request; old destination kept |
| Enrolled daemon stopped before invocation | 105 | 0 / 0 | Denied; no origin request; old destination kept |
| Self-signed numeric-IP HTTPS | 107 | 1626 / 0 | TLS handshake rejected; no HTTP payload or publish |

The authorized IPv4 receipt recorded interface nx-a, local
`192.0.2.1:54978`, peer `192.0.2.2:18881`; IPv6 local
`[2001:db8:1::1]:56246`, peer `[2001:db8:1::2]:18883`.
Both files matched SHA-256
`bb3e33f79554205c650b0e8ae7d3e85a99c1e105854dd6b56fc27b1d2d91bf0d`
and exact pinned snapshot
`b45064314bc2756039d6840154dc2ecd8788b5a5f87727b5582d3f151ef065c5`.
The unchanged file was reused; empty directory and original contents remained
on denial. The HTTPS origin explicitly logged certificate unknown, not a
successful TLS session; the small RX was handshake traffic, not file data.
Trust was not modified. Profile ownership was restored in the test. An
ordinary user's OS permissions on a different kernel may disallow binding; fail
closed in that case, not an instruction to elevate privileges.

### Live enrolled-owner change and one-shot policy semantics

A separate fixture used the same ordinary credential shape and two genuinely
independent, privately initialized temporary loopback-only daemons A and B.
Actual Status confirmed their NodeIds were distinct. For each controlled HTTP
arm the origin sent 8192 payload bytes, flushed and waited on a latch; actual
receiver RX was observed before changing the temporary control socket pathname.
Both owned socket inodes were verified, the A/B path swap was performed only
within that isolated user profile, and Status at A's previous pathname was
verified to report B. The socket entries and A/B Status were restored afterward.
These are test-only owned identities, not any enrolled user network.

| Arm | First-latch RX nx-a / nx-b | Final RX nx-a / nx-b | Actual outcome |
|---|---:|---:|---|
| Single-file final publish after live A→B switch | 8707 / 0 | 263649 / 0 | Exit 107, `bound egress owner not current`, no report, full old directory/history kept |
| Serial next-file attempt after live A→B switch | 8665 / 0 | 263437 / 0 | Exit 107, second file's HTTP/Workspace attempts rejected, no second origin request/payload, full old directory/history kept |
| Policy unlinked during already accepted invocation, owner remains A | 8665 / 0 | 263475 / 0 | Exit 0, 262144 verified bytes, unchanged file reused |
| New invocation after same policy unlink | n/a | 0 / 0 | Exit 105, no report/no origin request, old directory kept |

Origin log contains exactly the three first-path requests and completed
262144-byte bodies, each with the same payload SHA above. The later second path
and new post-unlink invocation had no request or payload. Bytes already
downloaded before or after the owner change are expected; the protection is the
check before the next HTTP attempt and before publication, not cancellation of
bytes already in flight. The in-flight policy unlink success receipt recorded
nx-a local `192.0.2.1:32924`, peer `192.0.2.2:18881`, and snapshot
`7831cee72ef77f63a92155cfa9d67d7e872c40af0e447862f1a2c0bc3d4e39e2`.

This makes a product boundary explicit: a local owner explicitly approves one
invocation and the validated policy bytes are read once. Removing that file
rejects future invocations; it is **not instant revocation of a running grant**.
The runtime checks the live enrolled NodeId/status before staging and each HTTP
attempt, and once more after verified bodies before publication. It is not a
continuous monitoring/atomic revocation fence; owner changes between the last
check and rename remain outside the current same-UID local-owner trust model.
If instantaneous cancellation is required, design and verify an explicit
policy generation/lease, cancellation and final publication fence rather than
calling the observed single-invocation snapshot behavior a defect.

The previous all-sources-fail supplemental isolated test also observed both
corrupt sources each send 262144 bytes (same corrupt SHA-256
`0b964b7dacd72016044040b2af5442cad16eec0317b406e41327313dc9eae4c6`),
actual RX263451/263319, exit107 with no report, and old destination, unchanged
file, empty directory and history preserved. No successful state is published
when every eligible source fails verification.

## Source-only reusable test adapter

**The adapter and parameterized fixture integration introduced with this
addendum are NOT_RUN end-to-end yet.** The actual runs above used the
predecessor fixtures staged privately with the reviewed wrapper and an exact
fixed binary hash; this adapter only exposes the same test behaviors with an
explicit candidate SHA parameter and root-owned, disposable fixture staging.
Review and run on the actual current candidate before treating it as new
repository test evidence.

Inside an explicitly authorized **disposable isolated Linux VM**, not a host
or ordinary user computer, with Python 3.11+, Bash, GNU utilities, util-linux
(`setpriv`, `unshare`, `findmnt`), iproute2, and a runnable reviewed native CLI:

```sh
# Replace with an independently verified candidate SHA-256, not a guess.
EXPECTED_SHA=<exact-reviewed-candidate-sha256>
sudo python3 tools/drive_bound_product_gates.py --isolated-disposable-vm \
  nonroot /absolute/path/to/nexus "$EXPECTED_SHA"
sudo python3 tools/drive_bound_product_gates.py --isolated-disposable-vm \
  inflight /absolute/path/to/nexus "$EXPECTED_SHA"
```

Direct fixture invocation and Python optimized mode are rejected; the adapter
starts Bash with a clean fixed environment. Each mode is independent, uses the corrected private lifecycle wrapper's owner
entry with a supplemental fixture copy in root-owned scratch, and does not
modify existing repo fixtures. The adapter chooses an unused numeric UID/GID
without creating accounts or granting privileges, then the actual fixture drops
all capabilities/groups and asserts the credentials. Dedicated user-owned
scratch, synthetic payloads and explicitly owned network namespaces are used.
The optional IPv6 listener route and synthetic TLS server only run if those
capabilities are genuinely available; missing capability is explicitly NOT_RUN.
Ordinary owner binding unavailable must fail closed; do not use root or grant
capabilities to make its positive case pass. Latches are bounded, socket identity
ambiguity fails closed, wrapper/PID descendant and scratch cleanup are checked;
retain owned scratch and discard the disposable VM if any cleanup proof fails.
Known private PID/starttime identities, including a zombie with no namespace
link, count as residual until gone. Do not rerun a failed case
without addressing the exact cause.

## Remaining product and formal gates

- Required CI and legacy Linux modes/default JSON, generic CLI, Android private
  download/registered HTTPS and Windows/Android cross-compile on the current
  reviewed base are not yet proven by the isolated runs.
- Numeric-IP HTTPS with a valid trusted certificate **positive** remains
  NOT_RUN. Production uses an embedded WebPKI root set, not an arbitrary OS
  trust store. Successful numeric-IP HTTPS requires an authorized valid chain
  with the exact IP-address SAN under those roots. No such approved certificate
  material was provided. Do not disable verification, install global CAs, or
  contact external origins to obtain one.
- Physical independent/shared bottleneck cross-machine performance and kernel
  qdisc shaping remain NOT_RUN. Prior application-body-pacing ABBA is
  CONTROLLED_DIAGNOSTIC_ONLY, not a physical or universally faster-sync claim.
  These additional product gates are correctness/authority tests, not
  performance benchmarks or evidence of instant policy revocation.
