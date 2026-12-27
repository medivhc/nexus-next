# Actual registered HTTPS JNI diagnostic (disposable Android only)

This is a test harness, not a release or a new product API. The committed
production manifest, network security config and JNI/Java transport are unchanged.
The workflow creates a separate temporary Git worktree and adds an instrumentation
class and a single fixture-domain CA trust anchor to that disposable build only.
The CA is a local synthetic public certificate; private keys, APK and raw output
are never uploaded. The compiled adapter still calls SSLContext.getDefault,
requires HTTPS hostname and registered leaf match, and accepts no caller trust.

The host seeds a 32768-byte file at a pinned commit and then changes main. The
actual Android app enrolls and syncs the Workspace. Through the real source owner
UI and confirmation, five source IDs are independently registered for that
fixed path/commit. No HTTPS request is allowed during registration.

The diagnostic instrumentation restarts the saved-profile VPN via the existing
DUMP-protected Automation alias, verifies live owner access, resolves a unique
validated Wi-Fi handle, and reads the real running NexusVpnService object in
the same app process. Each task mints a fresh same-handle grant; no retries
after transfer begins. Actual JNI nativeDriveDownloadRegistered receives the
pinned owner profile FD, source ID/revision and path/commit, never an arbitrary URL.

| Task | Required proof |
| --- | --- |
| registered-good | Native receipt 32768 newly materialized bytes, correct on-disk content, private mode 0600; one TLS GET /pinned/P |
| registered-leaf | CA-valid alternate leaf handshake with zero app bytes, no content publication |
| registered-corrupt | Real TLS GET /pinned/C, independently checked manifest rejects changed body |
| registered-revoked | Owner revokes before start; no TLS request and no publication |
| registered-cancel | Real TLS GET /pinned/L, Java worker received >0 bytes, explicit task cancellation, terminal native failure and no publication |
| registered-wrong-profile | Synthetic copied registry in a different app-private inode, local owner socket alias connection demonstrated; native denial and no publication |

All six tasks must report terminal PASS, all native task scopes must close,
independent host disk assertions and exact fixture hit counts must pass. A
negative result's generic denial does not prove which internal check failed.
The copied-profile test can demonstrate local socket reachability and denial,
not a second real enrolled profile or malicious same-UID security. The positive
receipt and actual fixture bytes are needed to show this path did not use Cat.
Physical radio byte quotas and production service/profile generation ownership
are still outside this test; do not enable production source dispatch.

The only uploaded artifact is a fixed-schema inventory with terminal statuses,
byte count and allowlisted fixture counters. A setup failure retains NOT_RUN;
an actual failure remains FAIL. No user secrets, endpoint identities, raw logs
or APKs are uploaded. No release signing or production deployment.
