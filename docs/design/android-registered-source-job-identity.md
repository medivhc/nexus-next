# Registered Workspace job identity (bridge not yet enabled)

A registered-source task is different from an ordinary Workspace Cat task.
Android's local task record v2 persists mode, source ID and active revision in
addition to profile, path, fixed commit and job ID. Old unversioned records
without source fields restore as ordinary Workspace jobs. Unknown versions,
mixed mode/source fields and mismatched identity for the same job are rejected.
The actual Activity's registered-source recovery fails explicitly before dispatch
to the ordinary runner until the secure network bridge exists.

The native private job marker preserves the old Workspace marker byte-for-byte.
The source adapter must provide its registered identity; its marker includes
mode, source ID/revision, path and commit. A Cat invocation or a different
source ID cannot adopt that job, even if the partial bytes validate.
Every unpublished source stage requires a fresh adapter publication guard for
all staged content, including previously verified partial bytes from an earlier
failure or process death. Already-published immutable verified content stays
readable by the same job identity; no new network work is needed.

PinnedSourceAuthority owns the selected private profile FD, derives the live
owner from its control socket, resolves the exact registered ID/revision against
native pinned file metadata, and retains the registry lock when revalidating an
exact descriptor for publication. This is reused by the actual owner entry.
It does not by itself authorize a network: the future adapter still must
maintain a service/network generation, use cancellable scoped DNS, bind/protect
its socket, verify TLS against WebPKI plus the registered leaf fingerprint,
and hold both generation and registry guards during publication.
No external HTTPS transport or user-facing source-download action is enabled.

Acceptance extends real CLI registration with pinned-FD resolution, wrong
profile/commit and revocation denial; real Workspace metadata/native private
publication checks verify marker separation and fresh guard after a fully
staged denial. AOSP uses the actual download Activity, restoring a legacy local
record and a future-mode record from fixture setup; source recovery must fail
without Cat even when its file is accessible over Workspace.


## Platform publication guard prerequisite (no production transport)

The scoped network callback monitor now exposes one package-private synchronous
publication callback. It checks the exact task/grant under the same monitor as
loss, reclassification and close. The disposable fixture calls that boundary
at its existing final move and tests current, wrong-task, stale and closed
grants; this is not native filesystem publication or a new download feature.
A future JNI adapter must acquire native registry and task cancellation/budget
guards before entering this monitor, recheck deadline/owner and the exact
descriptor, then perform only the bounded synchronous verified Rust rename.
Do not acquire native registry/task locks or wait for other threads from inside
the monitor (deadlock risk), and never perform DNS, socket IO or read a source
there. Release guards in reverse order. The registered revision/bytes must
remain unchanged; network generation alone is not authority. The adapter must
also implement cancellable bounded DNS, TLS certificate fingerprint pinning,
byte budgets and close-on-cancel; this prerequisite does none of those and
leaves registered-source dispatch fail-closed. Callback observation is the
linearization boundary, not proof of instantaneous physical-link state.


### Native bridge review

The current Rust source adapter returns a Rust RAII publication guard. A Java synchronized callback cannot return that monitor as a live guard: returning from the method releases it. A future JNI adapter should use JNI MonitorEnter/MonitorExit (jni 0.21 lock_obj RAII on the attached thread) on the same WorkspaceNetworkScope object, then invoke checkTask reentrantly, and retain that guard from the exact native publication boundary through rename. It must acquire the pinned owner registry guard and task cancellation/budget guard first, never cross an await holding a JNI monitor, and explicitly check the monotonic job deadline immediately before rename rather than relying on tokio timeout to preempt synchronous filesystem operations. Do not pass raw callback pointers or Java-controlled destination paths. A JNI implementation is still NOT_RUN / not wired; the Java fixture exercises only the synchronized callback.

The real source registry rejects zero requests and binds one descriptor to one exact pinned file. An empty explicit-source tree now rejects before creating its job stage; ordinary metadata-only empty directory download still works. The abstract fake adapter can accept a vacuous batch, so the real-world fixture regression verifies this rejection at the core boundary, not just the registry. A single source ID/revision remains insufficient for an arbitrary multi-file directory until a separately authorized per-file source mapping exists. No production registered dispatch is enabled by these changes.


### Native preparation and synchronous commit prerequisite

The native core now mints a private, single-use VerifiedPrivatePublication only after all staged files and tree membership have verified. It owns the nonblocking exclusive job flock; a dropped token leaves the verified stage resumable. The exact registered descriptor ID/revision and absolute monotonic job deadline are captured once at admission. Publication validates those bindings, acquires the adapter's live authority/revocation guard, checks the deadline again, and uses atomic no-replace rename. The directory fsync occurs after releasing the adapter guard but before releasing the job lock. No async or transport work occurs inside the publisher. The trusted adapter must enforce cancellation and budget through the guard and transport reads; this is not the Android JNI adapter itself. A resumed published tree remains independently verified without reconnecting to an unavailable source. Tests cover success, denied guard, expiration before and after guard, mismatched source, occupied destination, corrupt stage and lock lifetime with a deterministic monotonic clock. No real source mapping, socket, DNS, TLS or Android callback wiring is enabled here. The ordinary Workspace Cat path still supports empty directories and does not invoke an adapter.


### Scoped DNS and live-owner verification prerequisite

The task scope now resolves using Android API 29's `DnsResolver.query` on the
selected Network, with a CancellationSignal per registered pending query. The
same generation invalidation and close signal both pending queries and sockets;
the DNS and connect share one monotonic deadline. Query callbacks never acquire
the scope monitor. Results are rejected after invalidation even if callbacks
arrive late. This is scope-local cancellation, not proof of physical bearer
shutdown. A diagnostic fixture tests an unanswered DNS name (requires an actual
fixture DNS observation) and closes a separate scope with a pending registered
query. The latter proves caller unblocks, not that an outbound DNS packet was
sent before cancellation.

The native private publisher now calls a required async
`verify_before_publication` after verifying the complete private stage and before
acquiring publication guards. The single-file PinnedSourceAuthority performs a
live owner lookup and exact descriptor/revision/manifest/size recheck; the
registry lock is dropped before returning. The adapter must acquire the same
registry lock again, then task cancellation/budget and platform generation
monitor, and recheck deadline at synchronous rename. Tests deny a fully staged
resume when live authority preflight fails; no source opens. This preflight
does not replace the final guard or bind a Java service generation to owner
identity. No actual registered HTTPS dispatch or source-stream JNI adapter is
enabled. The remaining bridge must bind the pinned app profile, trusted
descriptor, scope/grant, worker cancellation, WebPKI hostname + registered leaf
pin before HTTP, and the JNI monitor RAII to the native publish guard.


### Registered one-file JNI bridge candidate (not enabled)

A trusted local JNI entry now resolves descriptor from pinned profile FD and
live owner, then invokes the existing native one-use publisher. No Java URL,
trust configuration, destination pathname or remote credential is accepted by
the JNI entry. The Java worker uses the descriptor's HTTPS DNS name, exact DER
leaf pin plus default platform trust and HTTPS hostname verification, and only
then sends a GET. Strict bounded Content-Length framing disallows redirects,
transfer/content encoding, range, excess and truncated bytes. DNS and socket
are scoped/protected; application payload budget is descriptor size (not physical
wire bytes). A two-chunk 16KiB bounded native channel limits read-ahead; dropping
an unfinished reader closes the scope and unblocks pending socket/DNS/channel.
Worker completion may lag close; no new dispatch is allowed on the scope.

Final publication uses checked raw JNI MonitorEnter/Exit because jni 0.21.1's
lock_obj ignores the return code. The current-thread native runtime holds
registry guard, then task monitor, then exact scope monitor. Reentrant current
check and native monotonic deadline precede synchronous rename; no await or
blocking transport is inside these monitors. Release in reverse order. The
active task owner is still an app-local trust boundary; a future dispatch must
bind profile/service lifetime to the scope and prove profile selection change
invalidates it. No claim against hostile same-UID filesystem changes.

The isolated scope instrumentation compiles the production Java transport and
tests its strict HTTP envelope parser; native target compile covers JNI typing.
The existing TLS tests exercise separately scoped fixture TLS, not this new JNI
bridge. A complete real AOSP owner registration + production HTTPS transfer +
native verified publication is still NOT_RUN; needs diagnostic-only AVD trust
configuration for a local CA (no production trust bypass), positive and alternate
leaf rejection before app bytes, revocation and cancellation during actual
transfer, and end-to-end app-private publication evidence. No source-mode job
runner or user-facing UI is enabled.


### Actual disposable APK/JNI acceptance (2026-12-27)

The diagnostic run [52079765292](https://github.com/medivhc/nexus-next/actions/runs/52079765292), exact source commit 78e958376dde89b9e8d888269fad445e6aa7da55, completed successfully (job 161033487558, fixture exit 0). Its fixed-schema report artifact is 17965230194 with GitHub-reported ZIP SHA256 4c8f2c913423e1ca5d86ee1d1130a89e09998b0e6b8d7e01cd846b461b5fe984. The separate diagnostic source describes exact six-case controls and disposable trust setup. This integrates only the native/Java prerequisites and disabled trusted adapter source, not diagnostic APK instrumentation, test CA, production trust changes or source-mode dispatch. Actual source-mode Activity/worker/profile-service generation lifecycle remains unimplemented; no production remote operation enabled, no real radio performance claim. Rebased source requires normal CI and Product V1 gates.

Independently downloaded 446-byte ZIP matches the stated SHA256. Actual report status PASS, diagnostic_only true: positive 32768 bytes and disk PASS; leaf, corrupt, revoked, cancel and wrong-profile all instrumentation/disk PASS, final bytes 0. Alternate leaf one connection/handshake, zero application bytes and one no-app connection; good leaf three connections/handshakes/application connections, exact P/L/C one hit each. Cancellation >0 bytes before cancel is asserted inside instrumentation, not the final 0-byte publication receipt. Each scope closure is checked by the harness. These are isolated synthetic fixture observations, not a real second enrolled profile or live-network performance proof.
