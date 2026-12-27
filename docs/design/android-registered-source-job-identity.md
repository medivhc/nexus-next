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
