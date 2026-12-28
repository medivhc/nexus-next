# Registered Workspace owner lifecycle

## Current implementation (2026-12-28)

The local Activity now binds a one-shot Prepared owner confirmation to an exact
service identity and immutable request, then obtains an explicitly selected
eligible network grant before native dispatch. Cancellation is concrete
RegisteredWorkspaceHttps.cancel; retired epochs fail closed. Request persistence
precedes execution. See [registered job identity](android-registered-source-job-identity.md)
for actual AOSP UI evidence and remaining limitations.

Separate diagnostic [52143241581](https://github.com/medivhc/nexus-next/actions/runs/52143241581)
passed real APK service/profile lifecycle markers (owner identity, restart epoch,
profile ABA, stale owner denial); it is not a real UI in-flight transfer test.
Actual UI cancellation after bytes, profile-switch-away-and-back or source
revocation while a UI transfer is stalled remain follow-up product validation.
Do not conflate the earlier JVM and lifecycle primitives with a proof of
in-flight production UI behavior or physical bearer switching.

The remainder is the historical prerequisite design and test record prior to
Activity integration; its earlier “not connected” statements are superseded.

The existing exact registered-source JNI bridge has passed the disposable AVD
six-case diagnostic. It cannot yet be enabled from the persisted Workspace job:
an app process can retain a queued request while the selected profile or the
VPN service is stopped, rebuilt, revoked, or switched away and back. Comparing
profile ID/path alone at worker start is insufficient; it misses ABA changes.

The new nonpersistent owner gate accepts a fresh service object identity and
selected profile identity. Activation always retires the previous epoch, even
with the same values. A single registered-source request can acquire a ticket
for that epoch. A prepared transfer is bound once; a late or mismatched bind
must synchronously cancel that transfer. Retirement is idempotent with respect
to old tickets and old service epochs, and rejects late completion/reuse.
Unexpected cancellation failure remains fail-closed and prevents replacement
until cancellation succeeds. Ordinary Workspace requests are rejected by this
gate, with no fallback runner.

The task admission adapter is deliberately not connected yet. Before
enabling the source-mode job runner, the following must be implemented and
verified together:

1. The service owns the epoch; activation, shutdown, VPN revoke, managed
   capture rebuild, profile switch and owner replacement invalidate it before
   the old service/path becomes detached. A persistent profile ID is not an
   epoch. Do not mint authority from a restored task or a caller-supplied
   string. Explicit local owner selection confirms the pinned descriptor,
   exact revision and size and selects one eligible network (no auto fallback).
2. The Activity keeps no reference on the worker. It obtains a service-issued
   ticket for the exact persisted request. The worker pins private profile FD
   via existing nativeOpenDriveSourceProfile and creates the scoped network
   transfer; only a successful bind admits invocation of existing registered
   JNI. Losing the admission race cancels and closes before returning. A
   process restart never restores the epoch; explicit local owner authorization
   and a fresh service ticket are required. Profile directory identity and live
   native owner still need independent native checks.
3. Cancellation callback is only the concrete RegisteredWorkspaceHttps.cancel
   operation, not an arbitrary user extension. The lifecycle lock may await
   the transfer's bounded publication monitor to linearize invalidation, but
   must never enter native registry/transport work or wait for a worker. No
   callback reenters the lifecycle gate. JNI final publication keeps registry,
   then task, then scope monitors; it must not take the lifecycle monitor.
   A commit already linearized under these monitors cannot be retroactively
   withdrawn. New work cannot occur after successful cancellation.
4. Activity close does not silently reauthorize anything. If a user cancels or
   changes profiles, retire the exact ticket and close its scope. A worker
   completion only retires its own ticket, and any result must bind the same
   frozen request and actual verified private receipt. No alternate task or
   ordinary Cat path is attempted for a failed registered transfer.
5. Actual AVD tests must exercise service stop/rebuild, profile switch-away-and-
   back and cancel while data is already flowing, queued worker admission,
   stale generation and late receipt, and normal verified publication. Test
   both process recreation and same-process profile switch. Require independent
   disk verification and zero publication for stale transfers; preserve the
   already-verified published-content semantics. No production trust bypass,
   additional permissions, partial public file or new remote operation.

A JVM main test covers the pure gate only, including service/profile mismatch,
ordinary-mode denial, same-profile epoch ABA, late binding, source identity
mismatch, duplicate binding, stale completion, cancellation failure and
serialized profile-switch cancellation. It is not a proof of service/Activity
hooks, physical network loss timing, or actual Android publication safety.

Local actual check (OpenJDK 21 compiler module): compile the three source files
`WorkspaceDownloadJob.java`, `RegisteredWorkspaceLifecycle.java`, and
`RegisteredWorkspaceLifecycleTest.java` into a temporary directory, then run
`java -cp "$out" link.bewith.nexus.RegisteredWorkspaceLifecycleTest`.
Observed exit 0 and exact marker `PASS: registered owner generation lifecycle`.
The temporary directory was removed. No Android build/CI was triggered.

## Actual service/profile hook slice

A process-local coordinator owns the only service identity and nonpersistent
epoch marker. Service instance creation invalidates any prior owner; stale
detach/destroy/attach calls from a replaced instance cannot affect its
replacement. The service retires its epoch before Android VPN establish (which
can perform seamless handover), before native runtime start/restart, when it
observes restart scheduling, and at the beginning of shutdown/revoke/destroy.
A completed non-activating start can mark the current service runtime, but
nativeStart returning does not prove native enrollment/owner readiness.
Managed capture activation intentionally does not mint a marker. If a restart
is rejected or establish fails, the marker can remain unavailable rather than
re-authorize the previous runtime.

NetworkProfiles.commitActive, rejoinFresh and restoreActiveLabels invalidate
the service identity before changing the authoritative selection/labels, under
the existing profile class monitor. A later same-profile return cannot revive
the earlier service callback. A failed selection write conservatively leaves
source ownership disabled until a new service creation. Unrelated profile
creation and a same-selection no-op do not revoke. Service binding compares the
current selection identity, directory and labels under that same monitor.
The lock order on lifecycle entry is service monitor (if held), profile
monitor, coordinator monitor, lifecycle monitor, transfer cancellation/scope.
No coordinator code calls profile or service methods while holding its lock.
JNI publication must never call this coordinator. Process death discards the
marker by construction; no persisted record contains it. Backup replacement
requires the existing runtime-stopped checks and the profile label hook;
future actual dispatch must also verify rollback/restore edge cases.

This hook slice exposes no ticket admission method, no source launch and no
new permissions. The service's runtime marker is not a security grant. Before
actual source-mode dispatch, require a service-issued exact request ticket,
real live native owner resolution from pinned FD, explicit selected network
grant, cancellation integration, managed capture policy, and the real AVD
profile/service stop/rebuild and process-recreation acceptance described
above. Physical native process/owner loss can precede status observation;
native live-owner check and final registry/task/scope guards remain mandatory.

Actual local OpenJDK 21 compiler-module results using exact production profile
and gate classes: RegisteredWorkspaceLifecycleTest PASS,
RegisteredWorkspaceOwnerTest PASS and existing NetworkProfilesTest PASS.
The new regression drives the real commitActive, rejoinFresh and
restoreActiveLabels methods, including switch-away-and-back, stale service
replacement, runtime-detach/reattach, no-op and inactive creation. It is not
an AVD lifecycle test. The existing profile-storage CI job includes the new
dependencies/tests; no extra hosted job or run was launched.
