# Task Authority activation prerequisite
The trusted application manager reserves synchronously at every actual activation,
deactivation, restart and rejoin (including same-profile switch-back). The
process-global gate retires the old lease before an asynchronous owner-context
read. Only the original ticket may publish the new binding; delayed callbacks
must never reserve fresh tickets. The private pinned directory gets a random
32-byte ID in an owner-only, nofollow, single-link record bound to directory
device/inode. Flock, no-replace rename and fsync are required before exposure.
Copied/partial records fail closed; backup migration is intentionally not supported.

A process restart cannot revive an in-memory opaque lease. Explicit retry after
restart loads the original record, freshly verifies the same stable profile ID,
root, owner, authority, target and idempotency key, and requires deliberate
confirmation; it does not recreate an old attempt or silently switch authority.
A new activation numeric generation is meaningful only within the process and
must not be treated as cross-process authentication. Linux independent CLI
sessions with explicit private profile path do not assert an Android app active
selection; they must independently pin context and never masquerade as app
lifecycle leases.

The closure guard is internal and synchronous; future prepare, actual transport
initiation and receipt persistence must be bound at lifecycle serialization
points. Never hold it across network awaits. Independently verify daemon context
before transport and on response; reject a changed boot/root/roster or stale
lease; return Unconfirmed rather than fabricate success. This module intentionally
has no callers, no native dispatch, no UI/wire changes. Real app owner hook and
transport/receipt adapter plus Android actual lifecycle acceptance are still
needed. Same-euid native code is trusted, not sandboxed by this mechanism.
