# Native owner confirmation seam (not yet Android UI)
The current UI must never start a dispatch from a network intent, deeplink,
untrusted JSON, profile path, or a caller-supplied confirmation flag.
The next narrow integration is a native owner draft/preview object backed by
the active lifecycle lease. Creation writes a durable draft and generates a
fresh local ID and separate stable idempotency key. Reopening a known local ID
re-reads persisted data and the current bound daemon, never generates a new key.
The view displays exact root, owner, authority, target, capability (fixed echo),
payload bytes and TTL. It reports Draft, Unconfirmed or AuthorityConfirmed
(with job ID); the last means authority acceptance only, not worker completion.
A trusted foreground positive action consumes the opaque one-shot preview.
Cancellation drops it. The active profile and exact displayed state are checked
before reservation, and the existing V2 transport checks its epoch at send and
receipt. Stale previews cannot move to another profile or activation.

Next Android adapter: private JNI map of one pending handle and monotonic
request identity tied to the visible foreground activity; invalidate on
dismissal/pause/profile switch; deliver exact escaped payload without truncation,
show full IDs and TTL before button; submit only on positive UI event, display
Unconfirmed on ambiguous errors, re-open same ID after process restart.
Do not expose a generic submit native function accepting a boolean confirmation.
The UI needs a bounded owner-only persisted list or an explicit saved local ID
for recovery; current seam only accepts a selected known ID. Remote status is a
separate owner-root bound read, not inferred from local acceptance. Deliberate
retry uses original persisted request. This is a prerequisite, not complete UI
or generic arbitrary command scheduling.

Acceptance: actual real native owner scenario exercises draft creation, identity
and exact payload, false reserve (no dispatch), stale reservation and preview
after same-profile restart, explicit retry and confirmed reopen; target initially
offline and later executes exactly once via worker. Then AVD actual UI tests for
cancel, switch, retry/restart, one queued receipt and status. No blanket grant.

## Foreground adapter prerequisite (no JNI entry or Activity yet)
The Android export is now the foreground session/pending/preview/confirmed
capability sequence, not the original raw draft/preview/submit symbols. The
trusted Activity must allocate one session on resume, reserve its pending token
synchronously before background preparation, and call dismiss/retire on dialog
cancellation/pause/destroy/profile change. A retired session cannot reopen;
a replacement invalidates both pending callbacks and shown previews. The adapter
requires presentation retrieval before one-shot positive action consumption.
Presentation includes the full reversible ASCII hexadecimal payload with byte
count, all exact IDs, fixed echo capability, TTL and local receipt state. Render
the complete JSON as non-autolinking, non-truncated text; no view may decode
control text as commands. The UI must persist intent_id using the active private
profile, and only after rendering and saving it enable the positive action.
After synchronous positive consumption, a background dispatch is authorized;
pausing before positive consumption rejects it; after consumption the existing
owner activation must still match at native send/receipt. A prepare cancelled
while its durable write completes may leave a local draft, never a remote
request. Recovery by a known saved ID is safe; enumeration of orphan drafts is
not implemented here. Authority acceptance is explicitly not execution status.

The JNI registry and actual Activity must be implemented as a separate change,
with actual AVD acceptance before exposing any submission entry. Never restore
the raw JNI submit surface or accept an arbitrary callback as human consent.
