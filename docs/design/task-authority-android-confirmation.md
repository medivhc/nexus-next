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
