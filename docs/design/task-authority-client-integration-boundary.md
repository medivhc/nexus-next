# Task Authority Client Integration Boundary

Status: component prerequisite only, no new CLI, MCP, web or worker dispatch.

The core intent/store and native Owner V2 were individually validated on pinned
diagnostic runs 52079764766 (9 named tests) and 52086336139 (3 named tests plus CLI check).
Current-main reapplication preserves #200 and #204 Drive fields and appends V2
without renumbering V1. Repeat exact tests and existing compatibility on this
combined tree before release or enabling a caller.

The existing pinned local owner control socket can authenticate the local Device
owner using Status, but StatusReport contains no root public key or activation
generation. Do not synthesize a trusted Session from caller arguments, a path,
status alone, a random generation, or an intent record. A future adapter must
obtain stable profile ID, current network root and owner from the trusted local
profile manager/control plane, hold an activation-generation guard, pin the
private directory descriptor and exact control socket, reject any switch,
restart or invalidation before send and after reply, and accept only native V2
root/authority-bound exact receipt. Persist Unconfirmed before transport,
recheck current activation and persist matching confirmation before returning
success. Old peers and missing/mismatched replies remain Unconfirmed; never
fall back to V1 or invent a new idempotency key after ambiguous delivery.

Acceptance for the separate adapter: actual pinned authenticated control call,
lost response and restart retry same frozen request, switch-away-and-back while
awaiting and stale-generation rejection, changed root/owner/authority, wrong
reply, missing/unsafe storage and sync failure never dispatch or confirm. No
claim of power-loss durability beyond actual tested filesystem ordering.
