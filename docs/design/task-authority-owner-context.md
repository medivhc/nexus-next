# Local Owner context prerequisite

A local Device-only CTL request/response appended to existing variants supplies
verified roster root, local owner, daemon-generated boot nonce and roster-change
generation. The server verifies enrollment and signed roster, rejects Agent
credentials (including WithReason wrapping), and does not add any network
Request, Web or MCP route. Existing network 19.37 and V1 bytes remain unchanged.
A daemon restart rotates its existing random boot nonce; all roster writes
conservatively invalidate a prior context, including harmless updates.

The Linux/Android reader opens a private pinned profile FD and uses the owner
UnixCtl socket, rejects non-context/legacy responses and zero identity, and
can compare the complete snapshot again before any future operation. It is not
a dispatcher. It deliberately does not convert the daemon generation alone to
the core Session generation: an application profile activation manager must
also maintain a trusted stable profile ID and invalidate every activation
(switch-away/back, close/reopen) even if daemon remains unchanged. Do not treat
a pinned FD as proof the profile is still active. No production caller exists.

Authored tests exercise native CTL positive, Agent denial, un-enrolled and
mismatched root, roster update and member removal, injected daemon nonce/zero
and exact typed parser negatives. Actual Rust and combined compatibility
verification pending; no claim of live socket/profile switching or reboot.
