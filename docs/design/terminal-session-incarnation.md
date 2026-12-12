# M2 terminal reconnect: server identity groundwork

This phase adds the server-side session incarnation and an explicit native peer operation in wire minor 19.20 (originally planned as 19.16). It does not change the local control API or the client behavior. Manual name-based attaches keep their existing peer-wire encoding and acknowledgment.

- A runtime owns a random boot epoch and globally increasing per-runtime session sequence. The name and wall-clock creation time are not identity.
- An exact lookup compares the expected epoch and generation while selecting the server-side handle. It never creates a missing session, even if accidentally requested, and rejects replacements with the same name.
- Cleanup removes only the same generation. Adopting a PTY after the daemon restarts assigns a fresh generation under the new boot epoch. Automatic reconnect across daemon restart is deliberately unavailable unless the PTY holder gains a persisted, restart-stable identity.

## Next boundary

Status: items below are **not implemented yet** (planned). In particular, the shipped `Request::SessionAttachVerified { name, create, size, expected }` (19.20) carries no node identity field; item 2 describes a future request shape.

1. The native-only peer request/response are appended and coexist with legacy attach; the compatibility test freezes their encoding. The first verified attach replies with the server-selected incarnation. Extend the local control transport separately so it can pass both the selected authenticated device ID and the incarnation to the client. Legacy peers remain manual attach only; on a peer that lacks this feature do not silently use name-based automatic reconnect.
2. Exact attach requests carry a typed node identity (resolve directly, never interpreting it as a name alias), session name and expected incarnation. Before the server's atomic match, repeat the existing `term.session.attach` authorization checks; continue the original authorization guard throughout the new stream. The identity is not a credential. Test denial/revocation independently of the incarnation match.
3. Retrying must never resend, buffer or reuse old input, and must stop on explicit cancellation, revocation, mismatch, exit or host restart. Only transient transport errors trigger bounded retries. Do not call this preservation of the original QUIC connection.
