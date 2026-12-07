# M2 terminal reconnect: server identity groundwork

This phase provides a server-side session incarnation. It changes neither the peer/control wire nor the client behavior. Manual name-based attaches keep working. No fleet upgrade is required for this phase.

- A runtime owns a random boot epoch and globally increasing per-runtime session sequence. The name and wall-clock creation time are not identity.
- An exact lookup compares the expected epoch and generation while selecting the server-side handle. It never creates a missing session, even if accidentally requested, and rejects replacements with the same name.
- Cleanup removes only the same generation. Adopting a PTY after the daemon restarts assigns a fresh generation under the new boot epoch. Automatic reconnect across daemon restart is deliberately unavailable unless the PTY holder gains a persisted, restart-stable identity.

## Next boundary

1. Append native-only peer request and response variants; increment the wire minor and freeze both new and existing fixtures. Do not change an existing wire field, shape or discriminant. Add local control variants similarly. A capable initial attach returns the authenticated device ID and server-selected session incarnation from its attach acknowledgment. Legacy peers remain manual attach only; on a peer that lacks this feature do not silently use name-based automatic reconnect.
2. Exact attach requests carry a typed node identity (resolve directly, never interpreting it as a name alias), session name and expected incarnation. Before the server's atomic match, repeat the existing `term.session.attach` authorization checks; continue the original authorization guard throughout the new stream. The identity is not a credential. Test denial/revocation independently of the incarnation match.
3. Retrying must never resend, buffer or reuse old input, and must stop on explicit cancellation, revocation, mismatch, exit or host restart. Only transient transport errors trigger bounded retries. Do not call this preservation of the original QUIC connection.
