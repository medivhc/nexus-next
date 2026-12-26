# Experimental Task Authority native owner CLI

Authenticated enrolled Devices can use the existing typed owner protocol:
- `nexus job authority submit --authority <full-device-id> --target <full-device-id> --capability echo --idempotency-key <durable-key> --input "hello"`
- `nexus job authority status --authority <full-device-id> <task-id> [--result]`
- `nexus job authority cancel --authority <full-device-id> <task-id>`

Submit accepts one bounded input (text, --input-file, or stdin), requires a caller-stable key, and returns a JSON receipt with the task ID. Save the key, authority, target, exact payload and TTL before submitting; retry only the identical tuple if the response was lost. Status is metadata by default; --result explicitly includes the returned result bytes as base64 and UTF-8 text when applicable. The authorized owner may inspect that receipt. Submit validates identity, task fields and exact input of the typed receipt before showing success. Cancel applies to the exact authority and owned task ID, not a target alias. No implicit retry, generic shell or legacy job API fallback. The currently implemented autonomous target worker is pure echo only.

The unchanged native owner CTL variant contains authority ID, not an independent root pin. Its trust boundary is the local enrolled Device's current signed roster, the authenticated exact authority ID, the authority's configured signed-network grant and durable state. This CLI does not claim an independent root pin or migrate requests across changed networks. A future explicit owner-root-pinned variant must be append-only and is not introduced here. The target worker continues to require its explicit root pin.

The disposable real fixture invokes the owner CLI on a stopped-target submission, checks idempotent retransmission, submits and cancels a second task while offline, restarts the target and invokes the native echo worker, then reads the original receipt/result from the owner CLI. It is not a Web/Android or physical remote-device verification.
