# Device Enrollment Approval and Discovery Providers

Status: Implemented on feature branch `feat/r122-r123-device-enrollment-discovery` (R122–R123, PR #66). Baseline: `main@b65222c` (FEATURES.md R01/R02/R62/R63/R121). **Official production hosted discovery service is NOT yet deployed**; `hosted` mode is verified via official-compatible server instances alongside `self-hosted` deployments (`nexus discovery serve --mode hosted|self-hosted` and `deploy/discovery/`), and `discovery_status.official_default_deployed` explicitly reports `false`.

## Existing main baseline and incremental scope
- R01 initializes first device; R02 already supports administrator-approved enrollment through the existing flow.
- R62 already provides a 10-character short join code with a public rendezvous service, a self-hosted rendezvous option and anchor-hosted rendezvous; R63 provides an offline long code. **Do not rebuild or mislabel this discovery infrastructure as absent.** Both R62 and R63 remain fully intact and regression-tested, and `nexus discovery serve` continues serving `/pkarr/*` on the same port.
- R121 already specifies cross-platform local management UI, and M12 provides resource-level just-in-time approval, which is a different authorization scope.
- R122 adds a pending-device queue (`EnrollmentQueue`), PoP requests, 8-char SAS verification, device-bound `MembershipGrant` (reusing `Roster` + network root Ed25519 key + `crypto::Purpose` domain separation), and explicit approve/reject/revoke UI (`apps/nexus-management` "入网审批" tab via `nexus-cli::management`) and CLI (`nexus enroll ...`) sharing one backend.
- R123 adds a provider-independent discovery HTTP protocol & `Transport` trait abstraction (`nexus-fabric`, `nexus-fabric-sim`, `nexus-fabric-iroh::discovery`), unified hosted-compatible & self-hosted server, Docker deployment, pinned CA SHA-256 metadata, and provider migration without changing `network_id` or invalidating existing grants.
- **Official production hosted discovery service is NOT deployed yet**; do not claim online default hosted availability until a real production endpoint is provisioned and independently verified.

## Product goals
- First device creates a private network and becomes initial administrator.
- A subsequent CLI, Android, Windows, or Linux device requests admission; an authenticated administrator reviews its identity and approves or rejects; approved device joins automatically.
- Existing long/short code flows remain available.
- Default discovery provider is an official hosted service (deployment and domain TBD); self-hosted discovery is supported in the same release.
- No mandatory manual IP/port entry for default hosted discovery. A new device still needs a network association via invitation link, QR code, or authenticated account; never enumerate private networks publicly.
- The discovery service carries discovery/enrollment signaling only; user traffic uses the existing direct/relay data plane.

## Roles and trust boundaries
- Device: locally generates and protects a persistent signing key, proves possession via challenge-response.
- Administrator: holds an authorized administrative signing capability; first device is initial administrator; additional admins can be delegated.
- Discovery provider: untrusted rendezvous/notification relay. It cannot approve enrollment, mint membership, or impersonate a network.
- Network authorization: signed device-bound membership grant with network ID, device public key, capabilities, issuance, expiry, issuer and unique ID; validate signature, audience and replay resistance. Reuse existing identity and authorization primitives rather than introducing a parallel authority.

## UX
1. Create network: generate keys, initialize administrator and publish reachable discovery endpoint metadata.
2. Join network: discover local networks where supported or open an invite/QR/network association; choose default official or custom discovery endpoint.
3. Pending request: show name, platform, public-key fingerprint, creation time, expiration, provider, and verification challenge.
4. Approve or reject: administrator verifies identity out-of-band or with a matching short authentication string; approval signs a device-bound grant; device automatically configures network and connects.
5. Device management: show pending/approved/rejected/expired/revoked states; revoke access and audit approval actions.
6. Reconnect: previously approved device authenticates with its key; no new approval while grant remains valid.

## Discovery provider abstraction
- Provider interface: publish network rendezvous record, submit enrollment request, subscribe/poll pending requests, deliver decision, resolve endpoint; bounded retry and idempotent request IDs.
- Implement hosted and self-hosted providers against the same protocol and API; avoid provider-specific identity semantics.
- Self-hosted configuration accepts a base URL and pinned trust configuration; Docker/container deployment and documented TLS configuration are required.
- Migration: changing provider updates discovery endpoints, not network ID or membership grants. Existing peers may require distribution of new endpoints; do not claim zero-touch migration without an established signaling path.
- If discovery is unavailable, existing sessions may continue under cached grants; new approvals and revocations may be delayed. Define fail-closed rules for expired grants and high-risk resources.
- Do not equate iroh node discovery with enrollment authorization; investigate reuse of iroh/QUIC transport and endpoint discovery separately.

## Security and operational requirements
- Authenticate admin API; require proof of possession and network binding.
- Expiring requests, replay prevention, rate limits, anti-enumeration, audit log and clear denial states.
- Avoid exposing full IP addresses or private topology in discovery directory; protect metadata and signaling transport.
- Authorization must be verified at enforcement points; discovery provider cannot grant network access.
- Explicitly define revocation propagation and offline behavior.

## Acceptance criteria
- CLI and UI can initiate, view, approve and reject requests using the same backend.
- Both hosted-mode mock and independently self-hosted discovery server pass the same enrollment contract suite.
- Two isolated Linux network namespaces/containers: create, request, approve, connect, reconnect, reject, expire, replay, revoke and provider outage.
- UI browser automation and Android redroid/AOSP emulator coverage where supported; no physical-device requirement.
- Validate wrong-network grant, substituted device key, unauthorized approver, duplicate request, endpoint migration and recovery.
- Existing long/short code enrollment regression tests continue passing.
- No claim of production hosted availability until actual service deployment is verified.

## Delivery
1. Audit existing identity, enrollment, admin API and UI paths; document exact reuse points.
2. Introduce shared enrollment state machine and discovery provider contract.
3. Implement official-compatible server and self-hosted deployment using one codebase; configure default URL only after hosted instance exists.
4. Add pending-approval management UI and CLI equivalents.
5. Integrate membership grant with existing overlay connectivity and revocation enforcement.
6. Execute simulated, container, browser and Android emulator E2E tests, capture evidence.

Out of scope: scanning devices without Nexus running, public directory of private networks, routing user payload through discovery service, production SLA for an unprovisioned official service.
