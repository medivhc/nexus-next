# Workspace HTTPS source authority (local owner, phase one)

The normal pinned private downloader is unchanged. This layer registers one externally hosted copy of one exact pinned file; it does not perform DNS, HTTP, network selection, transfer or export. Linux and Android use the same local registry implementation; the Linux CLI is the first actual owner entry. Android UI/JNI remains unwired. Register on the destination profile, not a remote or shared Workspace.

```sh
nexus drive source register release-1 work:/app.apk --at <full-commit> --https https://mirror.example.com/app.apk --cert-sha256 <leaf-sha256> --approve
nexus drive source inspect release-1
nexus drive source revoke release-1 --revision 1 --approve
```

The local owner command explicitly approves the source. It obtains the enrolled device ID and exact file manifest/size through the local owner control socket, rather than trusting caller-supplied digests. The exact full commit, canonical path, manifest, length, canonical HTTPS URL, WebPKI DNS identity and explicit TLS leaf fingerprint are immutable. No userinfo, query, fragment, IP literal or plaintext URL; no embedded credentials or signed URL support. Actual future transport must verify normal CA/hostname AND the leaf fingerprint, reject redirects, never substitute another host, and enforce its own scoped network grant. Registration intentionally does not probe the endpoint.

The registry is local owner authority, not a root signature or portable signed metadata. It relies on the same OS/app-private owner trust boundary as the existing native control socket. It is not proof of a human click or protection from hostile code with the same local UID or filesystem access. Agent credential invocations, generic client dispatch, web, MCP and remote RPC have no mutation API. New registrations require explicit --approve, and IDs cannot be overwritten or reused, even after revoke. The stored enrolled NodeId prevents accidentally using another device's copied registry. Revocation compares expected revision 1 and leaves a revision 2 tombstone. Bounded 0700 registry / 0600 files, no-follow opens, same UID/single-link file validation, exclusive nonblocking flock, fsync and atomic rename. A locked publisher causes revocation to return failure rather than falsely report success; owner retries after lock release. A crash during write can lead to an ambiguous return, so inspect before retry. No rollback protection against a hostile same-UID backup restore.

`hold_current` checks the exact native pinned request against the expected approved record under the same registry lock and retains the lock. Future JNI implementation MUST also hold the Java network callback/revocation monitor across native publication, cancel task-local DNS/socket reads on timeout/drop and revalidate on network changes. This registry lock alone is not physical path enforcement. No new Android user-visible choice or fallback.

The real CLI test checks explicit approval, metadata binding to old commit after new commit, invalid URL/short pin, immutable registration, current guard mismatch, concurrent revoke rejection, successful revision-CAS revocation and tombstone retention. Actual Android JNI registration/lookup and scoped delivery remain NOT_RUN.
