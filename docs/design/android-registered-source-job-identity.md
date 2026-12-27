# Registered Workspace job identity (bridge not yet enabled)

A registered-source task is different from an ordinary Workspace Cat task.
Android's local task record v2 persists mode, source ID and active revision in
addition to profile, path, fixed commit and job ID. Old unversioned records
without source fields restore as ordinary Workspace jobs. Unknown versions,
mixed mode/source fields and mismatched identity for the same job are rejected.
The actual Activity's registered-source recovery fails explicitly before dispatch
to the ordinary runner until the secure network bridge exists.

The native private job marker preserves the old Workspace marker byte-for-byte.
The source adapter must provide its registered identity; its marker includes
mode, source ID/revision, path and commit. A Cat invocation or a different
source ID cannot adopt that job, even if the partial bytes validate.
Every unpublished source stage requires a fresh adapter publication guard for
all staged content, including previously verified partial bytes from an earlier
failure or process death. Already-published immutable verified content stays
readable by the same job identity; no new network work is needed.

PinnedSourceAuthority owns the selected private profile FD, derives the live
owner from its control socket, resolves the exact registered ID/revision against
native pinned file metadata, and retains the registry lock when revalidating an
exact descriptor for publication. This is reused by the actual owner entry.
It does not by itself authorize a network: the future adapter still must
maintain a service/network generation, use cancellable scoped DNS, bind/protect
its socket, verify TLS against WebPKI plus the registered leaf fingerprint,
and hold both generation and registry guards during publication.
No external HTTPS transport or user-facing source-download action is enabled.

Acceptance extends real CLI registration with pinned-FD resolution, wrong
profile/commit and revocation denial; real Workspace metadata/native private
publication checks verify marker separation and fresh guard after a fully
staged denial. AOSP uses the actual download Activity, restoring a legacy local
record and a future-mode record from fixture setup; source recovery must fail
without Cat even when its file is accessible over Workspace.
