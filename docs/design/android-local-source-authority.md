# Android local Workspace source authority

The Workspace Download Activity's HTTPS source panel calls the same owner authority
as the Linux CLI. It registers exact HTTPS URL and leaf certificate SHA-256 against
the existing fixed Workspace commit and native pinned file metadata. Registration
does **not** contact the remote host. It is not a remote command or transfer API.

Scope: the app owns its private profile. The Activity displays the profile name,
device name and profile ID, opens its selected directory without following the
final symlink, and retains that directory FD before asking for a local
confirmation. If the active profile changes afterwards the approved operation
can only affect the already pinned profile, not the newly selected one. The
result identifies the approved profile and the owner returned by the live owner
control socket. If the old daemon stops, the operation fails closed. This is
local same-app/UID trust, not proof of human intent against other code in the
same UID. It is not a portable signed authority.

JNI duplicates the integer using the kernel's F_DUPFD_CLOEXEC before constructing
an owned Rust descriptor, rejecting invalid, closed, non-directory, non-owner,
or non-private descriptors. Explicit registration is the only operation that
may tighten the selected directory mode to 0700. Inspect and revoke never
change that mode. The registry's inode and owner binding, non-reusable tombstone
and shared mutation lock remain unchanged.

AOSP acceptance extends the existing real Activity flow with cancellation and
non-mutating inspection, register, independent persisted metadata, process
restart, revoke, restart and rejection of repeated revoke/re-registration.
The Linux authority acceptance separately exercises profile-copy and owner
mismatches. An Android two-profile switching race is not yet an executed test.
Actual HTTPS streaming, network generation cancellation, per-network binding,
and publication under both locks are separate work and not enabled here.
