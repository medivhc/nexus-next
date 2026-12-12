package link.bewith.nexus;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

public final class NetworkProfilesTest {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    public static void main(String[] args) throws IOException {
        // covers: R122, R190 — a scanned URI is only a container, never an approval or a redirect.
        check("nxi1-ABC123".equals(NetworkInviteLink.parse("nexus://join?invite=nxi1-ABC123")), "valid link container");
        check(NetworkInviteLink.parse("https://join?invite=nxi1-X") == null, "foreign scheme");
        check(NetworkInviteLink.parse("nexus://join@outside?invite=nxi1-X") == null, "userinfo");
        check(NetworkInviteLink.parse("nexus://join:80?invite=nxi1-X") == null, "custom port");
        check(NetworkInviteLink.parse("nexus://join?invite=nxi1-X&invite=nxi1-Y") == null, "duplicate payload");
        check(NetworkInviteLink.parse("nexus://join?invite=nxi1-X%26action%3Dstop") == null, "encoded injection");
        check(NetworkInviteLink.parse("nexus://join?invite=nxi1-X#approve") == null, "fragment");
        check(NetworkInviteLink.parse("nexus://join/admin?invite=nxi1-X") == null, "unexpected path");
        Path root = Files.createTempDirectory("nexus-profile-test");
        Path keySentinel = root.resolve("root_key.bin");
        Files.writeString(keySentinel, "TEST KEY SENTINEL");
        NetworkProfiles store = new NetworkProfiles(root);
        check(store.snapshot().activeId.equals(NetworkProfiles.LEGACY), "legacy should be active");
        check(store.dataDir(NetworkProfiles.LEGACY).equals(root), "legacy path must be unchanged");

        NetworkProfiles.Profile home = store.create("家庭网", "我的 Pixel");
        NetworkProfiles.Profile work = store.create("公司网", "工作手机");
        check(!store.dataDir(home.id).equals(store.dataDir(work.id)), "network data must be isolated");
        check(!Files.exists(store.dataDir(work.id).resolve("root_key.bin")), "never copy existing root key");
        check(store.snapshot().activeId.equals(NetworkProfiles.LEGACY), "create must not switch");

        store.commitActive(NetworkProfiles.LEGACY, home.id);
        NetworkProfiles reopened = new NetworkProfiles(root);
        check(reopened.snapshot().activeId.equals(home.id), "selection must persist");
        NetworkProfiles.Selection selected = reopened.activeSelection();
        check(selected.profile.id.equals(home.id) && selected.dataDir.equals(reopened.dataDir(home.id)),
            "selected metadata and directory must describe the same profile");
        check(reopened.snapshot().profile(work.id).deviceName.equals("工作手机"), "per-network device name");
        try {
            reopened.commitActive(NetworkProfiles.LEGACY, work.id);
            throw new AssertionError("stale switch must be refused");
        } catch (IOException expected) { }
        try {
            reopened.dataDir("../outside");
            throw new AssertionError("unknown ID must not resolve a path");
        } catch (IOException expected) { }
        check(Files.readString(keySentinel).equals("TEST KEY SENTINEL"), "legacy identity must remain intact");

        String networkId = "a".repeat(64);
        NetworkProfiles.StagedEnrollment stage = reopened.stageEnrollment("另一个网", "新身份", networkId);
        check(Files.isDirectory(stage.dataDir), "staging creates only its own private directory");
        check(!Files.exists(stage.dataDir.resolve("root_key.bin")), "staging never copies keys");
        NetworkProfiles stagedAfterRestart = new NetworkProfiles(root);
        check(stagedAfterRestart.pendingEnrollment().profile.id.equals(stage.profile.id), "pending stage survives restart");
        check(stagedAfterRestart.snapshot().profiles.size() == 3, "pending stage not in the saved list");
        try {
            stagedAfterRestart.commitActive(home.id, stage.profile.id);
            throw new AssertionError("pending stages must not be selectable");
        } catch (IOException expected) { }
        try {
            stagedAfterRestart.stageEnrollment("重复", "另一个手机", networkId);
            throw new AssertionError("cannot overwrite an enrollment in flight");
        } catch (IOException expected) { }
        try {
            stagedAfterRestart.commitEnrollment(stage.profile.id, "b".repeat(64));
            throw new AssertionError("wrong membership root must not promote the stage");
        } catch (IOException expected) { }
        check(stagedAfterRestart.pendingEnrollment().profile.id.equals(stage.profile.id), "bad root retains stage");
        stagedAfterRestart.commitEnrollment(stage.profile.id, networkId);
        check(stagedAfterRestart.pendingEnrollment() == null, "promoted stage no longer pending");
        check(stagedAfterRestart.dataDir(stage.profile.id).equals(stage.dataDir), "identity directory stays put");
        check(stagedAfterRestart.activeSelection().profile.id.equals(home.id), "successful enrollment does not switch");

        // covers: R122, R190; abandoning a staged workspace cannot forget a saved network.
        NetworkProfiles.StagedEnrollment abandoned = reopened.stageEnrollment("临时网", "待核验", "c".repeat(64));
        Files.writeString(abandoned.dataDir.resolve("device_key.bin"), "FIXTURE ONLY");
        Files.createSymbolicLink(abandoned.dataDir.resolve("do-not-follow"), keySentinel);
        try {
            reopened.discardEnrollment(stage.profile.id);
            throw new AssertionError("stale or promoted ID must not discard the new stage");
        } catch (IOException expected) { }
        check(reopened.pendingEnrollment().profile.id.equals(abandoned.profile.id), "stale discard must not mutate");
        check(reopened.discardEnrollment(abandoned.profile.id), "exact pending stage should be removed");
        check(reopened.pendingEnrollment() == null && !Files.exists(abandoned.dataDir), "clear its pointer and directory");
        check(Files.exists(stage.dataDir) && Files.exists(keySentinel), "do not follow links or delete saved keys");
        check(reopened.activeSelection().profile.id.equals(home.id), "discard must not switch");
        NetworkProfiles.StagedEnrollment retry = reopened.stageEnrollment("另一个申请", "待核验", "d".repeat(64));
        check(!retry.profile.id.equals(abandoned.profile.id), "a new request needs an independent identity");

        try {
            reopened.forgetMemberProfile(home.id, stage.profile.id);
            throw new AssertionError("cannot forget while enrollment metadata is present");
        } catch (IOException expected) { }
        check(reopened.discardEnrollment(retry.profile.id), "remove pending stage before forgetting");
        for (String protectedId : new String[]{NetworkProfiles.LEGACY, home.id}) {
            try {
                reopened.forgetMemberProfile(home.id, protectedId);
                throw new AssertionError("cannot forget the active or legacy identity");
            } catch (IOException expected) { }
        }
        Path adminKey = stage.dataDir.resolve("root_key.bin");
        Files.writeString(adminKey, "SYNTHETIC ROOT KEY");
        try {
            reopened.forgetMemberProfile(home.id, stage.profile.id);
            throw new AssertionError("cannot forget a profile with root signing material");
        } catch (IOException expected) { }
        check(Files.exists(adminKey), "protected root key must be retained");
        Files.delete(adminKey);
        Files.createSymbolicLink(stage.dataDir.resolve("other"), keySentinel);
        try {
            reopened.forgetMemberProfile(work.id, stage.profile.id);
            throw new AssertionError("stale expected selection must not delete anything");
        } catch (IOException expected) { }
        check(reopened.forgetMemberProfile(home.id, stage.profile.id), "forget a disconnected secondary member");
        check(!Files.exists(stage.dataDir) && Files.exists(keySentinel), "delete only that member's data");
        check(reopened.activeSelection().profile.id.equals(home.id), "forget never switches the network");

        Path workDir = reopened.dataDir(work.id);
        Files.delete(workDir);
        try {
            reopened.commitActive(home.id, work.id);
            throw new AssertionError("cannot select a missing profile directory");
        } catch (IOException expected) { }
        check(reopened.activeSelection().profile.id.equals(home.id), "retain the original selection");
        Path homeDir = reopened.dataDir(home.id);
        Files.delete(homeDir);
        Files.createSymbolicLink(homeDir, root);
        try {
            reopened.activeSelection();
            throw new AssertionError("must not use a symlink or fall back to the legacy identity");
        } catch (IOException expected) { }
        Files.delete(homeDir);
        try {
            reopened.activeSelection();
            throw new AssertionError("must not start with an empty replacement identity");
        } catch (IOException expected) { }

        // covers: R181 — leaving the current network starts a fresh, empty identity under a new name.
        Path leaveRoot = Files.createTempDirectory("nexus-profile-leave");
        NetworkProfiles leave = new NetworkProfiles(leaveRoot);
        Files.writeString(leaveRoot.resolve("device_key.bin"), "OLD LEGACY IDENTITY");
        NetworkProfiles.Profile fresh = leave.rejoinFresh(NetworkProfiles.LEGACY, "redmi-note");
        NetworkProfiles.Selection now = leave.activeSelection();
        check(now.profile.id.equals(fresh.id) && now.profile.deviceName.equals("redmi-note"), "fresh profile is active with the new name");
        check(Files.list(now.dataDir).count() == 0, "fresh identity directory starts empty");
        check(Files.exists(leaveRoot.resolve("device_key.bin")), "legacy directory is only unselected, never wiped");
        check(leave.snapshot().profiles.size() == 2, "legacy stays listed");
        Path firstDir = now.dataDir;
        Files.writeString(firstDir.resolve("device_key.bin"), "SECOND IDENTITY");
        NetworkProfiles.Profile again = leave.rejoinFresh(fresh.id, "redmi-2");
        check(!Files.exists(firstDir), "a non-legacy identity being left is deleted");
        check(leave.snapshot().profiles.size() == 2 && leave.snapshot().activeId.equals(again.id), "old non-legacy profile dropped");
        try {
            leave.rejoinFresh(fresh.id, "stale");
            throw new AssertionError("stale expected selection must not leave");
        } catch (IOException expected) { }
        Files.writeString(leave.activeSelection().dataDir.resolve("root_key.bin"), "ADMIN");
        try {
            leave.rejoinFresh(again.id, "admin");
            throw new AssertionError("a device holding the root key must not leave");
        } catch (IOException expected) { }
        try {
            new NetworkProfiles(Files.createTempDirectory("nexus-profile-empty")).rejoinFresh(NetworkProfiles.LEGACY, " ");
            throw new AssertionError("blank name rejected");
        } catch (IOException expected) { }

        Files.writeString(root.resolve(NetworkProfiles.INDEX), "version=1\nactive=../outside\nids=../outside\n");
        try {
            reopened.snapshot();
            throw new AssertionError("invalid index must not silently choose a network");
        } catch (IOException expected) { }
        System.out.println("NetworkProfiles: isolation, persistence, and fail-closed index validated");
    }
}
