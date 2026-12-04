package link.bewith.nexus;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

public final class NetworkProfilesTest {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    public static void main(String[] args) throws IOException {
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

        Files.writeString(root.resolve(NetworkProfiles.INDEX), "version=1\nactive=../outside\nids=../outside\n");
        try {
            reopened.snapshot();
            throw new AssertionError("invalid index must not silently choose a network");
        } catch (IOException expected) { }
        System.out.println("NetworkProfiles: isolation, persistence, and fail-closed index validated");
    }
}
