package link.bewith.nexus;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;

/** JVM-only actual NetworkProfiles mutation-hook coverage; no VPN or JNI. */
public final class RegisteredWorkspaceOwnerTest {
    private static void check(boolean value) { if (!value) throw new AssertionError(); }

    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("registered-owner-test");
        Object first = new Object();
        Object second = new Object();
        RegisteredWorkspaceOwner owner = RegisteredWorkspaceOwner.PROCESS;
        try {
            NetworkProfiles profiles = new NetworkProfiles(root);
            NetworkProfiles.Selection original = profiles.activeSelection();
            owner.serviceCreated(first, root);
            RegisteredWorkspaceLifecycle.Epoch a = profiles.bindRegisteredRuntime(first, original);
            check(owner.isCurrent(a));
            NetworkProfiles.Profile alternate = profiles.create("another", "device");
            profiles.commitActive(original.profile.id, original.profile.id);
            check(owner.isCurrent(a)); // creating an inactive profile and no-op select don't revoke
            profiles.commitActive(original.profile.id, alternate.id);
            check(!owner.isCurrent(a));
            check(profiles.bindRegisteredRuntime(first, original) == null);
            profiles.commitActive(alternate.id, original.profile.id);
            check(profiles.bindRegisteredRuntime(first, original) == null); // ABA
            owner.serviceCreated(second, root);
            RegisteredWorkspaceLifecycle.Epoch b = profiles.bindRegisteredRuntime(second, original);
            check(owner.isCurrent(b) && b != a);
            owner.runtimeDetached(first);
            owner.serviceDestroyed(first);
            check(owner.isCurrent(b));
            check(profiles.bindRegisteredRuntime(first, original) == null);
            owner.runtimeDetached(second);
            check(!owner.isCurrent(b));
            RegisteredWorkspaceLifecycle.Epoch c = profiles.bindRegisteredRuntime(second, original);
            check(owner.isCurrent(c) && c != b);
            owner.serviceDestroyed(second);
            check(!owner.isCurrent(c) && profiles.bindRegisteredRuntime(second, original) == null);
            owner.serviceCreated(first, root);
            RegisteredWorkspaceLifecycle.Epoch d = profiles.bindRegisteredRuntime(first, original);
            check(owner.isCurrent(d));
            profiles.restoreActiveLabels(root, original.profile.id, "updated", "device");
            check(!owner.isCurrent(d));
            check(profiles.bindRegisteredRuntime(first, original) == null);
            owner.serviceCreated(second, root);
            NetworkProfiles.Selection updated = profiles.activeSelection();
            RegisteredWorkspaceLifecycle.Epoch e = profiles.bindRegisteredRuntime(second, updated);
            check(owner.isCurrent(e));
            profiles.rejoinFresh(updated.profile.id, "fresh-device");
            check(!owner.isCurrent(e));
            check(profiles.bindRegisteredRuntime(second, updated) == null);
            System.out.println("PASS: registered runtime owner profile mutation hooks");
        } finally {
            owner.serviceDestroyed(first);
            owner.serviceDestroyed(second);
            try (java.util.stream.Stream<Path> paths = Files.walk(root)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.delete(path);
            }
        }
    }
}
