package link.bewith.nexus;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;

/** JVM-only actual NetworkProfiles mutation-hook coverage; no VPN or JNI. */
public final class RegisteredWorkspaceOwnerTest {
    private static void check(boolean value) { if (!value) throw new AssertionError(); }

    private static WorkspaceDownloadJob.Request request(NetworkProfiles.Selection selection, String source) {
        return new WorkspaceDownloadJob.Request(selection.profile.id, selection.dataDir, "demo:/file",
            "a".repeat(64), java.util.UUID.randomUUID().toString(),
            WorkspaceDownloadJob.Mode.REGISTERED_SOURCE, source, 1);
    }

    private static void denied(Runnable action) {
        try { action.run(); }
        catch (IllegalStateException expected) { return; }
        throw new AssertionError("expected denial");
    }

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
            WorkspaceDownloadJob.Request originalTask = request(original, "source-a");
            RegisteredWorkspaceOwner.Prepared stale = owner.prepare(originalTask);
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
            java.util.concurrent.atomic.AtomicInteger cancellations = new java.util.concurrent.atomic.AtomicInteger();
            denied(() -> owner.admit(stale, originalTask, cancellations::incrementAndGet));
            check(cancellations.get() == 1); // old confirmation cannot rebind after A->B->A
            WorkspaceDownloadJob.Request task = request(original, "source-a");
            WorkspaceDownloadJob.Request wrong = request(original, "source-b");
            RegisteredWorkspaceOwner.Prepared mismatch = owner.prepare(task);
            denied(() -> owner.admit(mismatch, wrong, cancellations::incrementAndGet));
            denied(() -> owner.admit(mismatch, task, cancellations::incrementAndGet));
            check(cancellations.get() == 3); // wrong identity consumes confirmation
            RegisteredWorkspaceOwner.Prepared approved = owner.prepare(task);
            RegisteredWorkspaceLifecycle.Ticket ticket = owner.admit(approved, task, cancellations::incrementAndGet);
            check(owner.current(ticket, task) && !owner.current(ticket, wrong));
            denied(() -> owner.admit(approved, task, cancellations::incrementAndGet));
            check(cancellations.get() == 4 && owner.current(ticket, task));
            RegisteredWorkspaceOwner.Prepared concurrent = owner.prepare(wrong);
            denied(() -> owner.admit(concurrent, wrong, cancellations::incrementAndGet));
            check(cancellations.get() == 5 && owner.current(ticket, task));
            owner.retire(ticket);
            check(cancellations.get() == 6 && !owner.current(ticket, task));
            RegisteredWorkspaceLifecycle.Ticket next = owner.admit(owner.prepare(wrong), wrong,
                cancellations::incrementAndGet);
            owner.retire(ticket); // stale completion must not revoke new task
            check(owner.current(next, wrong) && cancellations.get() == 6);
            owner.runtimeDetached(first);
            owner.serviceDestroyed(first);
            check(owner.isCurrent(b));
            check(profiles.bindRegisteredRuntime(first, original) == null);
            owner.runtimeDetached(second);
            check(!owner.isCurrent(b) && !owner.current(next, wrong) && cancellations.get() == 7);
            denied(() -> owner.prepare(wrong));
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
