package link.bewith.nexus;

import java.nio.file.Paths;
import java.nio.file.Path;
import java.util.UUID;

/** JVM-only owner generation regression; no Android service or JNI dispatch. */
public final class RegisteredWorkspaceLifecycleTest {
    private static final Path HOME = Paths.get("/private/profile");
    private static final Path OTHER = Paths.get("/private/other");
    private static final String COMMIT = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private static WorkspaceDownloadJob.Request req(String network, Path dir, String source) {
        return new WorkspaceDownloadJob.Request(network, dir, "ws:/file", COMMIT,
            UUID.randomUUID().toString(), WorkspaceDownloadJob.Mode.REGISTERED_SOURCE, source, 1);
    }
    private static final class Stop implements RegisteredWorkspaceLifecycle.Cancellation {
        int count;
        boolean fail;
        @Override public void cancel() {
            count++;
            if (fail) throw new IllegalStateException("synthetic cancellation error");
        }
    }
    private static void check(boolean value) { if (!value) throw new AssertionError(); }
    private static void denied(Runnable f) {
        try { f.run(); } catch (IllegalStateException e) { return; }
        throw new AssertionError("expected fail closed");
    }
    public static void main(String[] args) {
        RegisteredWorkspaceLifecycle gate = new RegisteredWorkspaceLifecycle();
        Object service = new Object();
        WorkspaceDownloadJob.Request job = req("net", HOME, "source");
        RegisteredWorkspaceLifecycle.Epoch first = gate.activate(service, "net", HOME);
        denied(() -> gate.admit(first, new Object(), job));
        denied(() -> gate.admit(first, service, req("other", HOME, "source")));
        denied(() -> gate.admit(first, service, req("net", OTHER, "source")));
        denied(() -> gate.admit(first, service, new WorkspaceDownloadJob.Request("net", HOME, "ws:/file", COMMIT)));
        RegisteredWorkspaceLifecycle.Ticket pending = gate.admit(first, service, job);
        check(!gate.current(pending, job));
        denied(() -> gate.admit(first, service, job));
        RegisteredWorkspaceLifecycle.Epoch second = gate.activate(service, "net", HOME);
        check(first != second);
        Stop late = new Stop();
        check(!gate.bind(pending, job, late) && late.count == 1);
        denied(() -> gate.admit(first, service, job));
        RegisteredWorkspaceLifecycle.Ticket active = gate.admit(second, service, job);
        Stop wrong = new Stop();
        WorkspaceDownloadJob.Request wrongSource = new WorkspaceDownloadJob.Request(
            "net", HOME, job.path, COMMIT, job.jobId, job.mode, "other", 1);
        check(!gate.bind(active, wrongSource, wrong) && wrong.count == 1);
        Stop stop = new Stop();
        check(gate.bind(active, job, stop) && gate.current(active, job));
        Stop duplicate = new Stop();
        check(!gate.bind(active, job, duplicate) && duplicate.count == 1 && stop.count == 0);
        gate.deactivate(first);
        gate.retire(pending);
        check(gate.current(active, job));
        gate.deactivate(second);
        check(stop.count == 1 && !gate.current(active, job));
        denied(() -> gate.admit(second, service, job));
        RegisteredWorkspaceLifecycle.Epoch third = gate.activate(service, "net", HOME);
        RegisteredWorkspaceLifecycle.Ticket again = gate.admit(third, service, job);
        Stop faulty = new Stop();
        check(gate.bind(again, job, faulty));
        faulty.fail = true;
        denied(() -> gate.activate(service, "net", HOME));
        check(!gate.current(again, job));
        denied(() -> gate.admit(third, service, job));
        faulty.fail = false;
        RegisteredWorkspaceLifecycle.Epoch fourth = gate.activate(service, "net", HOME);
        check(faulty.count == 2);
        RegisteredWorkspaceLifecycle.Ticket replacement = gate.admit(fourth, service, job);
        Stop finalStop = new Stop();
        check(gate.bind(replacement, job, finalStop));
        gate.retire(again);
        check(gate.current(replacement, job));
        gate.retire(replacement);
        check(finalStop.count == 1 && !gate.current(replacement, job));
        // Profile switch racing with an already-bound worker: deactivation may
        // not return until the bound transfer cancellation has completed.
        RegisteredWorkspaceLifecycle.Ticket race = gate.admit(fourth, service, job);
        java.util.concurrent.CountDownLatch entered = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean cancelled = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicReference<RegisteredWorkspaceLifecycle.Epoch> next =
            new java.util.concurrent.atomic.AtomicReference<>();
        check(gate.bind(race, job, () -> {
            entered.countDown();
            try {
                if (!release.await(5, java.util.concurrent.TimeUnit.SECONDS)) throw new IllegalStateException("test timeout");
            } catch (InterruptedException e) { throw new IllegalStateException(e); }
            cancelled.set(true);
        }));
        Thread switching = new Thread(() -> next.set(gate.activate(service, "other", OTHER)));
        switching.start();
        try {
            check(entered.await(5, java.util.concurrent.TimeUnit.SECONDS));
            check(next.get() == null && !cancelled.get());
            release.countDown();
            switching.join(5000);
            check(!switching.isAlive() && cancelled.get() && next.get() != null);
        } catch (InterruptedException e) { throw new AssertionError(e); }
        finally { release.countDown(); }
        check(!gate.current(race, job));
        denied(() -> gate.admit(next.get(), service, job));
        System.out.println("PASS: registered owner generation lifecycle");
    }
}
