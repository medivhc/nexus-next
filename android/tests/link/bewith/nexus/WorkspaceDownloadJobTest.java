package link.bewith.nexus;

import java.nio.file.Paths;
import java.util.ArrayDeque;
import java.util.concurrent.Executor;

/** covers: R270 */
public final class WorkspaceDownloadJobTest {
    private static final String COMMIT =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    public static void main(String[] args) {
        ArrayDeque<Runnable> queue = new ArrayDeque<>();
        Executor deferred = command -> queue.add(command);
        WorkspaceDownloadJob jobs = new WorkspaceDownloadJob(deferred);
        check(jobs.snapshot() == null);
        reject(() -> jobs.start("net", Paths.get("/private"), "demo:/", "latest", r -> null));
        reject(() -> jobs.start("net", Paths.get("/private"), "demo:/", "abcd", r -> null));
        reject(() -> jobs.start("net", Paths.get("/private"), "/tmp/file", COMMIT, r -> null));
        check(jobs.snapshot() == null && queue.isEmpty());

        WorkspaceDownloadJob.Request first = jobs.start("net", Paths.get("/private"), "demo:/file ",
            COMMIT.toUpperCase(java.util.Locale.ROOT), r -> {
                check(r.path.equals("demo:/file ") && r.commit.equals(COMMIT));
                return WorkspaceDownloadJob.Result.success(1, 42);
            });
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.RUNNING);
        check(first.belongsTo("net", Paths.get("/private")));
        check(!first.belongsTo("other", Paths.get("/private")));
        check(!first.belongsTo("net", Paths.get("/other")));
        reject(() -> jobs.start("other", Paths.get("/other"), "demo:/", COMMIT, r -> null));
        check(queue.size() == 1);
        queue.remove().run();
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.SUCCEEDED);
        check(jobs.snapshot().result.bytes == 42 && jobs.snapshot().result.files == 1);

        WorkspaceDownloadJob.Request retry = jobs.start("net", Paths.get("/private"), "demo:/",
            COMMIT, r -> WorkspaceDownloadJob.Result.failed("offline"));
        check(!retry.jobId.equals(first.jobId));
        queue.remove().run();
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.FAILED);
        check(jobs.snapshot().result.error.equals("offline"));

        jobs.start("net", Paths.get("/private"), "demo:/", COMMIT, r -> null);
        queue.remove().run();
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.FAILED);
        jobs.start("net", Paths.get("/private"), "demo:/", COMMIT, r -> { throw new Exception(); });
        queue.remove().run();
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.FAILED);
        System.out.println("WorkspaceDownloadJobTest passed");
    }

    private static void check(boolean value) {
        if (!value) throw new AssertionError();
    }

    private static void reject(Runnable action) {
        try {
            action.run();
            throw new AssertionError("unexpected acceptance");
        } catch (IllegalArgumentException | IllegalStateException expected) {}
    }
}
