package link.bewith.nexus;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.concurrent.Executor;

/** covers: R272 */
public final class WorkspaceDownloadJobTest {
    private static final String COMMIT =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("workspace-download-test");
        Path own = Files.createDirectory(root.resolve("own"));
        Path other = Files.createDirectory(root.resolve("other"));
        try {
        ArrayDeque<Runnable> queue = new ArrayDeque<>();
        Executor deferred = command -> queue.add(command);
        WorkspaceDownloadJob jobs = new WorkspaceDownloadJob(deferred);
        check(jobs.snapshot() == null);
        check(WorkspaceDownloadJob.Result.success(1, 7).payloadSummary().isEmpty());
        WorkspaceDownloadJob.Result split = WorkspaceDownloadJob.Result.successWithPayload(2, 7, true, 3, true, 4L);
        check(split.reusedPayloadBytes == 3 && split.materializedPayloadBytes == 4);
        check(split.payloadSummary().contains("非网络流量"));
        check(WorkspaceDownloadJob.Result.successWithPayload(2, 7, true, 7L, true, 0L).materializedPayloadBytes == 0);
        reject(() -> WorkspaceDownloadJob.Result.successWithPayload(2, 7, true, 3, false, null));
        reject(() -> WorkspaceDownloadJob.Result.successWithPayload(2, 7, true, null, true, 7));
        reject(() -> WorkspaceDownloadJob.Result.successWithPayload(2, 7, true, "3", true, 4));
        reject(() -> WorkspaceDownloadJob.Result.successWithPayload(2, 7, true, 3.0, true, 4));
        reject(() -> WorkspaceDownloadJob.Result.successWithPayload(2, 7, true, -1, true, 8));
        reject(() -> WorkspaceDownloadJob.Result.successWithPayload(2, 7, true, 3, true, 5));
        reject(() -> WorkspaceDownloadJob.Result.successWithPayload(2, 7, true, Long.MAX_VALUE, true, Long.MAX_VALUE));
        reject(() -> jobs.start("net", own, "demo:/", "latest", r -> null));
        reject(() -> jobs.start("net", own, "demo:/", "abcd", r -> null));
        reject(() -> jobs.start("net", own, "/tmp/file", COMMIT, r -> null));
        check(jobs.snapshot() == null && queue.isEmpty());

        WorkspaceDownloadJob.Request first = jobs.start("net", own, "demo:/file ",
            COMMIT.toUpperCase(java.util.Locale.ROOT), r -> {
                check(r.path.equals("demo:/file ") && r.commit.equals(COMMIT));
                return WorkspaceDownloadJob.Result.success(1, 42);
            });
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.RUNNING);
        check(first.belongsTo("net", own));
        check(!first.belongsTo("other", own));
        check(!first.belongsTo("net", other));
        reject(() -> jobs.start("other", other, "demo:/", COMMIT, r -> null));
        check(queue.size() == 1);
        queue.remove().run();
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.SUCCEEDED);
        check(jobs.snapshot().result.bytes == 42 && jobs.snapshot().result.files == 1);

        WorkspaceDownloadJob.Request retry = jobs.start("net", own, "demo:/",
            COMMIT, r -> WorkspaceDownloadJob.Result.failed("offline"));
        check(!retry.jobId.equals(first.jobId));
        queue.remove().run();
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.FAILED);
        check(jobs.snapshot().result.error.equals("offline"));
        // A distinct controller models app-process restart. It must restore the
        // same immutable request, without launching the executor automatically.
        WorkspaceDownloadJob restarted = new WorkspaceDownloadJob(deferred);
        restarted.restore("net", own);
        check(restarted.snapshot().request.jobId.equals(retry.jobId));
        check(restarted.snapshot().request.commit.equals(COMMIT));
        check(queue.isEmpty());
        reject(() -> restarted.resume("other", other, r -> null));
        check(queue.isEmpty());
        restarted.resume("net", own, r -> {
            check(r.jobId.equals(retry.jobId) && r.commit.equals(COMMIT) && r.path.equals("demo:/"));
            return WorkspaceDownloadJob.Result.success(1, 42);
        });
        queue.remove().run();
        check(restarted.snapshot().result.phase == WorkspaceDownloadJob.Phase.SUCCEEDED);
        restarted.restore("other", other);
        check(restarted.snapshot() == null);
        // A malformed Properties escape must not crash or disable fresh start.
        Files.write(own.resolve("workspace-download.request"), ("job=" + "\\" + "uXXXX\n").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        try {
            restarted.restore("net", own);
            throw new AssertionError("invalid record accepted");
        } catch (java.io.IOException expected) {}
        check(restarted.snapshot() == null && queue.isEmpty());
        restarted.start("net", own, "demo:/new", COMMIT, r -> WorkspaceDownloadJob.Result.success(0, 0));
        queue.remove().run();
        check(restarted.snapshot().result.phase == WorkspaceDownloadJob.Phase.SUCCEEDED);

        jobs.start("net", own, "demo:/", COMMIT, r -> null);
        queue.remove().run();
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.FAILED);
        jobs.start("net", own, "demo:/", COMMIT, r -> { throw new Exception(); });
        queue.remove().run();
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.FAILED);
        WorkspaceDownloadJob.Request confirmed = new WorkspaceDownloadJob.Request("net", own, "demo:/file",
                COMMIT, java.util.UUID.randomUUID().toString(), WorkspaceDownloadJob.Mode.REGISTERED_SOURCE,
                "fixture-source", 1);
        final int[] effects = {0, 0, 0};
        WorkspaceDownloadJob.ApprovedRegistered approval = new WorkspaceDownloadJob.ApprovedRegistered() {
            @Override public WorkspaceDownloadJob.Request request() { return confirmed; }
            @Override public void cancel() { effects[0]++; }
            @Override public void dispose() { effects[1]++; }
            @Override public WorkspaceDownloadJob.Result run(WorkspaceDownloadJob.Request actual) throws Exception {
                check(actual.sameIdentity(confirmed));
                java.util.Properties p = new java.util.Properties();
                try (java.io.InputStream in = Files.newInputStream(own.resolve("workspace-download.request"))) {
                    p.load(in);
                }
                check(p.getProperty("job").equals(confirmed.jobId) && p.getProperty("mode").equals("registered-source"));
                effects[2]++;
                return WorkspaceDownloadJob.Result.failed("cancelled");
            }
        };
        jobs.startConfirmedRegistered(approval);
        check(queue.size() == 1 && effects[2] == 0);
        check(!jobs.cancelRegistered("other", other));
        check(jobs.cancelRegistered("net", own) && effects[0] == 1);
        check(jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.RUNNING);
        queue.remove().run();
        check(effects[1] == 1 && effects[2] == 1 && jobs.snapshot().result.phase == WorkspaceDownloadJob.Phase.FAILED);
        check(!jobs.cancelRegistered("net", own));
        restarted.restore("net", own);
        check(restarted.snapshot().request.sameIdentity(confirmed));
        restarted.resume("net", own, r -> { throw new AssertionError("registered must not downgrade"); });
        check(queue.isEmpty() && restarted.snapshot().result.phase == WorkspaceDownloadJob.Phase.FAILED);
        System.out.println("WorkspaceDownloadJobTest passed");
        } finally {
            Files.deleteIfExists(own.resolve("workspace-download.request"));
            Files.deleteIfExists(other.resolve("workspace-download.request"));
            Files.delete(own);
            Files.delete(other);
            Files.delete(root);
        }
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
