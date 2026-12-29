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
        // The generic runner still cannot replay a registered task. Fresh
        // confirmation must use exactly the durable request, not edited fields.
        WorkspaceDownloadJob.Request retrySource = restarted.registeredRecoveryRequest("net", own);
        check(retrySource.sameIdentity(confirmed));
        for (WorkspaceDownloadJob.Request bad : new WorkspaceDownloadJob.Request[] {
                new WorkspaceDownloadJob.Request("net", own, "demo:/different", COMMIT,
                        confirmed.jobId, confirmed.mode, confirmed.sourceId, 1),
                new WorkspaceDownloadJob.Request("net", own, confirmed.path, "f".repeat(64),
                        confirmed.jobId, confirmed.mode, confirmed.sourceId, 1),
                new WorkspaceDownloadJob.Request("net", own, confirmed.path, COMMIT,
                        confirmed.jobId, confirmed.mode, "other-source", 1),
                new WorkspaceDownloadJob.Request("other", other, confirmed.path, COMMIT,
                        confirmed.jobId, confirmed.mode, confirmed.sourceId, 1),
                new WorkspaceDownloadJob.Request("net", own, confirmed.path, COMMIT,
                        java.util.UUID.randomUUID().toString(), confirmed.mode, confirmed.sourceId, 1)
        }) {
            int[] counts = {0, 0};
            rejectRecovery(() -> restarted.startReconfirmedRegistered(recovery(bad, counts)));
            check(counts[0] == 1 && counts[1] == 0 && queue.isEmpty());
        }
        reject(() -> new WorkspaceDownloadJob.Request("net", own, confirmed.path, COMMIT,
                confirmed.jobId, confirmed.mode, confirmed.sourceId, 2));
        Path durable = own.resolve("workspace-download.request");
        byte[] valid = Files.readAllBytes(durable);
        // Replacing the request with another valid task between preparation and
        // confirmation must not silently retarget the old confirmation.
        java.util.Properties changed = new java.util.Properties();
        try (java.io.InputStream in = Files.newInputStream(durable)) { changed.load(in); }
        changed.setProperty("job", java.util.UUID.randomUUID().toString());
        try (java.io.OutputStream out = Files.newOutputStream(durable)) { changed.store(out, null); }
        byte[] replacement = Files.readAllBytes(durable);
        int[] retarget = {0, 0};
        rejectRecovery(() -> restarted.startReconfirmedRegistered(recovery(retrySource, retarget)));
        check(retarget[0] == 1 && retarget[1] == 0 && queue.isEmpty());
        check(java.util.Arrays.equals(replacement, Files.readAllBytes(durable)));
        Files.write(durable, valid);
        restarted.restore("net", own);
        Files.writeString(durable, "version=2\nmode=registered-source\n");
        int[] staleCounts = {0, 0};
        rejectRecovery(() -> restarted.startReconfirmedRegistered(recovery(retrySource, staleCounts)));
        check(staleCounts[0] == 1 && staleCounts[1] == 0 && queue.isEmpty());
        Files.write(durable, valid);
        restarted.restore("net", own);
        WorkspaceDownloadJob.Request fresh = restarted.registeredRecoveryRequest("net", own);
        int[] counts = {0, 0};
        restarted.startReconfirmedRegistered(recovery(fresh, counts));
        check(restarted.snapshot().request.sameIdentity(confirmed));
        check(queue.size() == 1 && counts[1] == 0);
        queue.remove().run();
        check(counts[0] == 1 && counts[1] == 1);
        check(restarted.snapshot().result.phase == WorkspaceDownloadJob.Phase.SUCCEEDED);
        check(restarted.snapshot().result.reusedPayloadBytes == 42);
        int[] replay = {0, 0};
        rejectRecovery(() -> restarted.startReconfirmedRegistered(recovery(fresh, replay)));
        check(replay[0] == 1 && replay[1] == 0 && queue.isEmpty());
        // Process death also loses a success receipt: only the request survives.
        // It starts no jobs automatically; explicit fresh approval can recover.
        WorkspaceDownloadJob afterSuccess = new WorkspaceDownloadJob(deferred);
        afterSuccess.restore("net", own);
        check(queue.isEmpty() && afterSuccess.snapshot().result.phase == WorkspaceDownloadJob.Phase.FAILED);
        check(afterSuccess.snapshot().request.sameIdentity(confirmed));
        int[] afterCounts = {0, 0};
        afterSuccess.startReconfirmedRegistered(recovery(afterSuccess.registeredRecoveryRequest("net", own), afterCounts));
        check(queue.size() == 1);
        queue.remove().run();
        check(afterCounts[0] == 1 && afterCounts[1] == 1);
        check(afterSuccess.snapshot().result.phase == WorkspaceDownloadJob.Phase.SUCCEEDED);
        System.out.println("WorkspaceDownloadJobTest passed");
        } finally {
            Files.deleteIfExists(own.resolve("workspace-download.request"));
            Files.deleteIfExists(other.resolve("workspace-download.request"));
            Files.delete(own);
            Files.delete(other);
            Files.delete(root);
        }
    }

    private static WorkspaceDownloadJob.ApprovedRegistered recovery(WorkspaceDownloadJob.Request expected, int[] counts) {
        return new WorkspaceDownloadJob.ApprovedRegistered() {
            @Override public WorkspaceDownloadJob.Request request() { return expected; }
            @Override public void cancel() {}
            @Override public void dispose() { counts[0]++; }
            @Override public WorkspaceDownloadJob.Result run(WorkspaceDownloadJob.Request request) {
                check(request.sameIdentity(expected));
                counts[1]++;
                return WorkspaceDownloadJob.Result.successWithPayload(1, 42, true, 42, true, 0);
            }
        };
    }

    private interface RecoveryAction { void run() throws Exception; }
    private static void rejectRecovery(RecoveryAction action) throws Exception {
        try {
            action.run();
            throw new AssertionError("unexpected recovery");
        } catch (IllegalArgumentException | IllegalStateException | java.io.IOException expected) {}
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
