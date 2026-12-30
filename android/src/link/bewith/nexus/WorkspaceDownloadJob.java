package link.bewith.nexus;

import java.io.IOException;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.StandardCopyOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.channels.FileChannel;
import java.util.Properties;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.Executor;

/** Single-flight download with one durable request per network. Resume is explicit. */
final class WorkspaceDownloadJob {
    enum Phase { RUNNING, SUCCEEDED, FAILED }
    enum Mode { WORKSPACE, REGISTERED_SOURCE }

    static final class Request {
        final String networkId;
        final Path dataDir;
        final String path;
        final String commit;
        final String jobId;
        final Mode mode;
        final String sourceId;
        final long sourceRevision;

        Request(String networkId, Path dataDir, String path, String commit) {
            this(networkId, dataDir, path, commit, UUID.randomUUID().toString(), Mode.WORKSPACE, "", 0);
        }

        Request(String networkId, Path dataDir, String path, String commit, String jobId) {
            this(networkId, dataDir, path, commit, jobId, Mode.WORKSPACE, "", 0);
        }

        Request(String networkId, Path dataDir, String path, String commit, String jobId,
                Mode mode, String sourceId, long sourceRevision) {
            if (mode == null || sourceId == null ||
                    (mode == Mode.WORKSPACE && (!sourceId.isEmpty() || sourceRevision != 0)) ||
                    (mode == Mode.REGISTERED_SOURCE && (!sourceId.matches("[A-Za-z0-9-]{1,64}") || sourceRevision != 1)))
                throw new IllegalArgumentException("下载来源身份无效");
            this.mode = mode;
            this.sourceId = sourceId;
            this.sourceRevision = sourceRevision;
            this.networkId = networkId;
            this.dataDir = dataDir;
            this.path = path;
            this.commit = commit;
            this.jobId = UUID.fromString(jobId).toString();
        }

        boolean sameIdentity(Request other) {
            return belongsTo(other.networkId, other.dataDir) && jobId.equals(other.jobId)
                && path.equals(other.path) && commit.equals(other.commit) && mode == other.mode
                && sourceId.equals(other.sourceId) && sourceRevision == other.sourceRevision;
        }

        boolean belongsTo(String networkId, Path dataDir) {
            return this.networkId.equals(networkId) && this.dataDir.equals(dataDir);
        }
    }

    static final class Result {
        final Phase phase;
        final long files;
        final long bytes;
        final long reusedPayloadBytes;
        final long materializedPayloadBytes;
        final String error;

        private Result(Phase phase, long files, long bytes, long reused, long materialized, String error) {
            this.phase = phase;
            this.files = files;
            this.bytes = bytes;
            this.reusedPayloadBytes = reused;
            this.materializedPayloadBytes = materialized;
            this.error = error;
        }

        static Result running() { return new Result(Phase.RUNNING, 0, 0, -1, -1, ""); }
        static Result success(long files, long bytes) {
            return successWithPayload(files, bytes, false, null, false, null);
        }

        // Optional pair for compatibility with older native receipts. Reject partial,
        // non-integer or inconsistent accounting rather than guessing.
        static Result successWithPayload(long files, long bytes, boolean hasReused, Object reused,
                boolean hasMaterialized, Object materialized) {
            if (files < 0 || bytes < 0) throw new IllegalArgumentException("无效下载回执");
            if (!hasReused && !hasMaterialized) {
                return new Result(Phase.SUCCEEDED, files, bytes, -1, -1, "");
            }
            if (!hasReused || !hasMaterialized
                    || !(reused instanceof Integer || reused instanceof Long)
                    || !(materialized instanceof Integer || materialized instanceof Long)) {
                throw new IllegalArgumentException("无效内容字节统计");
            }
            long r = ((Number) reused).longValue();
            long m = ((Number) materialized).longValue();
            // Subtract instead of adding, to avoid overflow from an invalid receipt.
            if (r < 0 || m < 0 || r > bytes || m != bytes - r) {
                throw new IllegalArgumentException("内容字节统计与下载回执不一致");
            }
            return new Result(Phase.SUCCEEDED, files, bytes, r, m, "");
        }

        String payloadSummary() {
            if (phase != Phase.SUCCEEDED || reusedPayloadBytes < 0) return "";
            return "\n本次复用 " + reusedPayloadBytes + " 字节，新写入 " + materializedPayloadBytes
                    + " 字节（内容大小，非网络流量）。";
        }

        static Result failed(String error) {
            return new Result(Phase.FAILED, 0, 0, -1, -1, error);
        }
    }

    static final class Snapshot {
        final Request request;
        final Result result;

        Snapshot(Request request, Result result) {
            this.request = request;
            this.result = result;
        }
    }

    interface Runner {
        Result run(Request request) throws Exception;
    }

    private Snapshot latest;
    private ApprovedRegistered activeRegistered;
    private final Executor executor;

    WorkspaceDownloadJob(Executor executor) { this.executor = executor; }

    synchronized Snapshot snapshot() { return latest; }

    static String pinnedCommit(String value) {
        String trimmed = value.trim();
        if (!trimmed.matches("[0-9a-fA-F]{64}")) {
            throw new IllegalArgumentException("请输入完整的 64 位十六进制提交号");
        }
        return trimmed.toLowerCase(Locale.ROOT);
    }

    static String workspacePath(String value) {
        // Native DrivePath remains authoritative; do not silently rewrite legitimate filename spaces.
        if (value.length() == 0 || value.length() > 4096 || value.indexOf(":/") <= 0 || value.indexOf('\0') >= 0
                || value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("请输入工作区路径，例如 demo:/folder");
        }
        return value;
    }

    private static Path record(Path dir) { return dir.resolve("workspace-download.request"); }

    private static void persist(Request request) throws IOException {
        Properties p = new Properties();
        p.setProperty("version", "2");
        p.setProperty("mode", request.mode == Mode.WORKSPACE ? "workspace" : "registered-source");
        if (request.mode == Mode.REGISTERED_SOURCE) {
            p.setProperty("source_id", request.sourceId);
            p.setProperty("source_revision", Long.toString(request.sourceRevision));
        }
        p.setProperty("network", request.networkId);
        p.setProperty("path", request.path);
        p.setProperty("commit", request.commit);
        p.setProperty("job", request.jobId);
        Path temp = Files.createTempFile(request.dataDir, ".workspace-download-", ".tmp");
        try {
            try (FileOutputStream out = new FileOutputStream(temp.toFile())) {
                p.store(out, null);
                out.getFD().sync();
            }
            Files.move(temp, record(request.dataDir),
                    StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            // Best effort directory sync: Android providers may not open a directory
            // as a FileChannel. Atomic rename is mandatory; power-loss durability is
            // not claimed where the parent cannot be synced.
            try (FileChannel parent = FileChannel.open(request.dataDir, StandardOpenOption.READ)) {
                parent.force(true);
            } catch (IOException | UnsupportedOperationException ignored) {}
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    synchronized void restore(String network, Path dir) throws IOException {
        if (latest != null && latest.result.phase == Phase.RUNNING) return;
        Snapshot previous = latest;
        latest = null;
        Path file = record(dir);
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            latest = null;
            return;
        }
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || Files.size(file) > 65536) {
            latest = null;
            throw new IOException("下载任务记录无效");
        }
        Properties p = new Properties();
        try {
            try (InputStream in = Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS)) {
                p.load(in);
            }
            if (!network.equals(p.getProperty("network"))) throw new IllegalArgumentException();
            String version = p.getProperty("version");
            String mode = p.getProperty("mode");
            Mode selected;
            String sourceId = "";
            long sourceRevision = 0;
            if ((version == null && mode == null) || ("2".equals(version) && "workspace".equals(mode))) {
                // Legacy files never had source fields. Mixed records cannot downgrade.
                if (p.containsKey("source_id") || p.containsKey("source_revision"))
                    throw new IllegalArgumentException();
                selected = Mode.WORKSPACE;
            } else if ("2".equals(version) && "registered-source".equals(mode)) {
                selected = Mode.REGISTERED_SOURCE;
                sourceId = p.getProperty("source_id");
                sourceRevision = Long.parseLong(p.getProperty("source_revision"));
            } else throw new IllegalArgumentException();
            Request request = new Request(network, dir, workspacePath(p.getProperty("path")),
                    pinnedCommit(p.getProperty("commit")), p.getProperty("job"), selected, sourceId, sourceRevision);
            if (previous != null && previous.request.belongsTo(network, dir)
                    && previous.request.jobId.equals(request.jobId)) {
                if (!previous.request.sameIdentity(request)) throw new IllegalArgumentException();
                latest = previous;
                return;
            }
            latest = new Snapshot(request, Result.failed(request.mode == Mode.REGISTERED_SOURCE
                    ? "上次任务状态待确认；请检查私有下载或重新确认来源和连接"
                    : "上次任务状态待确认，请继续下载"));
        } catch (IllegalArgumentException | NullPointerException | UnsupportedOperationException error) {
            latest = null;
            throw new IOException("下载任务记录无效", error);
        } catch (IOException error) {
            latest = null;
            throw error;
        }
    }

    synchronized Request resume(String network, Path dir, Runner runner) {
        if (latest == null || !latest.request.belongsTo(network, dir)
                || latest.result.phase != Phase.FAILED) {
            throw new IllegalStateException("没有当前网络可以恢复的任务");
        }
        Request request = latest.request;
        launch(request, runner);
        return request;
    }

    synchronized Request start(String networkId, Path dataDir, String path, String commit, Runner runner) {
        if (latest != null && latest.result.phase == Phase.RUNNING) {
            throw new IllegalStateException("已有下载任务正在运行");
        }
        final Request request = new Request(networkId, dataDir, workspacePath(path), pinnedCommit(commit));
        return startRequest(request, runner);
    }

    /** Internal future registration entry; no UI or transport is enabled yet. */
    synchronized Request startRegistered(String networkId, Path dataDir, String path, String commit,
            String sourceId, long revision, Runner runner) {
        if (latest != null && latest.result.phase == Phase.RUNNING)
            throw new IllegalStateException("已有下载任务正在运行");
        Request request = new Request(networkId, dataDir, workspacePath(path), pinnedCommit(commit),
            UUID.randomUUID().toString(), Mode.REGISTERED_SOURCE, sourceId, revision);
        return startRequest(request, runner);
    }

    /** Re-read the durable request before preparing and again before starting.
     * No transport or old network grant is restored by this lookup. */
    synchronized Request registeredRecoveryRequest(String network, Path dir) throws IOException {
        Snapshot previous = latest;
        if (previous == null || previous.result.phase != Phase.FAILED
                || previous.request.mode != Mode.REGISTERED_SOURCE
                || !previous.request.belongsTo(network, dir))
            throw new IllegalStateException("没有当前网络可以重新确认的来源任务");
        restore(network, dir);
        if (latest == null || latest.result.phase != Phase.FAILED
                || !previous.request.sameIdentity(latest.request))
            throw new IllegalStateException("来源任务身份已变更");
        return latest.request;
    }

    /** The freshly admitted token must refer to the exact persisted task. */
    synchronized Request startReconfirmedRegistered(ApprovedRegistered approved) throws IOException {
        if (approved == null) throw new IllegalArgumentException("缺少已确认来源");
        boolean accepted = false;
        try {
            Request request = approved.request();
            if (request == null || request.mode != Mode.REGISTERED_SOURCE
                    || latest == null || latest.result.phase != Phase.FAILED
                    || !latest.request.sameIdentity(request)
                    || !registeredRecoveryRequest(request.networkId, request.dataDir).sameIdentity(request))
                throw new IllegalStateException("来源任务身份已变更");
            accepted = true;
            return startConfirmedRegistered(approved);
        } finally {
            if (!accepted) approved.dispose();
        }
    }

    /** Already admitted trusted local registered transfer. No generic runner fallback. */
    interface ApprovedRegistered extends Runner {
        Request request();
        void cancel();
        void dispose();
    }

    synchronized Request startConfirmedRegistered(ApprovedRegistered approved) {
        if (approved == null) throw new IllegalArgumentException("缺少已确认来源");
        Request request = approved.request();
        if (request == null || request.mode != Mode.REGISTERED_SOURCE
                || (latest != null && latest.result.phase == Phase.RUNNING)) {
            approved.dispose();
            throw new IllegalStateException("已有下载任务或来源身份无效");
        }
        try { persist(request); }
        catch (IOException | RuntimeException error) {
            approved.dispose();
            throw new IllegalStateException("无法保存下载任务", error);
        }
        latest = new Snapshot(request, Result.running());
        activeRegistered = approved;
        try {
            executor.execute(new Runnable() {
                @Override public void run() {
                    Result result;
                    try {
                        result = approved.run(request);
                        if (result == null || result.phase == Phase.RUNNING)
                            result = Result.failed("未收到完整下载回执");
                    } catch (Exception | LinkageError error) {
                        result = Result.failed("来源下载未完成");
                    } finally {
                        approved.dispose();
                    }
                    complete(request, result);
                }
            });
        } catch (RuntimeException error) {
            approved.dispose();
            activeRegistered = null;
            latest = new Snapshot(request, Result.failed("无法启动下载线程"));
        }
        return request;
    }

    synchronized boolean cancelRegistered(String network, Path dir) {
        if (activeRegistered == null || latest == null || latest.result.phase != Phase.RUNNING
                || !latest.request.belongsTo(network, dir)) return false;
        // Close scope synchronously; keep RUNNING until the worker reports actual
        // verified publication or failure. A late cancellation cannot undo a commit.
        activeRegistered.cancel();
        return true;
    }

    private Request startRequest(Request request, Runner runner) {
        try {
            persist(request);
        } catch (IOException e) {
            throw new IllegalStateException("无法保存下载任务", e);
        }
        launch(request, runner);
        return request;
    }

    private void launch(final Request request, Runner runner) {
        latest = new Snapshot(request, Result.running());
        // The registered-source bridge is not enabled. Do not dispatch to the
        // ordinary runner, even on process-death recovery.
        if (request.mode == Mode.REGISTERED_SOURCE) {
            latest = new Snapshot(request, Result.failed("已登记来源的下载通道尚不可用；不会回退到 Workspace"));
            return;
        }
        try {
            executor.execute(new Runnable() {
                @Override public void run() {
                    Result result;
                    try {
                        result = runner.run(request);
                        if (result == null || result.phase == Phase.RUNNING) {
                            result = Result.failed("未收到完整下载回执");
                        }
                    } catch (Exception | LinkageError error) {
                        result = Result.failed("无法完成下载：" + error.getClass().getSimpleName());
                    }
                    complete(request, result);
                }
            });
        } catch (RuntimeException error) {
            latest = new Snapshot(request, Result.failed("无法启动下载线程"));
        }
    }

    private synchronized void complete(Request request, Result result) {
        if (latest != null && latest.request == request && latest.result.phase == Phase.RUNNING) {
            activeRegistered = null;
            latest = new Snapshot(request, result);
        }
    }
}
