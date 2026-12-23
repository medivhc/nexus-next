package link.bewith.nexus;

import java.nio.file.Path;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.Executor;

/** Process-local, single-flight download state. It makes no claim of recovery after process death. */
final class WorkspaceDownloadJob {
    enum Phase { RUNNING, SUCCEEDED, FAILED }

    static final class Request {
        final String networkId;
        final Path dataDir;
        final String path;
        final String commit;
        final String jobId;

        Request(String networkId, Path dataDir, String path, String commit) {
            this.networkId = networkId;
            this.dataDir = dataDir;
            this.path = path;
            this.commit = commit;
            this.jobId = UUID.randomUUID().toString();
        }

        boolean belongsTo(String networkId, Path dataDir) {
            return this.networkId.equals(networkId) && this.dataDir.equals(dataDir);
        }
    }

    static final class Result {
        final Phase phase;
        final long files;
        final long bytes;
        final String error;

        private Result(Phase phase, long files, long bytes, String error) {
            this.phase = phase;
            this.files = files;
            this.bytes = bytes;
            this.error = error;
        }

        static Result running() { return new Result(Phase.RUNNING, 0, 0, ""); }
        static Result success(long files, long bytes) {
            if (files < 0 || bytes < 0) throw new IllegalArgumentException("无效下载回执");
            return new Result(Phase.SUCCEEDED, files, bytes, "");
        }
        static Result failed(String error) {
            return new Result(Phase.FAILED, 0, 0, error);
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
        if (value.length() == 0 || value.indexOf(":/") <= 0 || value.indexOf('\0') >= 0
                || value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0) {
            throw new IllegalArgumentException("请输入工作区路径，例如 demo:/folder");
        }
        return value;
    }

    synchronized Request start(String networkId, Path dataDir, String path, String commit, Runner runner) {
        if (latest != null && latest.result.phase == Phase.RUNNING) {
            throw new IllegalStateException("已有下载任务正在运行");
        }
        final Request request = new Request(networkId, dataDir, workspacePath(path), pinnedCommit(commit));
        latest = new Snapshot(request, Result.running());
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
        return request;
    }

    private synchronized void complete(Request request, Result result) {
        if (latest != null && latest.request == request && latest.result.phase == Phase.RUNNING) {
            latest = new Snapshot(request, result);
        }
    }
}
