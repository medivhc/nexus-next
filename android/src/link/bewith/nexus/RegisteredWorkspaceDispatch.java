package link.bewith.nexus;

import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import java.io.IOException;
import java.util.List;
import org.json.JSONObject;

/** Local, user-confirmed registered-source transfer; no unrestricted transport. */
final class RegisteredWorkspaceDispatch implements AutoCloseable {
    final WorkspaceDownloadJob.Request request;
    final long size;
    final String manifest, hostname, leaf;
    final List<WorkspaceNetworkScope.Candidate> candidates;
    private final RegisteredWorkspaceOwner.Prepared prepared;
    private final ParcelFileDescriptor profile;
    private final WorkspaceNetworkScope scope;
    private boolean consumed;

    private RegisteredWorkspaceDispatch(WorkspaceDownloadJob.Request request,
            RegisteredWorkspaceOwner.Prepared prepared, ParcelFileDescriptor profile,
            WorkspaceNetworkScope scope, JSONObject descriptor,
            List<WorkspaceNetworkScope.Candidate> candidates) throws Exception {
        this.request = request;
        this.prepared = prepared;
        this.profile = profile;
        this.scope = scope;
        this.candidates = candidates;
        size = descriptor.getLong("size");
        manifest = descriptor.getString("manifest");
        hostname = descriptor.getString("tls_dns_name");
        leaf = descriptor.getString("cert_sha256");
        if (!descriptor.getString("id").equals(request.sourceId)
                || descriptor.getLong("revision") != request.sourceRevision
                || !descriptor.getString("path").equals(request.path)
                || !descriptor.getString("commit").equals(request.commit)
                || !manifest.matches("[0-9a-f]{64}") || !leaf.matches("[0-9a-f]{64}")
                || size < 0 || size > 128L * 1024 * 1024 || candidates.isEmpty())
            throw new IOException("来源或路径未确认");
    }

    static RegisteredWorkspaceDispatch prepare(NetworkProfiles.Selection selected,
            WorkspaceDownloadJob.Request request) throws Exception {
        NexusVpnService service = NexusVpnService.registeredDownloadService(selected);
        if (service == null || !request.belongsTo(selected.profile.id, selected.dataDir))
            throw new IOException("当前网络服务未就绪");
        RegisteredWorkspaceOwner.Prepared token =
                RegisteredWorkspaceOwner.PROCESS.prepare(request, service);
        int raw = NexusCore.nativeOpenDriveSourceProfile(request.dataDir.toString());
        if (raw < 0) throw new IOException("目录未确认");
        ParcelFileDescriptor fd = ParcelFileDescriptor.adoptFd(raw);
        WorkspaceNetworkScope scope = null;
        boolean success = false;
        try {
            JSONObject reply = new JSONObject(NexusCore.nativeDriveSource(fd.getFd(), "prepare",
                    request.sourceId, request.path, request.commit, "", "", false));
            if (!reply.optBoolean("ok")) throw new IOException("来源未确认");
            scope = new WorkspaceNetworkScope(service);
            List<WorkspaceNetworkScope.Candidate> paths = scope.candidates();
            long deadline = SystemClock.elapsedRealtime() + 5000;
            while (paths.isEmpty() && SystemClock.elapsedRealtime() < deadline) {
                SystemClock.sleep(100);
                paths = scope.candidates();
            }
            RegisteredWorkspaceDispatch result = new RegisteredWorkspaceDispatch(request, token,
                    fd, scope, reply.getJSONObject("source"), paths);
            success = true;
            return result;
        } finally {
            if (!success) {
                if (scope != null) scope.close();
                try { fd.close(); } catch (IOException ignored) {}
            }
        }
    }

    /** Explicit choice of exact observation, no refresh or fallback. */
    synchronized WorkspaceDownloadJob.ApprovedRegistered confirm(WorkspaceNetworkScope.Candidate chosen,
            boolean allowMetered, boolean allowCellular) throws Exception {
        if (consumed || !candidates.contains(chosen)) throw new IOException("确认已失效");
        WorkspaceDownloadJob.ApprovedRegistered result = null;
        try {
            WorkspaceNetworkScope.Grant grant = scope.authorizeCandidate(request.jobId,
                    chosen, allowMetered, allowCellular);
            final RegisteredWorkspaceHttps bridge =
                    new RegisteredWorkspaceHttps(scope, grant, request.jobId, 300000, size);
            final RegisteredWorkspaceLifecycle.Ticket ticket = RegisteredWorkspaceOwner.PROCESS.admit(
                    prepared, request, new RegisteredWorkspaceLifecycle.Cancellation() {
                        @Override public void cancel() { bridge.cancel(); }
                    });
            result = new WorkspaceDownloadJob.ApprovedRegistered() {
                private boolean disposed;
                @Override public WorkspaceDownloadJob.Request request() { return request; }
                @Override public WorkspaceDownloadJob.Result run(WorkspaceDownloadJob.Request exact) throws Exception {
                    if (!request.sameIdentity(exact) || !RegisteredWorkspaceOwner.PROCESS.current(ticket, exact))
                        return WorkspaceDownloadJob.Result.failed("来源确认已失效");
                    String raw = NexusCore.nativeDriveDownloadRegistered(bridge, profile.getFd(),
                            request.jobId, request.path, request.commit, request.sourceId,
                            request.sourceRevision, 300000);
                    // Native validates pinned authority/identity, scope and integrity again
                    // at final publication; successful receipt describes actual commit.
                    WorkspaceDownloadJob.Result receipt = WorkspaceDownloadActivity.verifyReceipt(request, raw);
                    if (receipt.phase == WorkspaceDownloadJob.Phase.SUCCEEDED
                            && (receipt.files != 1 || receipt.bytes != size))
                        return WorkspaceDownloadJob.Result.failed("来源回执大小不符");
                    return receipt;
                }
                @Override public void cancel() { bridge.cancel(); }
                @Override public synchronized void dispose() {
                    if (disposed) return;
                    disposed = true;
                    try { RegisteredWorkspaceOwner.PROCESS.retire(ticket); }
                    finally {
                        bridge.cancel();
                        try { profile.close(); } catch (IOException ignored) {}
                    }
                }
            };
            consumed = true;
            return result;
        } finally {
            if (result == null) close();
        }
    }

    @Override public synchronized void close() {
        if (consumed) return; // transfer owns resources after confirmation
        consumed = true;
        scope.close();
        try { profile.close(); } catch (IOException ignored) {}
    }
}
