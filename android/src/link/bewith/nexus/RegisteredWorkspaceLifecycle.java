package link.bewith.nexus;

import java.nio.file.Path;
import java.util.Objects;

/**
 * App-local, nonpersistent owner-generation gate for a future registered-source worker.
 * Not wired to Activity or service dispatch. A service identity is an object token,
 * never a string from a request. Every activation (including the same profile)
 * replaces the previous epoch and revokes its task.
 */
final class RegisteredWorkspaceLifecycle {
    interface Cancellation {
        // Must synchronously invalidate the transfer monitor and close its scope.
        // No native calls, registry locks, lifecycle reentry or worker waits.
        void cancel();
    }

    static final class Epoch {
        private final Object service;
        private final String network;
        private final Path directory;

        private Epoch(Object service, String network, Path directory) {
            this.service = service;
            this.network = network;
            this.directory = directory;
        }
    }

    static final class Ticket {
        private final Epoch epoch;
        private final WorkspaceDownloadJob.Request request;
        private Cancellation cancellation;
        private boolean retired;

        private Ticket(Epoch epoch, WorkspaceDownloadJob.Request request) {
            this.epoch = epoch;
            this.request = request;
        }
    }

    private Epoch epoch;
    private Ticket task;

    // All methods are called by trusted in-process owners, never by RPC.
    synchronized Epoch activate(Object service, String network, Path directory) {
        Objects.requireNonNull(service);
        Objects.requireNonNull(network);
        Objects.requireNonNull(directory);
        if (network.isEmpty() || !directory.isAbsolute() || !directory.equals(directory.normalize()))
            throw new IllegalArgumentException("invalid profile identity");
        invalidate();
        epoch = new Epoch(service, network, directory);
        return epoch;
    }

    // Only the process owner coordinator uses this to revoke a failed retirement too.
    synchronized void deactivateAll() { invalidate(); }

    synchronized void deactivate(Epoch owner) {
        if (owner != null && epoch == owner) invalidate();
    }

    synchronized boolean matches(Epoch owner, Object service, WorkspaceDownloadJob.Request request) {
        return owner != null && epoch == owner && owner.service == service
            && request != null && request.mode == WorkspaceDownloadJob.Mode.REGISTERED_SOURCE
            && request.belongsTo(owner.network, owner.directory);
    }

    synchronized Ticket admit(Epoch owner, Object service, WorkspaceDownloadJob.Request request) {
        if (!matches(owner, service, request) || task != null)
            throw new IllegalStateException("registered source owner denied");
        task = new Ticket(owner, request);
        return task;
    }

    // A prepared transfer may arrive after the epoch has been revoked.
    // Cancel even a rejected prepared transfer before returning; no native
    // dispatch may begin before this call succeeds.
    synchronized boolean bind(Ticket ticket, WorkspaceDownloadJob.Request request,
                              Cancellation cancellation) {
        Objects.requireNonNull(cancellation);
        if (!currentTicket(ticket, request) || ticket.cancellation != null) {
            cancellation.cancel();
            return false;
        }
        ticket.cancellation = cancellation;
        return true;
    }

    synchronized boolean current(Ticket ticket, WorkspaceDownloadJob.Request request) {
        return currentTicket(ticket, request) && ticket.cancellation != null;
    }

    private boolean currentTicket(Ticket ticket, WorkspaceDownloadJob.Request request) {
        return ticket != null && task == ticket && !ticket.retired
            && epoch == ticket.epoch && request != null && ticket.request.sameIdentity(request);
    }

    // User cancellation and worker completion both retire the transfer.
    // Stale completion cannot revoke a replacement task.
    synchronized void retire(Ticket ticket) {
        if (ticket != null && task == ticket) retireTask();
    }

    private void invalidate() {
        epoch = null; // fail closed before attempting cancellation
        retireTask();
    }

    private void retireTask() {
        if (task == null) return;
        task.retired = true;
        // If an unexpected callback exception occurs, keep the retired ticket.
        // Future activation/admission must not proceed until cancellation succeeds.
        if (task.cancellation != null) task.cancellation.cancel();
        task = null;
    }
}
