package link.bewith.nexus;

import java.nio.file.Path;

/**
 * In-process service identity and profile mutation hooks; only trusted local
 * callers may prepare and bind an admission. No UI or JNI dispatch here.
 */
final class RegisteredWorkspaceOwner {
    static final RegisteredWorkspaceOwner PROCESS = new RegisteredWorkspaceOwner();
    private final RegisteredWorkspaceLifecycle lifecycle = new RegisteredWorkspaceLifecycle();
    private Object service;
    private Path root;
    private RegisteredWorkspaceLifecycle.Epoch epoch;

    /** Opaque confirmation token. Captures exact runtime epoch and immutable request. */
    static final class Prepared {
        private final RegisteredWorkspaceLifecycle.Epoch epoch;
        private final WorkspaceDownloadJob.Request request;
        private boolean consumed;

        private Prepared(RegisteredWorkspaceLifecycle.Epoch epoch, WorkspaceDownloadJob.Request request) {
            this.epoch = epoch;
            this.request = request;
        }
    }

    synchronized Prepared prepare(WorkspaceDownloadJob.Request request) {
        return prepare(request, service);
    }

    synchronized Prepared prepare(WorkspaceDownloadJob.Request request, Object expectedService) {
        if (service != expectedService || !lifecycle.matches(epoch, service, request))
            throw new IllegalStateException("registered source owner denied");
        return new Prepared(epoch, request);
    }

    /**
     * After local confirmation and scope preparation, atomically consume the
     * token and bind cancellation before the caller may dispatch. No IO, JNI,
     * profile lock, waits or lifecycle reentry from the callback.
     */
    synchronized RegisteredWorkspaceLifecycle.Ticket admit(Prepared prepared,
            WorkspaceDownloadJob.Request request, RegisteredWorkspaceLifecycle.Cancellation cancellation) {
        java.util.Objects.requireNonNull(cancellation);
        if (prepared == null || prepared.consumed) {
            cancellation.cancel();
            throw new IllegalStateException("registered source confirmation denied");
        }
        prepared.consumed = true;
        if (prepared.epoch != epoch || request == null || !prepared.request.sameIdentity(request)) {
            cancellation.cancel();
            throw new IllegalStateException("registered source confirmation denied");
        }
        final RegisteredWorkspaceLifecycle.Ticket ticket;
        try { ticket = lifecycle.admit(epoch, service, request); }
        catch (RuntimeException failure) {
            cancellation.cancel();
            throw failure;
        }
        if (!lifecycle.bind(ticket, request, cancellation)) {
            lifecycle.retire(ticket);
            throw new IllegalStateException("registered source binding denied");
        }
        return ticket;
    }

    synchronized boolean current(RegisteredWorkspaceLifecycle.Ticket ticket,
            WorkspaceDownloadJob.Request request) {
        return lifecycle.current(ticket, request);
    }

    synchronized void retire(RegisteredWorkspaceLifecycle.Ticket ticket) {
        lifecycle.retire(ticket);
    }

    synchronized void serviceCreated(Object instance, Path files) {
        if (instance == null || files == null) throw new IllegalArgumentException("missing owner");
        invalidate();
        service = instance;
        root = files.toAbsolutePath().normalize();
    }

    synchronized void serviceDestroyed(Object instance) {
        if (service != instance) return;
        invalidate();
        service = null;
        root = null;
    }

    synchronized void runtimeDetached(Object instance) {
        if (service == instance) invalidate();
    }

    // Caller holds NetworkProfiles.class and has just verified this selection.
    // This lock never calls into NetworkProfiles or the Android service.
    synchronized RegisteredWorkspaceLifecycle.Epoch runtimeAttached(Object instance,
            Path files, NetworkProfiles.Selection selection) {
        if (service != instance || root == null || !root.equals(files.toAbsolutePath().normalize())
                || selection == null) return null;
        invalidate();
        epoch = lifecycle.activate(instance, selection.profile.id, selection.dataDir);
        return epoch;
    }

    synchronized void beforeSelectionMutation(Path files) {
        if (root != null && root.equals(files.toAbsolutePath().normalize())) {
            invalidate();
            // Selection change retires the service identity itself. Returning
            // to the same profile cannot let a delayed old service reattach.
            service = null;
            root = null;
        }
    }

    synchronized boolean isCurrent(RegisteredWorkspaceLifecycle.Epoch candidate) {
        return candidate != null && epoch == candidate;
    }

    private void invalidate() {
        // Clear wrapper visibility before cancellation. Always retry an
        // outstanding retired ticket if cancellation previously threw.
        epoch = null;
        lifecycle.deactivateAll();
    }
}
