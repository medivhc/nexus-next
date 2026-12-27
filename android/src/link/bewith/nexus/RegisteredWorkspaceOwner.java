package link.bewith.nexus;

import java.nio.file.Path;

/**
 * In-process service identity and profile mutation hooks. No task admission API
 * is exposed here: registered-source dispatch remains disabled.
 */
final class RegisteredWorkspaceOwner {
    static final RegisteredWorkspaceOwner PROCESS = new RegisteredWorkspaceOwner();
    private final RegisteredWorkspaceLifecycle lifecycle = new RegisteredWorkspaceLifecycle();
    private Object service;
    private Path root;
    private RegisteredWorkspaceLifecycle.Epoch epoch;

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
