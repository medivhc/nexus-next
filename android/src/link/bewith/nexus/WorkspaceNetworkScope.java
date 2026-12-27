package link.bewith.nexus;

import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.Proxy;
import java.net.UnknownHostException;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * Experimental platform adapter, deliberately not used by the downloader.
 * Only a trusted local task owner may grant a network; no remote input selects one.
 * No fallback to a process default network, no physical byte quota.
 */
final class WorkspaceNetworkScope implements Closeable {
    private final VpnService vpn;
    private final ConnectivityManager connectivity;
    private final Map<Network, Entry> entries = new HashMap<>();
    private long generation;
    private boolean closed;

    private static final class Entry {
        final Network network;
        long generation;
        NetworkCapabilities capabilities;
        boolean linkKnown;
        Boolean blocked;
        final Set<Socket> sockets = new HashSet<>();

        Entry(Network network, long generation) {
            this.network = network;
            this.generation = generation;
        }
    }

    /** Immutable grant minted by this scope; never serialized or accepted from wire. */
    static final class Grant {
        private final WorkspaceNetworkScope owner;
        private final String taskId;
        private final Network network;
        private final long handle;
        private final long generation;
        private final boolean allowMetered;
        private final boolean allowCellular;

        private Grant(WorkspaceNetworkScope owner, String taskId, Entry entry,
                      boolean allowMetered, boolean allowCellular) {
            this.owner = owner;
            this.taskId = taskId;
            this.network = entry.network;
            this.handle = entry.network.getNetworkHandle();
            this.generation = entry.generation;
            this.allowMetered = allowMetered;
            this.allowCellular = allowCellular;
        }
    }

    /** Socket is owned by the scope until closed; every reclassification closes it. */
    static final class Connection implements Closeable {
        private final WorkspaceNetworkScope owner;
        private final Network network;
        private final Socket socket;

        private Connection(WorkspaceNetworkScope owner, Network network, Socket socket) {
            this.owner = owner;
            this.network = network;
            this.socket = socket;
        }

        // Future transfer integration must revalidate on writes and retain the owner.
        Socket socket() { return socket; }

        @Override public void close() {
            owner.release(network, socket);
        }
    }

    private final ConnectivityManager.NetworkCallback callback =
            new ConnectivityManager.NetworkCallback() {
        @Override public void onAvailable(Network network) {
            synchronized (WorkspaceNetworkScope.this) {
                if (closed) return;
                Entry old = entries.remove(network);
                if (old != null) invalidate(old);
                entries.put(network, new Entry(network, nextGeneration()));
            }
        }

        @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
            synchronized (WorkspaceNetworkScope.this) {
                Entry entry = entries.get(network);
                if (closed || entry == null) return;
                invalidate(entry);
                entry.capabilities = new NetworkCapabilities(caps);
            }
        }

        @Override public void onLinkPropertiesChanged(Network network, LinkProperties properties) {
            synchronized (WorkspaceNetworkScope.this) {
                Entry entry = entries.get(network);
                if (closed || entry == null) return;
                invalidate(entry);
                entry.linkKnown = properties != null;
            }
        }

        @Override public void onBlockedStatusChanged(Network network, boolean blocked) {
            synchronized (WorkspaceNetworkScope.this) {
                Entry entry = entries.get(network);
                if (closed || entry == null) return;
                invalidate(entry);
                entry.blocked = blocked;
            }
        }

        @Override public void onLost(Network network) {
            synchronized (WorkspaceNetworkScope.this) {
                Entry entry = entries.remove(network);
                if (entry != null) invalidate(entry);
            }
        }
    };

    WorkspaceNetworkScope(VpnService vpn) throws IOException {
        // Q delivers blocked status with availability callbacks. Older releases
        // are intentionally unsupported by this experiment, rather than assume.
        if (vpn == null || Build.VERSION.SDK_INT < 29) {
            throw new IOException("explicit path scope unavailable");
        }
        this.vpn = vpn;
        this.connectivity = (ConnectivityManager) vpn.getSystemService(
                android.content.Context.CONNECTIVITY_SERVICE);
        if (connectivity == null) throw new IOException("connectivity unavailable");
        try {
            connectivity.registerNetworkCallback(new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(), callback);
        } catch (RuntimeException e) {
            close();
            throw new IOException("network observation unavailable", e);
        }
    }

    private long nextGeneration() {
        // Saturate and refuse grants rather than reuse any generation.
        if (generation < Long.MAX_VALUE) generation++;
        return generation;
    }

    private void invalidate(Entry entry) {
        entry.generation = nextGeneration();
        for (Socket socket : entry.sockets) closeSocket(socket);
        entry.sockets.clear();
    }

    private static boolean eligible(Entry entry, boolean allowMetered, boolean allowCellular) {
        NetworkCapabilities caps = entry.capabilities;
        if (caps == null || !entry.linkKnown || !Boolean.FALSE.equals(entry.blocked)
                || entry.network.getNetworkHandle() == 0
                || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return false;
        boolean cellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
        boolean wifiOrEthernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET);
        // Other or mixed transport classes are unknown. Do not infer from name.
        if (cellular == wifiOrEthernet) return false;
        boolean metered = !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED);
        return (!cellular || allowCellular) && (!metered || allowMetered);
    }

    /** A local owner must explicitly authorize both task and selected handle. */
    synchronized Grant authorize(String taskId, long handle,
                                 boolean allowMetered, boolean allowCellular) throws IOException {
        if (closed || taskId == null || taskId.isEmpty() || taskId.length() > 128 || handle == 0
                || generation == Long.MAX_VALUE) throw new IOException("invalid path authorization");
        Entry candidate = null;
        for (Entry entry : entries.values()) {
            if (entry.network.getNetworkHandle() == handle) {
                if (candidate != null) throw new IOException("ambiguous path handle");
                candidate = entry;
            }
        }
        if (candidate == null || !eligible(candidate, allowMetered, allowCellular)) {
            throw new IOException("path is not eligible");
        }
        return new Grant(this, taskId, candidate, allowMetered, allowCellular);
    }

    private synchronized Entry verify(Grant grant) throws IOException {
        if (closed || grant == null || grant.owner != this || grant.taskId.isEmpty()
                || generation == Long.MAX_VALUE) throw new IOException("path grant invalid");
        Entry entry = entries.get(grant.network);
        if (entry == null || entry.generation != grant.generation
                || entry.network.getNetworkHandle() != grant.handle
                || !eligible(entry, grant.allowMetered, grant.allowCellular)) {
            throw new IOException("path changed or no longer eligible");
        }
        return entry;
    }

    /** Internal test seam: validate the task binding and current callback state. */
    synchronized void checkTask(Grant grant, String taskId) throws IOException {
        verify(grant);
        if (!grant.taskId.equals(taskId)) throw new IOException("path task mismatch");
    }

    /** Package-private trusted publication callback. Never call arbitrary remote code. */
    interface Publication {
        void commit() throws IOException;
    }

    /**
     * Serialize the final local commit with network generation callbacks.
     * The caller must already hold its native source/registry guard and
     * task cancellation/budget guard, and must never acquire those locks
     * inside this callback. No DNS, socket IO, or awaiting another thread
     * while holding the monitor. JNI publication must be synchronous.
     * A valid grant does NOT authorize a file, source or native path.
     */
    synchronized void withPublicationGuard(Grant grant, String taskId,
                                           Publication publication) throws IOException {
        checkTask(grant, taskId);
        if (publication == null) throw new IOException("missing publication");
        publication.commit();
    }

    /**
     * Actual Android primitives; no default resolver or unbound connect.
     * Scoped DNS is blocking and cannot be cancelled by Socket.close(); check
     * again afterwards. No TLS or content transfer in this adapter.
     */
    Connection connect(Grant grant, String host, int port, int timeoutMs) throws IOException {
        if (host == null || host.isEmpty() || port < 1 || port > 65535 || timeoutMs <= 0) {
            throw new IOException("invalid scoped endpoint");
        }
        // Explicitly avoid any process-wide SOCKS selector or implicit proxy.
        Socket socket = new Socket(Proxy.NO_PROXY);
        boolean success = false;
        try {
            synchronized (this) {
                verify(grant).sockets.add(socket);
            }
            verify(grant);
            // Android's Socket lazily allocates its FD. Reading a local socket option
            // materializes it without binding, DNS, or connecting. VpnService.protect
            // reads the raw FD, so a fresh Java Socket can otherwise fail protection.
            socket.getTcpNoDelay();
            verify(grant);
            if (!vpn.protect(socket)) throw new IOException("VPN protection failed");
            verify(grant);
            grant.network.bindSocket(socket);
            verify(grant);
            InetAddress[] addresses = grant.network.getAllByName(host);
            verify(grant);
            if (addresses == null || addresses.length == 0) throw new UnknownHostException(host);
            // No retry or network switching. InetAddress prevents default DNS.
            socket.connect(new InetSocketAddress(addresses[0], port), timeoutMs);
            verify(grant);
            Connection result = new Connection(this, grant.network, socket);
            success = true;
            return result;
        } catch (RuntimeException e) {
            throw new IOException("scoped network operation failed", e);
        } finally {
            if (!success) release(grant == null ? null : grant.network, socket);
        }
    }

    private synchronized void release(Network network, Socket socket) {
        Entry entry = entries.get(network);
        if (entry != null) entry.sockets.remove(socket);
        closeSocket(socket);
    }

    private static void closeSocket(Socket socket) {
        try { socket.close(); } catch (IOException ignored) { }
    }

    @Override public void close() {
        synchronized (this) {
            if (closed) return;
            closed = true;
            for (Entry entry : entries.values()) invalidate(entry);
            entries.clear();
        }
        try { connectivity.unregisterNetworkCallback(callback); }
        catch (RuntimeException ignored) { /* already unregistered */ }
    }
}
