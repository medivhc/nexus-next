package link.bewith.nexus;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.LinkProperties;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import java.io.IOException;
import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;
import java.net.Socket;
import java.io.ByteArrayInputStream;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.SSLHandshakeException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/** Test-only APK. Never included in the actual Nexus application. */
public final class ScopeProbe extends Instrumentation {
    private Bundle args;
    public static final class TestVpn extends VpnService {
        static final CountDownLatch ready = new CountDownLatch(1);
        static volatile TestVpn instance;
        static volatile Throwable failure;
        private ParcelFileDescriptor tun;
        @Override public int onStartCommand(Intent intent, int flags, int startId) {
            try {
                tun = new Builder().setSession("scope-fixture")
                        .addAddress("198.18.0.1", 32)
                        .addRoute(intent.getStringExtra("host"), 32).establish();
                if (tun == null) throw new IOException("VPN establish returned null");
                instance = this;
            } catch (Throwable t) {
                failure = t;
            } finally {
                ready.countDown();
            }
            return START_NOT_STICKY;
        }
        @Override public void onDestroy() {
            if (tun != null) try { tun.close(); } catch (IOException ignored) {}
            super.onDestroy();
        }
    }

    @Override public void onCreate(Bundle arguments) {
        super.onCreate(arguments);
        args = arguments;
        start();
    }
    private static void require(boolean ok, String why) {
        if (!ok) throw new AssertionError(why);
    }
    private static void verifyRegisteredEnvelope() throws IOException {
        final String good = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
        RegisteredWorkspaceHttps.verifyHeader(good.getBytes(java.nio.charset.StandardCharsets.US_ASCII), 4);
        for (String bad : new String[] {
            good.replace("200 OK", "302 Found"),
            good.replace("Content-Length: 4", "Content-Length: 4\r\nContent-Length: 4"),
            good.replace("Connection: close", "Transfer-Encoding: chunked"),
            good.replace("Connection: close", "Content-Encoding: gzip"),
            good.replace("Content-Length: 4", "Content-Length: 5"),
            good.replace("Connection: close", "Connection: close\ninvalid"),
            good.substring(0, good.length() - 2)
        }) {
            try {
                RegisteredWorkspaceHttps.verifyHeader(bad.getBytes(java.nio.charset.StandardCharsets.US_ASCII), 4);
                throw new AssertionError("registered source envelope accepted invalid framing");
            } catch (IOException expected) { /* fail closed */ }
        }
    }

    private static void rejected(WorkspaceNetworkScope scope, long handle) throws IOException {
        try {
            scope.authorize("fixture", handle, false, false);
        } catch (IOException expected) { return; }
        throw new AssertionError("unapproved handle unexpectedly accepted");
    }
    private static void rejectedConnect(WorkspaceNetworkScope scope, WorkspaceNetworkScope.Grant grant,
                                        String host, int port) throws IOException {
        try (WorkspaceNetworkScope.Connection ignored = scope.connect(grant, host, port, 1000)) {
            throw new AssertionError("stale grant unexpectedly connected");
        } catch (IOException expected) { /* fail closed */ }
    }

    private static final class NetworkEvidence extends ConnectivityManager.NetworkCallback {
        private final StringBuilder events = new StringBuilder();
        synchronized void add(String msg) {
            if (events.length() < 4000) events.append(msg).append("; ");
        }
        synchronized String summary() { return events.toString(); }
        @Override public void onAvailable(Network n) { add("available"); }
        @Override public void onLost(Network n) { add("lost"); }
        @Override public void onBlockedStatusChanged(Network n, boolean blocked) { add("blocked=" + blocked); }
        @Override public void onLinkPropertiesChanged(Network n, LinkProperties p) {
            add("link=true dnsCount=" + p.getDnsServers().size());
        }
        @Override public void onCapabilitiesChanged(Network n, NetworkCapabilities c) {
            add("wifi=" + c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                    + " cell=" + c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                    + " vpn=" + c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                    + " internet=" + c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    + " validated=" + c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    + " unmetered=" + c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                    + " notVpn=" + c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN));
        }
    }

    private SSLContext fixtureTls() throws Exception {
        byte[] der = android.util.Base64.decode(args.getString("tlsCa"), android.util.Base64.NO_WRAP);
        KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
        trust.load(null, null);
        trust.setCertificateEntry("fixture-ca", CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der)));
        TrustManagerFactory factory = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        factory.init(trust);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, factory.getTrustManagers(), null);
        return context;
    }

    @Override public void onStart() {
        Context ctx = getTargetContext();
        Bundle result = new Bundle();
        Intent service = new Intent(ctx, TestVpn.class).putExtra("host", args.getString("route"));
        int code = Activity.RESULT_CANCELED;
        ConnectivityManager cm = (ConnectivityManager)ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
        NetworkEvidence evidence = new NetworkEvidence();
        boolean observing = false;
        try {
            cm.registerNetworkCallback(new NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), evidence);
            observing = true;
            // Observe a real validated Wi-Fi before establishing the non-forwarding test VPN.
            // Preserve the original post-VPN adapter admission check independently.
            long validationEnd = SystemClock.elapsedRealtime() + 60000;
            boolean validated = false;
            while (!validated && SystemClock.elapsedRealtime() < validationEnd) {
                for (Network network : cm.getAllNetworks()) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                    if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                            && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) {
                        validated = true;
                        break;
                    }
                }
                if (!validated) SystemClock.sleep(500);
            }
            result.putString("pre_vpn_validation", validated ? "PASS" : "NOT_RUN");
            require(validated, "NOT_RUN: no validated Wi-Fi before VPN startup");
            require(VpnService.prepare(ctx) == null, "test VPN permission not granted");
            ctx.startService(service);
            require(TestVpn.ready.await(20, TimeUnit.SECONDS), "test VPN did not start");
            require(TestVpn.failure == null && TestVpn.instance != null, "VPN establish " + TestVpn.failure);
            String hostname = args.getString("host");
            int port = Integer.parseInt(args.getString("port"));
            long selectedHandle = 0;
            try (WorkspaceNetworkScope deadlineScope = new WorkspaceNetworkScope(TestVpn.instance)) {
                rejected(deadlineScope, 0);
                rejected(deadlineScope, Long.MAX_VALUE);
                WorkspaceNetworkScope.Grant deadlineGrant = null;
                long end = SystemClock.elapsedRealtime() + 60000;
                while (deadlineGrant == null && SystemClock.elapsedRealtime() < end) {
                    for (Network network : cm.getAllNetworks()) {
                        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                        if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue;
                        try { deadlineGrant = deadlineScope.authorize("dns-deadline", network.getNetworkHandle(), false, false); selectedHandle = network.getNetworkHandle(); }
                        catch (IOException ignored) { /* still awaiting full callback state */ }
                        if (deadlineGrant != null) break;
                    }
                    if (deadlineGrant == null) SystemClock.sleep(500);
                }
                require(deadlineGrant != null, "NOT_RUN: no eligible unmetered validated Wi-Fi network after callbacks");
                // Same selected Network, intentionally unanswered fixture name.
                // A bounded resolver must return long before Android resolver retries.
                long dnsStarted = SystemClock.elapsedRealtime();
                rejectedConnect(deadlineScope, deadlineGrant, "scope-blackhole.test", port);
                require(SystemClock.elapsedRealtime() - dnsStarted < 5000, "scoped DNS exceeded bound");
                result.putString("dns_deadline", "PASS: unanswered scoped query rejected within bounded call");
                try (WorkspaceNetworkScope cancelScope = new WorkspaceNetworkScope(TestVpn.instance)) {
                    WorkspaceNetworkScope.Grant cancelGrant = null;
                    long readyEnd = SystemClock.elapsedRealtime() + 10000;
                    while (cancelGrant == null && SystemClock.elapsedRealtime() < readyEnd) {
                        try { cancelGrant = cancelScope.authorize("cancel-test", selectedHandle, false, false); }
                        catch (IOException ignored) { SystemClock.sleep(100); }
                    }
                    require(cancelGrant != null, "cancel scope grant unavailable");
                    final WorkspaceNetworkScope.Grant active = cancelGrant;
                    final java.util.concurrent.atomic.AtomicReference<Throwable> failure =
                            new java.util.concurrent.atomic.AtomicReference<>();
                    final CountDownLatch finished = new CountDownLatch(1);
                    Thread worker = new Thread(new Runnable() {
                        @Override public void run() {
                            try (WorkspaceNetworkScope.Connection ignored =
                                    cancelScope.connect(active, "scope-cancel.test", port, 15000)) {
                                failure.set(new AssertionError("cancelled DNS connected"));
                            } catch (IOException expected) {
                                failure.set(expected);
                            } catch (Throwable unexpected) {
                                failure.set(unexpected);
                            } finally { finished.countDown(); }
                        }
                    });
                    worker.start();
                    try {
                        long pendingEnd = SystemClock.elapsedRealtime() + 5000;
                        while (!cancelScope.hasPendingDns(active) && finished.getCount() != 0
                                && SystemClock.elapsedRealtime() < pendingEnd) SystemClock.sleep(25);
                        require(cancelScope.hasPendingDns(active), "no pending DNS to cancel");
                        cancelScope.close();
                        require(finished.await(5000, TimeUnit.MILLISECONDS), "scope close did not unblock DNS");
                        require(failure.get() instanceof IOException, "unexpected cancelled DNS result");
                        result.putString("dns_cancel", "PASS: closing task scope aborts outstanding scoped DNS");
                    } finally {
                        cancelScope.close();
                        worker.join(5000);
                    }
                }
                boolean deadlineStale = false;
                try { deadlineScope.checkTask(deadlineGrant, "dns-deadline"); }
                catch (IOException expected) { deadlineStale = true; }
                if (deadlineStale) {
                    rejectedConnect(deadlineScope, deadlineGrant, hostname, port);
                    try {
                        deadlineScope.withPublicationGuard(deadlineGrant, "dns-deadline",
                                new WorkspaceNetworkScope.Publication() {
                            @Override public void commit() {
                                throw new AssertionError("stale preliminary grant published");
                            }
                        });
                        throw new AssertionError("stale preliminary grant accepted");
                    } catch (IOException expected) { /* required stale denial */ }
                }
                result.putString("dns_grant_after_preflight", deadlineStale ? "STALE_DENIED" : "CURRENT");
                deadlineScope.close();
                rejectedConnect(deadlineScope, deadlineGrant, hostname, port);
            }
            // The preliminary DNS tasks are now finished and their scopes closed.
            // Admit exactly the same Wi-Fi handle into a NEW task scope after the
            // latest complete callbacks; no retries or reauthorization after any
            // publishing/transfer operation has begun.
            try (WorkspaceNetworkScope scope = new WorkspaceNetworkScope(TestVpn.instance)) {
                WorkspaceNetworkScope.Grant grant = null;
                long admissionEnd = SystemClock.elapsedRealtime() + 10000;
                while (grant == null && SystemClock.elapsedRealtime() < admissionEnd) {
                    try {
                        WorkspaceNetworkScope.Grant candidate =
                                scope.authorize("fixture", selectedHandle, false, false);
                        // Discard only pre-admission candidates that become stale.
                        SystemClock.sleep(250);
                        scope.checkTask(candidate, "fixture");
                        grant = candidate;
                    } catch (IOException ignored) {
                        SystemClock.sleep(100);
                    }
                }
                require(grant != null, "no fresh validated grant for the same fixture Wi-Fi handle");
                result.putString("fresh_transfer_grant", "PASS: new task scope on same selected Wi-Fi handle");
                final int[] commits = {0};
                WorkspaceNetworkScope.Publication publication = new WorkspaceNetworkScope.Publication() {
                    @Override public void commit() { commits[0]++; }
                };
                scope.withPublicationGuard(grant, "fixture", publication);
                require(commits[0] == 1, "current publication callback not executed");
                try {
                    scope.withPublicationGuard(grant, "other", publication);
                    throw new AssertionError("wrong task publication accepted");
                } catch (IOException expected) {
                    require(commits[0] == 1, "wrong task executed publication");
                }
                try (WorkspaceNetworkScope.Connection connection = scope.connect(grant, hostname, port, 8000)) {
                    Socket socket = connection.socket();
                    socket.setSoTimeout(8000);
                    socket.getOutputStream().write(81);
                    socket.getOutputStream().flush();
                    require(socket.getInputStream().read() == 82, "wrong fixture reply");
                    result.putString("bound_socket", "PASS: approved Wi-Fi path reached controlled TCP fixture through active test VPN");
                    File dir = new File(ctx.getFilesDir(), "scope-delivery");
                    require(dir.mkdir(), "fresh fixture directory required");
                    File good = new File(dir, "good.bin");
                    File corrupt = new File(dir, "corrupt.bin");
                    File partial = new File(dir, "partial.bin");
                    byte[] bytes = PinnedFixtureDelivery.content();
                    byte[] digest = PinnedFixtureDelivery.sha256().digest(bytes);
                    final WorkspaceNetworkScope.Grant selected = grant;
                    try {
                        PinnedFixtureDelivery.deliver(scope, selected, "other", hostname, port, port,
                                corrupt, bytes.length, digest, 'P', null);
                        throw new AssertionError("unauthorized task accepted");
                    } catch (IOException expected) { /* before socket */ }
                    try {
                        PinnedFixtureDelivery.deliver(scope, selected, "fixture", "not-allowed.test", port, port,
                                corrupt, bytes.length, digest, 'P', null);
                        throw new AssertionError("unauthorized source accepted");
                    } catch (IOException expected) { /* before socket */ }
                    try {
                        PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, port == 65535 ? port - 1 : port + 1, port,
                                corrupt, bytes.length, digest, 'P', null);
                        throw new AssertionError("unauthorized source port accepted");
                    } catch (IOException expected) { /* before socket */ }
                    PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, port, port,
                            good, bytes.length, digest, 'P', null);
                    require(Arrays.equals(Files.readAllBytes(good.toPath()), bytes), "published bytes mismatch");
                    try {
                        PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, port, port,
                                corrupt, bytes.length, digest, 'C', null);
                        throw new AssertionError("corrupt fixture published");
                    } catch (IOException expected) {
                        require("fixture hash mismatch".equals(expected.getMessage()), "unexpected corrupt result " + expected);
                    }
                    require(!corrupt.exists(), "corrupt file visible");
                    try {
                        PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, port, port,
                                good, bytes.length, digest, 'P', null);
                        throw new AssertionError("existing file overwrite accepted");
                    } catch (IOException expected) { /* before socket */ }
                    final File collision = new File(dir, "collision.bin");
                    final byte[] sentinel = {9, 8, 7};
                    try {
                        PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, port, port,
                                collision, bytes.length, digest, 'P', new PinnedFixtureDelivery.Checkpoint() {
                            @Override public void afterFirstChunk() throws IOException {
                                Files.write(collision.toPath(), sentinel, java.nio.file.StandardOpenOption.CREATE_NEW);
                            }
                        });
                        throw new AssertionError("late destination collision overwritten");
                    } catch (IOException expected) {
                        require("fixture destination occupied at publish".equals(expected.getMessage()),
                                "unexpected collision result " + expected);
                    }
                    require(Arrays.equals(Files.readAllBytes(collision.toPath()), sentinel), "collision replaced");
                    Files.delete(collision.toPath());
                    // Real HTTP negative cases; any redirect or alternate framing is rejected.
                    for (char op : new char[]{'R', 'D', 'T', 'E', 'S'}) {
                        File rejected = new File(dir, "http-" + op + ".bin");
                        try {
                            PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, port, port,
                                    rejected, bytes.length, digest, op, null);
                            throw new AssertionError("invalid HTTP fixture was published: " + op);
                        } catch (IOException expected) {
                            String reason = op == 'E' ? "fixture excess" : op == 'S' ? "fixture truncated"
                                    : "fixture HTTP envelope rejected";
                            require(reason.equals(expected.getMessage()), "unexpected HTTP rejection " + op + ": " + expected);
                        }
                        require(!rejected.exists(), "invalid HTTP response published: " + op);
                        require(dir.list() != null && dir.list().length == 1, "HTTP temporary files leaked");
                    }
                    // Independent TLS trust store contains only the disposable fixture CA.
                    // The negative servers present the wrong hostname, an untrusted leaf,
                    // or a second CA-valid leaf for the exact same hostname.
                    SSLContext tls = fixtureTls();
                    byte[] leafPin = android.util.Base64.decode(args.getString("tlsLeafSha256"), android.util.Base64.NO_WRAP);
                    require(leafPin.length == 32, "invalid fixture leaf pin");
                    int tlsPort = Integer.parseInt(args.getString("tlsPort"));
                    for (String option : new String[]{"wrongHostPort", "untrustedPort"}) {
                        int badPort = Integer.parseInt(args.getString(option));
                        File rejected = new File(dir, option + ".bin");
                        try {
                            PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, badPort, badPort,
                                    rejected, bytes.length, digest, 'P', null, tls, leafPin);
                            throw new AssertionError("invalid TLS identity accepted: " + option);
                        } catch (SSLHandshakeException expected) { /* authenticated handshake rejected */ }
                        require(!rejected.exists(), "invalid TLS identity published");
                    }
                    int alternatePort = Integer.parseInt(args.getString("alternateLeafPort"));
                    File alternate = new File(dir, "tls-alternate-leaf.bin");
                    try {
                        PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, alternatePort, alternatePort,
                                alternate, bytes.length, digest, 'P', null, tls, leafPin);
                        throw new AssertionError("CA-valid same-host alternate leaf accepted");
                    } catch (IOException expected) {
                        require("fixture TLS leaf fingerprint mismatch".equals(expected.getMessage()),
                                "alternate leaf did not reach post-handshake pin check: " + expected);
                    }
                    require(!alternate.exists(), "alternate TLS leaf published");
                    require(dir.list() != null && dir.list().length == 1, "alternate leaf temporary leaked");
                    result.putString("pinned_leaf", "PASS: CA-valid same-host alternate leaf denied before HTTP or publication");
                    for (byte[] badPin : new byte[][]{null, new byte[31]}) {
                        File rejected = new File(dir, "tls-invalid-pin.bin");
                        try {
                            PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, tlsPort, tlsPort,
                                    rejected, bytes.length, digest, 'P', null, tls, badPin);
                            throw new AssertionError("missing or malformed TLS pin accepted");
                        } catch (IOException expected) {
                            require("fixture admission denied".equals(expected.getMessage()), "wrong pin admission failure");
                        }
                        require(!rejected.exists(), "malformed pin published");
                    }
                    File secureGood = new File(dir, "tls-good.bin");
                    PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, tlsPort, tlsPort,
                            secureGood, bytes.length, digest, 'P', null, tls, leafPin);
                    require(Arrays.equals(Files.readAllBytes(secureGood.toPath()), bytes), "TLS pinned bytes mismatch");
                    Files.delete(secureGood.toPath());
                    try {
                        PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, tlsPort, tlsPort,
                                corrupt, bytes.length, digest, 'C', null, tls, leafPin);
                        throw new AssertionError("TLS corrupt body published");
                    } catch (IOException expected) { require("fixture hash mismatch".equals(expected.getMessage()), "unexpected TLS corrupt result: " + expected); }
                    require(!corrupt.exists(), "TLS corrupt file visible");
                    final boolean[] partialReceived = {false};
                    try {
                        PinnedFixtureDelivery.deliver(scope, selected, "fixture", hostname, tlsPort, tlsPort,
                                partial, bytes.length, digest, 'L', new PinnedFixtureDelivery.Checkpoint() {
                            @Override public void afterFirstChunk() throws IOException {
                                partialReceived[0] = true;
                                // Actual network invalidation while bytes are staged and not published.
                                try (ParcelFileDescriptor pfd = getUiAutomation().executeShellCommand("svc wifi disable");
                                     java.io.FileInputStream in = new java.io.FileInputStream(pfd.getFileDescriptor())) {
                                    while (in.read() != -1) {}
                                }
                            }
                        }, tls, leafPin);
                        throw new AssertionError("interrupted fixture published");
                    } catch (IOException expected) {
                        require(partialReceived[0], "loss fixture never received bytes: " + expected);
                    }
                    require(!partial.exists(), "partial file visible");
                    require(Arrays.equals(Files.readAllBytes(good.toPath()), bytes), "good file replaced");
                    require(dir.list() != null && dir.list().length == 1, "temporary files leaked");
                    result.putString("pinned_delivery", "PASS: 32768 exact bytes, corrupt and interrupted denied, no overwrite or partial publish");
                    result.putString("pinned_tls", "PASS: trusted CA and hostname, untrusted and wrong-host denial, verified bytes and loss");
                    result.putString("pinned_http", "PASS: redirect, duplicate length, transfer encoding, excess and truncation denied");
                    Files.delete(good.toPath());
                    Files.delete(dir.toPath());
                    // Existing tracked Q connection must close on the same network loss.
                    long lossEnd = SystemClock.elapsedRealtime() + 20000;
                    while (!socket.isClosed() && SystemClock.elapsedRealtime() < lossEnd) SystemClock.sleep(250);
                    require(socket.isClosed(), "network loss/reclassification failed to close tracked socket");
                    rejectedConnect(scope, grant, hostname, port);
                    try {
                        scope.withPublicationGuard(grant, "fixture", publication);
                        throw new AssertionError("stale publication accepted");
                    } catch (IOException expected) {
                        require(commits[0] == 1, "stale grant executed publication");
                    }
                    result.putString("loss", "PASS: callback invalidated connection and denied old grant");
                }
                scope.close();
                rejectedConnect(scope, grant, hostname, port);
                try {
                    scope.withPublicationGuard(grant, "fixture", publication);
                    throw new AssertionError("closed publication accepted");
                } catch (IOException expected) {
                    require(commits[0] == 1, "closed scope executed publication");
                }
                result.putString("publication_guard", "PASS: current commits once, wrong-task stale and closed deny before callback");
                verifyRegisteredEnvelope();
                result.putString("registered_http_envelope", "PASS: production parser rejects wrong status, length and ambiguous framing");
                result.putString("scope_probe", "PASS");
                code = Activity.RESULT_OK;
            }
        } catch (Throwable t) {
            result.putString("scope_probe", "FAIL: " + android.util.Log.getStackTraceString(t));
        } finally {
            if (observing) cm.unregisterNetworkCallback(evidence);
            result.putString("network_callbacks", evidence.summary());
            ctx.stopService(service);
            finish(code, result);
        }
    }
}
