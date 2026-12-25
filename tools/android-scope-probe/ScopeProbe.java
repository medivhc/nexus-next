package link.bewith.nexus;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.VpnService;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import java.io.IOException;
import java.net.Socket;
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

    @Override public void onStart() {
        Context ctx = getTargetContext();
        Bundle result = new Bundle();
        Intent service = new Intent(ctx, TestVpn.class).putExtra("host", args.getString("route"));
        int code = Activity.RESULT_CANCELED;
        try {
            require(VpnService.prepare(ctx) == null, "test VPN permission not granted");
            ctx.startService(service);
            require(TestVpn.ready.await(20, TimeUnit.SECONDS), "test VPN did not start");
            require(TestVpn.failure == null && TestVpn.instance != null, "VPN establish " + TestVpn.failure);
            ConnectivityManager cm = (ConnectivityManager)ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            String hostname = args.getString("host");
            int port = Integer.parseInt(args.getString("port"));
            try (WorkspaceNetworkScope scope = new WorkspaceNetworkScope(TestVpn.instance)) {
                rejected(scope, 0);
                rejected(scope, Long.MAX_VALUE);
                WorkspaceNetworkScope.Grant grant = null;
                long end = SystemClock.elapsedRealtime() + 60000;
                while (grant == null && SystemClock.elapsedRealtime() < end) {
                    for (Network network : cm.getAllNetworks()) {
                        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                        if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue;
                        try { grant = scope.authorize("fixture", network.getNetworkHandle(), false, false); }
                        catch (IOException ignored) { /* still awaiting full callback state */ }
                        if (grant != null) break;
                    }
                    if (grant == null) SystemClock.sleep(500);
                }
                require(grant != null, "NOT_RUN: no eligible unmetered validated Wi-Fi network after callbacks");
                try (WorkspaceNetworkScope.Connection connection = scope.connect(grant, hostname, port, 8000)) {
                    Socket socket = connection.socket();
                    socket.setSoTimeout(8000);
                    socket.getOutputStream().write(81);
                    socket.getOutputStream().flush();
                    require(socket.getInputStream().read() == 82, "wrong fixture reply");
                    result.putString("bound_socket", "PASS: approved Wi-Fi path reached controlled TCP fixture through active test VPN");
                    // No fallback after the owner closes; callback loss is separately asserted when Wi-Fi is disabled.
                    try (ParcelFileDescriptor pfd = getUiAutomation().executeShellCommand("svc wifi disable");
                         java.io.FileInputStream in = new java.io.FileInputStream(pfd.getFileDescriptor())) {
                        while (in.read() != -1) {}
                    }
                    long lossEnd = SystemClock.elapsedRealtime() + 20000;
                    while (!socket.isClosed() && SystemClock.elapsedRealtime() < lossEnd) SystemClock.sleep(250);
                    require(socket.isClosed(), "network loss/reclassification failed to close tracked socket");
                    rejectedConnect(scope, grant, hostname, port);
                    result.putString("loss", "PASS: callback invalidated connection and denied old grant");
                }
                scope.close();
                rejectedConnect(scope, grant, hostname, port);
                result.putString("scope_probe", "PASS");
                code = Activity.RESULT_OK;
            }
        } catch (Throwable t) {
            result.putString("scope_probe", "FAIL: " + android.util.Log.getStackTraceString(t));
        } finally {
            ctx.stopService(service);
            finish(code, result);
        }
    }
}
