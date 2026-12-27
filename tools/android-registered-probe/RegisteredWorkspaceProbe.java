package link.bewith.nexus;

import android.app.Activity;
import android.app.Instrumentation;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.Os;
import java.io.File;
import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONObject;

/** Diagnostic-build-only instrumentation. Never included in the production APK. */
public final class RegisteredWorkspaceProbe extends Instrumentation {
    private Bundle args;
    private static final long SIZE = 32768;
    private static final long TIMEOUT = 30000;
    private static final String REGISTRY = "workspace-source-authority-v1";
    private static void require(boolean ok, String code) throws IOException {
        if (!ok) throw new IOException(code);
    }
    @Override public void onCreate(Bundle arguments) {
        args = arguments; super.onCreate(arguments); start();
    }
    private static NexusVpnService service() throws Exception {
        Field field = NexusVpnService.class.getDeclaredField("runningCaptureService");
        field.setAccessible(true);
        return (NexusVpnService)field.get(null);
    }
    private static boolean scopeClosed(WorkspaceNetworkScope scope) throws Exception {
        Field field = WorkspaceNetworkScope.class.getDeclaredField("closed");
        field.setAccessible(true);
        synchronized (scope) { return field.getBoolean(scope); }
    }
    private static long delivered(RegisteredWorkspaceHttps transfer) throws Exception {
        Field field = RegisteredWorkspaceHttps.class.getDeclaredField("delivered");
        field.setAccessible(true);
        synchronized (transfer) { return field.getLong(transfer); }
    }
    private static ParcelFileDescriptor open(File profile) throws IOException {
        int raw = NexusCore.nativeOpenDriveSourceProfile(profile.getAbsolutePath());
        require(raw >= 0, "profile-open");
        return ParcelFileDescriptor.adoptFd(raw);
    }
    private static JSONObject inspect(ParcelFileDescriptor fd, String id) throws Exception {
        return new JSONObject(NexusCore.nativeDriveSource(fd.getFd(), "inspect", id, "", "", "", "", false));
    }
    private JSONObject prepare(ParcelFileDescriptor fd, String id, String commit) throws Exception {
        return new JSONObject(NexusCore.nativeDriveSource(fd.getFd(), "prepare", id,
                args.getString("path"), commit, "", "", false));
    }
    private static WorkspaceNetworkScope.Grant admit(WorkspaceNetworkScope scope, long handle,
                                                        String job) throws Exception {
        long deadline = SystemClock.elapsedRealtime() + 15000;
        while (SystemClock.elapsedRealtime() < deadline) {
            try {
                WorkspaceNetworkScope.Grant candidate = scope.authorize(job, handle, false, false);
                SystemClock.sleep(250);
                scope.checkTask(candidate, job);
                return candidate;
            } catch (IOException ignored) { SystemClock.sleep(100); }
        }
        throw new IOException("same-handle-grant");
    }
    private static byte[] expected() {
        byte[] bytes = new byte[(int)SIZE];
        for (int i = 0; i < bytes.length; i++) bytes[i] = (byte)(i * 31 + 7);
        return bytes;
    }
    private JSONObject transfer(NexusVpnService vpn, long handle, ParcelFileDescriptor fd,
                                String job, String source, boolean cancel) throws Exception {
        try (WorkspaceNetworkScope scope = new WorkspaceNetworkScope(vpn)) {
            WorkspaceNetworkScope.Grant grant = admit(scope, handle, job);
            final RegisteredWorkspaceHttps bridge = new RegisteredWorkspaceHttps(scope, grant, job, TIMEOUT, SIZE);
            final AtomicReference<JSONObject> receipt = new AtomicReference<>();
            final AtomicReference<Throwable> failure = new AtomicReference<>();
            Thread worker = new Thread(new Runnable() {
                @Override public void run() {
                    try {
                        receipt.set(new JSONObject(NexusCore.nativeDriveDownloadRegistered(bridge, fd.getFd(),
                                job, args.getString("path"), args.getString("commit"), source, 1, TIMEOUT)));
                    } catch (Throwable t) { failure.set(t); }
                }
            }, "registered-source-fixture");
            worker.start();
            try {
            if (cancel) {
                long until = SystemClock.elapsedRealtime() + 15000;
                while (worker.isAlive() && delivered(bridge) == 0 && SystemClock.elapsedRealtime() < until)
                    SystemClock.sleep(25);
                require(delivered(bridge) > 0 && worker.isAlive(), "cancel-no-real-body");
                bridge.cancel();
                worker.join(10000);
            } else worker.join(TIMEOUT + 10000);
            if (worker.isAlive()) {
                bridge.cancel();
                worker.join(5000);
                throw new IOException("native-task-did-not-finish");
            }
            require(failure.get() == null && receipt.get() != null, "native-task-result");
            require(scopeClosed(scope), "native-scope-not-closed");
            return receipt.get();
            } finally {
                if (worker.isAlive()) {
                    bridge.cancel();
                    worker.join(5000);
                }
            }
        }
    }
    private static File result(File profile, String job) {
        return new File(new File(new File(profile, "downloads"), job), "content");
    }
    private void negative(Bundle result, NexusVpnService vpn, long handle, File profile, ParcelFileDescriptor fd,
                          String job, String source, boolean cancel) throws Exception {
        result.putString(job, "FAIL");
        JSONObject receipt = transfer(vpn, handle, fd, job, source, cancel);
        require(!receipt.optBoolean("ok") && !result(profile, job).exists(), "negative-published-" + job);
        result.putString(job, "PASS");
    }
    @Override public void onStart() {
        Bundle result = new Bundle();
        for (String job : new String[]{"registered-good", "registered-leaf", "registered-corrupt",
                "registered-revoked", "registered-cancel", "registered-wrong-profile"}) result.putString(job, "NOT_RUN");
        int code = Activity.RESULT_CANCELED;
        String stage = "setup";
        try {
            Context ctx = getTargetContext();
            require("link.bewith.nexus".equals(ctx.getPackageName()), "wrong-target-package");
            require(android.os.Build.VERSION.SDK_INT >= 29 && android.net.VpnService.prepare(ctx) == null, "fixture-vpn-auth");
            // am instrument restarts the target; start the actual saved profile runtime again.
            String relay = args.getString("relay");
            require(relay != null && relay.matches("http://[0-9.]+:[0-9]+/?"), "invalid-fixture-relay");
            // Use the same explicit local Automation entry as the host setup.
            // UiAutomation shell holds DUMP; no production permission change.
            ParcelFileDescriptor command = getUiAutomation().executeShellCommand(
                    "am start -n link.bewith.nexus/.Automation --es name phone --es relay " + relay
                    + " --ez discovery false --es rendezvous disabled");
            try (java.io.InputStream output = new ParcelFileDescriptor.AutoCloseInputStream(command)) {
                while (output.read() != -1) { /* do not log command output */ }
            }
            stage = "live-owner";
            NexusVpnService vpn = null;
            File profile = null;
            long until = SystemClock.elapsedRealtime() + 90000;
            while (SystemClock.elapsedRealtime() < until) {
                vpn = service();
                profile = NexusVpnService.runningProfileDirectory(NetworkProfiles.LEGACY);
                if (vpn != null && profile != null) {
                    try (ParcelFileDescriptor fd = open(profile)) {
                        if (inspect(fd, "fixture-good").optBoolean("ok")) break;
                    } catch (Exception ignored) { /* wait for real owner ctl */ }
                }
                vpn = null; profile = null; SystemClock.sleep(200);
            }
            require(vpn != null && profile != null, "live-owner-not-ready");
            stage = "wifi-admission";
            ConnectivityManager cm = (ConnectivityManager)ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            long handle = 0;
            for (Network network : cm.getAllNetworks()) {
                NetworkCapabilities caps = cm.getNetworkCapabilities(network);
                if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                        || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                        || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                        || caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
                require(handle == 0, "ambiguous-wifi");
                handle = network.getNetworkHandle();
            }
            require(handle != 0, "wifi-not-validated");
            try (ParcelFileDescriptor fd = open(profile)) {
                JSONObject source = inspect(fd, "fixture-good").getJSONObject("source");
                require(source.getLong("size") == SIZE && source.getLong("revision") == 1, "registered-descriptor-size");
                stage = "source-confirmation";
                JSONObject prepared = prepare(fd, "fixture-good", args.getString("commit"));
                require(prepared.optBoolean("ok"), "prepare-denied");
                JSONObject descriptor = prepared.getJSONObject("source");
                require(descriptor.getString("id").equals("fixture-good")
                        && descriptor.getLong("revision") == 1 && descriptor.getLong("size") == SIZE
                        && descriptor.getString("path").equals(args.getString("path"))
                        && descriptor.getString("commit").equals(args.getString("commit"))
                        && descriptor.getString("manifest").equals(args.getString("manifest"))
                        && descriptor.getString("tls_dns_name").equals("scope-fixture.test")
                        && descriptor.getString("cert_sha256").equals(args.getString("leaf")), "prepare-identity");
                require(!descriptor.has("https"), "prepare-url-exposed");
                require(!prepare(fd, "fixture-good", args.getString("wrong_commit")).optBoolean("ok"), "wrong-commit");
                require(!prepare(fd, "fixture-revoked", args.getString("commit")).optBoolean("ok"), "revoked");
                result.putString("source_confirmation", "PASS");
                stage = "registered-good";
                result.putString("registered-good", "FAIL");
                JSONObject good = transfer(vpn, handle, fd, "registered-good", "fixture-good", false);
                File content = new File(result(profile, "registered-good"), "payload.bin");
                require(good.optBoolean("ok") && good.getLong("bytes") == SIZE
                        && good.getLong("materialized_payload_bytes") == SIZE, "good-native-receipt");
                require(Arrays.equals(Files.readAllBytes(content.toPath()), expected()), "good-disk-content");
                result.putString("registered-good", "PASS");
                result.putLong("verified_bytes", SIZE);
                // Each negative is a distinct registered one-file source and independent network grant.
                stage = "registered-leaf";
                negative(result, vpn, handle, profile, fd, "registered-leaf", "fixture-leaf", false);
                stage = "registered-corrupt";
                negative(result, vpn, handle, profile, fd, "registered-corrupt", "fixture-corrupt", false);
                stage = "registered-revoked";
                negative(result, vpn, handle, profile, fd, "registered-revoked", "fixture-revoked", false);
                stage = "registered-cancel";
                negative(result, vpn, handle, profile, fd, "registered-cancel", "fixture-cancel", true);
                // Synthetic copied registry on a different directory inode with a live ctl alias.
                // The alias connects ONLY to this disposable app's private owner socket.
                stage = "registered-wrong-profile";
                File wrong = new File(ctx.getFilesDir(), "registered-fixture-wrong-profile");
                require(wrong.mkdir(), "wrong-profile-not-fresh");
                Os.chmod(wrong.getAbsolutePath(), 0700);
                File registry = new File(wrong, REGISTRY);
                require(registry.mkdir(), "wrong-registry-create");
                Os.chmod(registry.getAbsolutePath(), 0700);
                File copied = new File(registry, "fixture-good.json");
                Files.copy(new File(new File(profile, REGISTRY), "fixture-good.json").toPath(), copied.toPath());
                Os.chmod(copied.getAbsolutePath(), 0600);
                File alias = new File(wrong, "ctl.sock");
                Os.symlink(new File(profile, "ctl.sock").getAbsolutePath(), alias.getAbsolutePath());
                try (LocalSocket socket = new LocalSocket()) {
                    socket.connect(new LocalSocketAddress(alias.getAbsolutePath(), LocalSocketAddress.Namespace.FILESYSTEM));
                }
                try (ParcelFileDescriptor wrongFd = open(wrong)) {
                    require(!prepare(wrongFd, "fixture-good", args.getString("commit")).optBoolean("ok"), "wrong-fd-prepare");
                    negative(result, vpn, handle, wrong, wrongFd, "registered-wrong-profile", "fixture-good", false);
                }
            }
            stage = "network-confirmation";
            try (WorkspaceNetworkScope scope = new WorkspaceNetworkScope(vpn)) {
                WorkspaceNetworkScope.Candidate selected = null;
                WorkspaceNetworkScope.Grant grant = null;
                long end = SystemClock.elapsedRealtime() + 15000;
                while (grant == null && SystemClock.elapsedRealtime() < end) {
                    for (WorkspaceNetworkScope.Candidate candidate : scope.candidates()) {
                        if (candidate.handle != handle || !candidate.wifi || candidate.cellular || candidate.metered) continue;
                        try {
                            grant = scope.authorizeCandidate("fixture-network-confirmation", candidate, false, false);
                            selected = candidate;
                        } catch (IOException ignored) { }
                    }
                    if (grant == null) SystemClock.sleep(200);
                }
                require(grant != null && selected != null, "candidate-not-ready");
                scope.checkTask(grant, "fixture-network-confirmation");
                try (java.io.InputStream output = new ParcelFileDescriptor.AutoCloseInputStream(
                        getUiAutomation().executeShellCommand("svc wifi disable"))) {
                    while (output.read() != -1) { }
                }
                end = SystemClock.elapsedRealtime() + 30000;
                boolean lost = false;
                while (SystemClock.elapsedRealtime() < end) {
                    try { scope.checkTask(grant, "fixture-network-confirmation"); }
                    catch (IOException expected) { lost = true; break; }
                    SystemClock.sleep(200);
                }
                require(lost, "network-loss-not-observed");
                try {
                    scope.authorizeCandidate("fixture-network-confirmation", selected, false, false);
                    throw new AssertionError("stale observation admitted");
                } catch (IOException expected) { }
                result.putString("network_confirmation", "PASS");
            }
            result.putString("registered_probe", "PASS");
            code = Activity.RESULT_OK;
        } catch (Throwable failure) {
            // Deliberately avoid exception messages, source IDs, raw paths or credentials.
            result.putString("registered_probe", "FAIL");
            result.putString("failure_step", stage);
        } finally { finish(code, result); }
    }
}
