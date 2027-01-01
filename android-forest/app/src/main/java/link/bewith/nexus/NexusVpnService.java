package link.bewith.nexus;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 独立 Nexus Forest 应用的 VpnService 外壳（复用 libnexus_android.so）。
 *
 * 包名类路径保持 link.bewith.nexus.NexusVpnService 以匹配 crates/nexus-android 导出的 JNI 符号，
 * 运行在 applicationId=link.bewith.nexus.forest 独立进程中，与旧版 App 互不干扰。
 */
public class NexusVpnService extends VpnService {
    public static final String ACTION_START = "link.bewith.nexus.forest.START";
    public static final String ACTION_STOP = "link.bewith.nexus.forest.STOP";
    public static final String EXTRA_DEVICE_NAME = "device_name";
    public static final String EXTRA_POWER_MODE = "power_mode";
    public static final String EXTRA_DATA_DIR = "data_dir";

    public static final int STATE_DISCONNECTED = 0;
    public static final int STATE_CONNECTING = 1;
    public static final int STATE_CONNECTED = 2;

    private static final String TAG = "NexusForestVpn";
    private static final String CHANNEL_ID = "nexus_forest_vpn";
    private static final int NOTIFICATION_ID = 1001;
    private static final String DEFAULT_RELAY = "https://signal.bewith.link";
    private static final String DEFAULT_RENDEZVOUS =
        "https://signal.bewith.link/pkarr\nhttp://124.221.50.187:3341/pkarr";

    public interface StateListener {
        void onVpnStateChanged(int state, String error);
    }

    private static final CopyOnWriteArrayList<StateListener> LISTENERS = new CopyOnWriteArrayList<>();
    private static final AtomicLong GENERATION = new AtomicLong(1L);
    private static volatile int sState = STATE_DISCONNECTED;
    private static volatile String sLastError = "";
    private static volatile long sLastTrafficMs = 0L;

    private ParcelFileDescriptor tun;

    public static int getVpnState() {
        return sState;
    }

    public static String getLastError() {
        return sLastError;
    }

    public static long getLastTrafficMs() {
        return sLastTrafficMs;
    }

    public static void addStateListener(StateListener listener) {
        LISTENERS.addIfAbsent(listener);
    }

    public static void removeStateListener(StateListener listener) {
        LISTENERS.remove(listener);
    }

    private static void updateState(int state, String error) {
        sState = state;
        sLastError = error == null ? "" : error;
        for (StateListener listener : LISTENERS) {
            try {
                listener.onVpnStateChanged(state, sLastError);
            } catch (Throwable ignored) {
                // Listener errors must never crash the VPN service.
            }
        }
    }

    private native int nativeStart(
        String dataDir,
        String name,
        int tunFd,
        String relayOverride,
        String rendezvousOverride,
        String connectionJson,
        boolean discovery,
        String powerMode,
        boolean fullCapture,
        boolean strictAppMode,
        boolean adaptiveCellular,
        long activationGeneration,
        String nativeLibDir
    );

    private static native void nativeStop();
    private static native boolean nativeStopping();
    private static native boolean nativeRuntimeAlive();

    /** Called from Rust core when packets traverse the TUN interface. */
    @SuppressWarnings("unused")
    private void onTunTraffic() {
        sLastTrafficMs = System.currentTimeMillis();
    }

    /** Called from Rust core when per-app routing inspects a connection. */
    @SuppressWarnings("unused")
    private String[] routeForConnection(int protocol, String srcIp, int srcPort, String dstIp, int dstPort) {
        // Default: let unified core rules handle routing.
        return new String[] { "", null };
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_STOP.equals(action)) {
            stopTunnel();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (ACTION_START.equals(action)) {
            String deviceName = intent.getStringExtra(EXTRA_DEVICE_NAME);
            String powerMode = intent.getStringExtra(EXTRA_POWER_MODE);
            String dataDir = intent.getStringExtra(EXTRA_DATA_DIR);
            if (deviceName == null || deviceName.trim().isEmpty()) {
                deviceName = "我的手机";
            }
            if (powerMode == null || powerMode.trim().isEmpty()) {
                powerMode = "balanced";
            }
            if (dataDir == null || dataDir.trim().isEmpty()) {
                File dir = new File(getFilesDir(), "nexus");
                //noinspection ResultOfMethodCallIgnored
                dir.mkdirs();
                dataDir = dir.getAbsolutePath();
            }
            startTunnel(dataDir, deviceName.trim(), powerMode.trim());
            return START_STICKY;
        }
        return START_NOT_STICKY;
    }

    private void startTunnel(final String dataDir, final String deviceName, final String powerMode) {
        if (!NexusCore.isNativeAvailable()) {
            updateState(STATE_DISCONNECTED, "未打包 libnexus_android.so，无法启动隧道");
            stopSelf();
            return;
        }
        ensureForeground("正在连接 Nexus 网络…");
        updateState(STATE_CONNECTING, "");

        try {
            closeTunOnly();
            Builder b = new Builder()
                .setSession("Nexus Forest")
                .setMtu(1280)
                .addAddress("198.18.0.1", 16)
                .addRoute("198.18.0.0", 16)
                .addDnsServer("198.18.0.2");
            applyBypass(b);
            tun = b.establish();
            if (tun == null) {
                updateState(STATE_DISCONNECTED, "系统未授权或拒绝建立 VPN 隧道");
                stopForeground(STOP_FOREGROUND_REMOVE);
                stopSelf();
                return;
            }
            final int ownedFd = tun.dup().detachFd();
            final long gen = GENERATION.incrementAndGet();
            final String nativeLibDir = getApplicationInfo().nativeLibraryDir == null
                ? "" : getApplicationInfo().nativeLibraryDir;

            new Thread(new Runnable() {
                @Override
                public void run() {
                    int rc = -1;
                    try {
                        rc = nativeStart(
                            dataDir,
                            deviceName,
                            ownedFd,
                            DEFAULT_RELAY,
                            DEFAULT_RENDEZVOUS,
                            "",
                            true,
                            powerMode,
                            false,
                            false,
                            "realtime".equals(powerMode),
                            gen,
                            nativeLibDir
                        );
                    } catch (Throwable t) {
                        Log.e(TAG, "nativeStart failed", t);
                        updateState(STATE_DISCONNECTED, "启动核心失败：" + t.getMessage());
                        stopSelf();
                        return;
                    }
                    if (rc != 0) {
                        updateState(STATE_DISCONNECTED, "核心启动返回错误码：" + rc);
                        stopSelf();
                        return;
                    }
                    ensureForeground("已连接 · 流量受保护");
                    updateState(STATE_CONNECTED, "");
                }
            }, "nexus-forest-vpn-start").start();
        } catch (Throwable t) {
            Log.e(TAG, "establish failed", t);
            updateState(STATE_DISCONNECTED, "建立 VPN 失败：" + t.getMessage());
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
        }
    }

    private void applyBypass(Builder b) {
        String self = getPackageName();
        try {
            b.addDisallowedApplication(self);
        } catch (PackageManager.NameNotFoundException ignored) {
            // Self package is always installed.
        }
        File bypassFile = new File(getFilesDir(), "app_bypass.txt");
        if (!bypassFile.exists()) return;
        Set<String> seen = new HashSet<>();
        seen.add(self);
        try (BufferedReader br = new BufferedReader(new FileReader(bypassFile))) {
            String line;
            while ((line = br.readLine()) != null) {
                String pkg = line.trim();
                if (pkg.isEmpty() || !seen.add(pkg)) continue;
                try {
                    b.addDisallowedApplication(pkg);
                } catch (PackageManager.NameNotFoundException ignored) {
                    // Uninstalled package; skip quietly.
                }
            }
        } catch (IOException e) {
            Log.w(TAG, "Failed reading app_bypass.txt", e);
        }
    }

    private void stopTunnel() {
        try {
            if (NexusCore.isNativeAvailable()) {
                nativeStop();
            }
        } catch (Throwable t) {
            Log.w(TAG, "nativeStop failed", t);
        }
        closeTunOnly();
        updateState(STATE_DISCONNECTED, "");
        stopForeground(STOP_FOREGROUND_REMOVE);
    }

    private void closeTunOnly() {
        if (tun != null) {
            try {
                tun.close();
            } catch (IOException ignored) {
            }
            tun = null;
        }
    }

    private void ensureForeground(String text) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID,
                "Nexus Forest VPN",
                NotificationManager.IMPORTANCE_LOW
            );
            ch.setShowBadge(false);
            nm.createNotificationChannel(ch);
        }
        Intent launch = getPackageManager().getLaunchIntentForPackage(getPackageName());
        PendingIntent pi = launch == null ? null : PendingIntent.getActivity(
            this,
            0,
            launch,
            PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT
        );
        Notification.Builder nb = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
            ? new Notification.Builder(this, CHANNEL_ID)
            : new Notification.Builder(this);
        nb.setContentTitle("Nexus Forest")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
            .setOngoing(true)
            .setVisibility(Notification.VISIBILITY_PRIVATE);
        if (pi != null) nb.setContentIntent(pi);
        Notification n = nb.build();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(NOTIFICATION_ID, n);
        }
    }

    @Override
    public void onRevoke() {
        stopTunnel();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        stopTunnel();
        super.onDestroy();
    }
}
