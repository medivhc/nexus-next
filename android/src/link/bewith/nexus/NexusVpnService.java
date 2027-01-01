package link.bewith.nexus;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.os.SystemClock;
import android.os.UserHandle;
import android.util.Log;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Nexus 的入口：单 VpnService 接管完整节点的网段和名字服务，支持按应用绕过与 N2 省电策略。
 */
public class NexusVpnService extends VpnService {
    static final String ACTION_START = "link.bewith.nexus.START";
    static final String ACTION_STOP = "link.bewith.nexus.STOP";
    static final String ACTION_SELECT_NETWORK = "link.bewith.nexus.SELECT_NETWORK";
    static final String ACTION_CHECK_ENROLLMENT = "link.bewith.nexus.CHECK_ENROLLMENT";
    static final String EXTRA_ENROLLMENT_DIRECTORY = "enrollment_directory";
    static final String EXTRA_EXPECTED_NETWORK = "expected_network";
    static final String EXTRA_TARGET_NETWORK = "target_network";
    static final String EXTRA_SELECTION_CALLBACK = "selection_callback";
    static final String VPN_ENABLED = "vpn_enabled";
    /** 按应用选出口（#43）：SharedPreferences 里 `app_route:<包名>` → 出口设备名或 SOCKS5 地址。 */
    static final String APP_ROUTE_PREFIX = "app_route:";
    static final String ACTION_REBUILD = "link.bewith.nexus.REBUILD";
    /** 用户在「选择中继」里换了中继（R180）：用新中继重建核心，VPN 网卡同 REBUILD 一样重建。 */
    static final String ACTION_RELAY = "link.bewith.nexus.RELAY";
    /** 保存连接设置时随 ACTION_RELAY 带来的新 JSON（R298）。 */
    static final String EXTRA_CONNECTION_JSON = "connection_json";
    static final String ACTION_POWER_MODE = "link.bewith.nexus.POWER_MODE";
    static final String BYPASS_FILE = "app_bypass.txt";
    static final String POWER_MODE_FILE = "power_mode.txt";
    /** 开机广播（R147）：只有用户上次开着 VPN 时 BootReceiver 才发。 */
    static final String ACTION_BOOT = "link.bewith.nexus.BOOT";
    /** ACTION_BOOT 的来源：boot（开机）或 upgrade（应用升级后）。 */
    static final String EXTRA_AUTO_TRIGGER = "auto_trigger";
    /** 前台常驻通知与断连提醒（R147）。 */
    private static final String STATUS_CHANNEL = "nexus";
    private static final String ALERT_CHANNEL = "nexus_alert";
    private static final int STATUS_ID = 1;
    private static final int ALERT_ID = 2;
    private static final String TAG = "nexus";
    static volatile String startError;

    static SharedPreferences settings(Context context) {
        return context.getSharedPreferences("vpn", Context.MODE_PRIVATE);
    }

    static {
        System.loadLibrary("nexus_android");
    }

    static final int STATE_DISCONNECTED = 0;
    static final int STATE_CONNECTING = 1;
    static final int STATE_CONNECTED = 2;

    interface StateListener {
        void onVpnStateChanged(int state, long changedAtMs);
    }

    private static volatile boolean sRunning = false;
    private static volatile int sVpnState = STATE_DISCONNECTED;
    private static volatile long sStateChangedAtMs = 0L;
    private static volatile long sConnectedAtMs = 0L;
    private static volatile String sPowerMode = "balanced";
    private static final CopyOnWriteArrayList<StateListener> sStateListeners = new CopyOnWriteArrayList<>();
    private static final Handler sMainHandler = new Handler(Looper.getMainLooper());

    static boolean isVpnRunning() {
        return sRunning;
    }

    /** R299：备份导出/导入要求核心与 VPN 完全停止。 */
    static boolean backupRuntimeStopped() {
        return getVpnState() == STATE_DISCONNECTED && !sRunning && !nativeRuntimeAlive() && !nativeStopping();
    }

    /** 下拉快捷开关（R251）：常驻通知上一次显示的状态与台数；VPN 停了就清掉。 */
    private static volatile String sLastStatusState;
    private static volatile int sLastOthers;
    private static volatile int sLastOnline;
    /** 通知状态刷新后要通知的地方（快捷开关正显示时），在主线程上调用。 */
    private static final CopyOnWriteArrayList<Runnable> sStatusListeners = new CopyOnWriteArrayList<>();

    static String lastStatusState() {
        return sLastStatusState;
    }

    static int lastOthers() {
        return sLastOthers;
    }

    static int lastOnline() {
        return sLastOnline;
    }

    static void addStatusListener(Runnable listener) {
        if (listener != null) {
            sStatusListeners.addIfAbsent(listener);
        }
    }

    static void removeStatusListener(Runnable listener) {
        if (listener != null) {
            sStatusListeners.remove(listener);
        }
    }

    private static void publishStatus(String state, int others, int online) {
        sLastStatusState = state;
        sLastOthers = others;
        sLastOnline = online;
        for (Runnable listener : sStatusListeners) {
            sMainHandler.post(listener);
        }
    }

    /** R181：核心判断本机身份已不被网络认可（其他设备说本机不在名册里）。 */
    private static volatile boolean sEvicted;
    /** R196：最近一次状态刷新给出的延迟（核心的 {@code latency}，JSON 文本）；首页据此显示。 */
    private static volatile String sLatency = "";

    static String getLatencyJson() {
        return sRunning ? sLatency : "";
    }

    static boolean isEvicted() {
        return sEvicted && sRunning;
    }

    static int getVpnState() {
        if (sVpnState == STATE_CONNECTED && sRunning) {
            return STATE_CONNECTED;
        }
        if (sVpnState == STATE_CONNECTING) {
            return STATE_CONNECTING;
        }
        return STATE_DISCONNECTED;
    }

    static long getConnectedAtMs() {
        return sConnectedAtMs;
    }

    static long getStateChangedAtMs() {
        return sStateChangedAtMs;
    }

    static void addStateListener(StateListener listener) {
        if (listener != null) {
            sStateListeners.addIfAbsent(listener);
        }
    }

    static void removeStateListener(StateListener listener) {
        if (listener != null) {
            sStateListeners.remove(listener);
        }
    }

    private static void setVpnState(final int next) {
        final long now = System.currentTimeMillis();
        int prev = sVpnState;
        sVpnState = next;
        if (prev != next || sStateChangedAtMs == 0L) {
            sStateChangedAtMs = now;
        }
        if (next == STATE_CONNECTED) {
            if (prev != STATE_CONNECTED || sConnectedAtMs == 0L) {
                sConnectedAtMs = now;
            }
        } else if (next == STATE_DISCONNECTED) {
            sConnectedAtMs = 0L;
        }
        final long changedAt = sStateChangedAtMs;
        for (final StateListener listener : sStateListeners) {
            sMainHandler.post(new Runnable() {
                @Override
                public void run() {
                    listener.onVpnStateChanged(next, changedAt);
                }
            });
        }
    }

    /** R155：当前接管范围是否为全量（DNS 探测要按网卡上同样的方式回答）。 */
    static boolean isFullCapture() {
        CaptureState current = sCapture;
        return current != null && current.full;
    }

    static String getActivePowerMode() {
        return sPowerMode;
    }

    private native int nativeStart(String dataDir, String name, int tunFd, String relayOverride,
                                   String rendezvousOverride, String connectionJson, boolean discovery,
                                   String powerMode, boolean fullCapture, boolean strictAppMode, boolean adaptiveCellular,
                                   long activationGeneration, String nativeLibDir);
    private static native void nativeStop();
    private static native boolean nativeRetireTaskOwner();
    private static native boolean nativeStopping();
    private static native void nativeSetNetworks(String[] names, boolean[] metered);
    private static native String[] nativeManagedCapturePackages(String dataDir);
    private static native String nativeManagedCapturePlan(String dataDir, boolean allowActivation);
    private static native void nativeResetManagedCapture(String dataDir);
    /** R147：核心运行时是否还在（重启前再确认一次）。 */
    private static native boolean nativeRuntimeAlive();

    private ParcelFileDescriptor tun;
    private volatile NetworkProfiles.Selection profile;
    private static volatile NetworkProfiles.Selection runningProfile;
    private static volatile NexusVpnService runningCaptureService;

    /** Local, read-only snapshot; the core rechecks Android protection before rebuilding. */
    static JSONObject managedCaptureProtection(String directory) throws JSONException {
        NexusVpnService service = runningCaptureService;
        if (service == null) {
            return captureProtectionResult(null, null);
        }
        return service.readCaptureProtection(directory);
    }

    private synchronized JSONObject readCaptureProtection(String directory) throws JSONException {
        if (Build.VERSION.SDK_INT < 29 || !sRunning || runningCaptureService != this
                || profile == null || !profile.dataDir.toString().equals(directory) || capture == null) {
            return captureProtectionResult(null, null);
        }
        try {
            return captureProtectionResult(isAlwaysOn(), isLockdownEnabled());
        } catch (RuntimeException e) {
            // Unavailable is different from a system setting known to be disabled.
            return captureProtectionResult(null, null);
        }
    }

    private static JSONObject captureProtectionResult(Boolean alwaysOn, Boolean lockdown) throws JSONException {
        return new JSONObject().put("ok", true).put("data", new JSONObject()
            .put("always_on", alwaysOn == null ? JSONObject.NULL : alwaysOn)
            .put("lockdown", lockdown == null ? JSONObject.NULL : lockdown));
    }

    static NexusVpnService registeredDownloadService(NetworkProfiles.Selection selected) {
        NexusVpnService service = runningCaptureService;
        NetworkProfiles.Selection current = runningProfile;
        return sRunning && service != null && current != null && selected != null
            && current.profile.id.equals(selected.profile.id)
            && current.dataDir.equals(selected.dataDir) ? service : null;
    }

    static File runningProfileDirectory(String profileId) {
        NetworkProfiles.Selection current = runningProfile;
        return current != null && current.profile.id.equals(profileId)
            ? current.dataDir.toFile() : null;
    }

    private File profileDirectory() {
        if (profile == null) throw new IllegalStateException("当前网络身份未就绪");
        return profile.dataDir.toFile();
    }

    /** 审批通知（M12.3）：VPN 运行时轮询。 */
    private ApprovalNotifier approvals;
    private PolicyNotifier policyNotices;
    private final Handler main = new Handler(Looper.getMainLooper());
    private Runnable pendingStart;
    private volatile Map<String, String> appRoutes = Collections.emptyMap();
    private volatile Map<Integer, String> configuredUids = Collections.emptyMap();
    private volatile CaptureState capture;
    private static volatile CaptureState sCapture;
    private EstablishedCapture stagedCapture;
    private long captureGeneration;
    private ConnectivityManager cm;
    private String lastName;
    private final RelayRebuildState relayState = new RelayRebuildState();
    private boolean lastDiscovery = true;
    private String lastConnectionJson;
    /** 系统的每个网络（不含 VPN）：接口名、是否计费。 */
    private final Map<Network, String> ifaces = new HashMap<>();
    private final Map<Network, Boolean> meteredNets = new HashMap<>();
    private final Map<Network, String> networkTypes = new HashMap<>();
    private final Map<Network, Boolean> validatedNets = new HashMap<>();
    private Long networksObservedAt;
    private volatile ConnectivityManager.NetworkCallback watch;
    private ConnectivityManager.NetworkCallback keepCellular;
    /** R147：状态刷新线程。状态的含义与重连决策都由核心给出（NexusCore.nativeVpnStatus），这里只收集事实、显示、执行。 */
    private HandlerThread statusThread;
    private volatile Handler statusHandler;
    private volatile String lastState;
    private String lastText;
    private volatile int reconnectAttempt;
    /** R281：连接中/重连中已连续刷新几轮，给核心做有上限的轮询退避。 */
    private volatile int busyRound;
    private volatile boolean hadNetwork;
    private volatile boolean networkBack;
    private Runnable pendingRestart;
    /** 仅当主界面处于前台可见时，按节流窗口唤醒事件驱动通知器；退后台/息屏零唤醒（R409）。 */
    static void onForegroundTick() {
        long now = SystemClock.elapsedRealtime();
        ApprovalNotifier.onForegroundTick(now);
        PolicyNotifier.onForegroundTick(now);
    }

    /** 上次记进诊断日志的网络概况（R174）：变化时才记。 */
    private volatile String lastNetworkSummary = "";
    /** R409：四档电源策略、设备环境快照、场景自动切档广播与息屏降档一次性定时器。 */
    private volatile MobilePowerController.EffectivePolicy effectivePolicy;
    private MobilePowerController.Environment deviceEnv;
    private MobilePowerController.Rules powerRules;
    private BroadcastReceiver deviceEnvReceiver;
    private BroadcastReceiver packageReceiver;
    private Runnable pendingQuiesce;
    /** R410：桥接 Rust 有界真 LRU UID→Package 缓存（单调毫秒时钟）。 */
    private final UidRouteResolver.Cache nativeUidCache = new UidRouteResolver.Cache() {
        @Override
        public String get(int uid, long nowMs) {
            return NexusCore.nativeUidCacheGet(uid, nowMs);
        }

        @Override
        public void insert(int uid, String packageName, long nowMs) {
            NexusCore.nativeUidCacheInsert(uid, packageName, nowMs);
        }

        @Override
        public void invalidate(int uid) {
            NexusCore.nativeUidCacheInvalidate(uid);
        }

        @Override
        public void clear() {
            NexusCore.nativeUidCacheClear();
        }
    };

    private static final class CaptureState {
        final boolean full;
        final boolean strictApps;
        final Set<String> bypass;
        final boolean activating;

        CaptureState(boolean full, boolean strictApps, Set<String> bypass, boolean activating) {
            this.full = full;
            this.strictApps = strictApps;
            this.bypass = Collections.unmodifiableSet(bypass);
            this.activating = activating;
        }
    }

    private static final class EstablishedCapture {
        final ParcelFileDescriptor fd;
        final CaptureState state;

        EstablishedCapture(ParcelFileDescriptor fd, CaptureState state) {
            this.fd = fd;
            this.state = state;
        }
    }

    @Override
    public synchronized int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        ShellDiag.event(this, "service.start_command", "action", action, "sticky_restart", intent == null,
            "tun_up", tun != null, "flags", flags);
        if (ACTION_CHECK_ENROLLMENT.equals(action)) {
            return checkEnrollmentPolicy(intent, startId);
        }
        if (ACTION_SELECT_NETWORK.equals(action)) {
            return selectDisconnectedNetwork(intent, startId);
        }
        if (ACTION_STOP.equals(action)) {
            settings(this).edit().putBoolean(VPN_ENABLED, false).apply();
            relayState.stopped();
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        boolean vpnLockAcquired = BackupLock.tryLockForVpnStart();
        if (!vpnLockAcquired) {
            startError = "备份操作进行中，请稍后启动 VPN";
            ShellDiag.event(this, "vpn.start_failed", "error", startError);
            stopSelf();
            return START_NOT_STICKY;
        }
        try {
        if (!ACTION_STOP.equals(action)) {
            BackupTransaction.RecoveryResult recovery = BackupAndroid.recover(this);
            if ("blocked".equals(recovery.state)) {
                startError = recovery.message == null || recovery.message.isEmpty()
                    ? BackupTransaction.ROLLBACK_FAILED_MESSAGE : recovery.message;
                ShellDiag.event(this, "vpn.start_failed", "error", startError);
                stopSelf();
                return START_NOT_STICKY;
            }
        }
        if (ACTION_POWER_MODE.equals(action)) {
            String requested = intent.getStringExtra("power_mode");
            if (profile == null) {
                stopSelf();
                return START_NOT_STICKY;
            }
            if (requested != null) {
                applyPowerMode(requested, true);
            }
            return START_STICKY;
        }
        if (ACTION_RELAY.equals(action)) {
            String supplied = intent.getStringExtra(EXTRA_CONNECTION_JSON);
            relayState.savedConnectionJson(supplied);
            ShellDiag.event(this, "relay.apply", "from", lastConnectionJson != null ? "saved" : "none",
                "to", supplied != null ? "saved" : "current", "running", sRunning);
            action = ACTION_REBUILD;
        }
        if (ACTION_REBUILD.equals(action)) {
            if (!sRunning) {
                relayState.stopped();
                return START_NOT_STICKY;
            }
            if (stagedCapture != null || pendingStart != null) {
                return START_STICKY;
            }
            try {
                if (!managedCapturePackages().isEmpty()) {
                    startError = "受管联网策略仍在使用此 VPN，请先在管理界面撤回它再重建接管范围";
                    Log.w(TAG, startError);
                    return START_STICKY;
                }
            } catch (RuntimeException e) {
                startError = "无法校验当前受管策略，保留 VPN 接管范围";
                Log.w(TAG, startError);
                return START_STICKY;
            }
            shutdown();
            pendingStart = new Runnable() {
                @Override
                public void run() {
                    startLocalRebuildWhenReady();
                }
            };
            main.post(pendingStart);
            return START_STICKY;
        }
        String trigger = startTrigger(action, intent == null);
        if ("boot".equals(trigger) && "upgrade".equals(intent.getStringExtra(EXTRA_AUTO_TRIGGER))) {
            trigger = "upgrade";
        }
        if ("user".equals(trigger) || "always_on".equals(trigger)) {
            settings(this).edit().putBoolean(VPN_ENABLED, true).apply();
        }
        if (tun != null) {
            if (intent != null && intent.hasExtra("power_mode")) {
                applyPowerMode(intent.getStringExtra("power_mode"), true);
            }
            return START_STICKY;
        }
        if (!NexusCore.nativeShouldAutoStart(trigger, vpnEnabledPref(this))) {
            if ("boot".equals(trigger) || "upgrade".equals(trigger)) {
                // 经 startForegroundService 拉起：先满足前台要求再退出。
                foreground();
                stopForeground(true);
            }
            stopSelf();
            return START_NOT_STICKY;
        }
        if (profile == null) {
            try {
                profile = new NetworkProfiles(getFilesDir().toPath()).activeSelection();
            } catch (IOException e) {
                startError = "无法读取当前网络身份，未启动 VPN";
                Log.w(TAG, startError, e);
                foreground();
                stopForeground(true);
                stopSelf();
                return START_NOT_STICKY;
            }
        }
        if (pendingStart == null) {
            foreground();
        }
        setVpnState(STATE_CONNECTING);
        cancelPendingStart();
        if (nativeStopping()) {
            pendingStart = new Runnable() {
                @Override
                public void run() {
                    onStartCommand(intent, flags, startId);
                }
            };
            main.postDelayed(pendingStart, 100);
            return START_STICKY;
        }
        String name = !profile.profile.deviceName.isEmpty() ? profile.profile.deviceName
            : intent != null && intent.getStringExtra("name") != null ? intent.getStringExtra("name") : defaultName();
        String relayOverride = intent != null ? intent.getStringExtra("relay") : null;
        String rendezvousOverride = intent != null ? intent.getStringExtra("rendezvous") : null;
        boolean discovery = intent == null || intent.getBooleanExtra("discovery", true);
        String powerMode = resolvePowerMode(intent);
        String connectionJson = intent != null ? intent.getStringExtra(EXTRA_CONNECTION_JSON) : null;
        if (connectionJson == null) connectionJson = currentConnectionJson();
        if (!startTunnel(name, relayOverride, rendezvousOverride, connectionJson, discovery, powerMode)) {
            stopSelf();
            return START_NOT_STICKY;
        }
        return START_STICKY;
        } finally {
            BackupLock.unlockForVpnStart();
        }
    }

    /** Selection never disconnects a VPN and never modifies system VPN settings. */
    @SuppressWarnings("deprecation")
    private int selectDisconnectedNetwork(Intent intent, int startId) {
        android.os.ResultReceiver callback = intent.getParcelableExtra(EXTRA_SELECTION_CALLBACK);
        boolean running = sRunning || tun != null || pendingStart != null || pendingRestart != null
            || nativeRuntimeAlive() || nativeStopping();
        if (!BackupLock.tryLockForVpnStart()) {
            if (!running) stopSelfResult(startId);
            if (callback != null) {
                android.os.Bundle result = new android.os.Bundle();
                result.putString("error", "备份操作进行中，请稍后再切换网络");
                callback.send(1, result);
            }
            return running ? START_STICKY : START_NOT_STICKY;
        }
        String error = null;
        try {
            try {
                if (callback == null) error = "无效的网络选择请求";
                else if (running) error = "VPN 还在运行或正在退出，断开后再选择网络";
                else if (Build.VERSION.SDK_INT < 29 || isAlwaysOn() || isLockdownEnabled()) {
                    error = "当前 Android 或系统 VPN 设置不允许切换网络";
                } else {
                    NetworkProfiles store = new NetworkProfiles(getFilesDir().toPath());
                    NetworkProfiles.Selection current = store.activeSelection();
                    String expected = intent.getStringExtra(EXTRA_EXPECTED_NETWORK);
                    String target = intent.getStringExtra(EXTRA_TARGET_NETWORK);
                    if (!current.profile.id.equals(expected)) throw new IOException("当前网络已经改变，请重新选择");
                    File destination = store.dataDir(target).toFile();
                    if (isManagedProfile(current.dataDir.toString()) || isManagedProfile(destination.getAbsolutePath())) {
                        error = "受管理的 VPN 不支持在这里切换，请联系网络管理员";
                    } else {
                        if (!nativeRetireTaskOwner()) throw new IOException("旧任务会话尚未关闭");
                        store.commitActive(expected, target);
                        profile = null;
                        approvals = null;
                        policyNotices = null;
                    }
                }
            } catch (IOException | RuntimeException e) {
                Log.w(TAG, "网络选择失败", e);
                error = "无法选择这个网络，原选择未改变";
            }
            if (!running) stopSelfResult(startId);
            if (callback != null) {
                android.os.Bundle result = new android.os.Bundle();
                if (error != null) result.putString("error", error);
                callback.send(error == null ? 0 : 1, result);
            }
            return running ? START_STICKY : START_NOT_STICKY;
        } finally {
            BackupLock.unlockForVpnStart();
        }
    }

    static String enrollmentLocalBlockReason() {
        if (Build.VERSION.SDK_INT < 29) return "此 Android 版本不支持在这里申请第二个网络。";
        if (getVpnState() != STATE_DISCONNECTED || nativeRuntimeAlive() || nativeStopping()) {
            return "请先断开 VPN，等它完全退出后重试。";
        }
        return null;
    }

    private int checkEnrollmentPolicy(Intent intent, int startId) {
        android.os.ResultReceiver callback = intent.getParcelableExtra(EXTRA_SELECTION_CALLBACK);
        String error = enrollmentLocalBlockReason();
        boolean running = error != null && getVpnState() != STATE_DISCONNECTED;
        try {
            if (error == null) {
                File selected = new NetworkProfiles(getFilesDir().toPath()).activeSelection().dataDir.toFile();
                if (!selected.getAbsolutePath().equals(intent.getStringExtra(EXTRA_ENROLLMENT_DIRECTORY))) {
                    error = "当前网络已经改变；本机没有提交这个操作。";
                } else if (isAlwaysOn() || isLockdownEnabled()
                        || android.provider.Settings.Secure.getInt(getContentResolver(), "always_on_vpn_lockdown", 0) != 0) {
                    error = "系统正在使用始终开启或锁定 VPN；本机没有提交这个操作。";
                } else if (isManagedProfile(selected.getAbsolutePath())) {
                    error = "此 VPN 由管理员管理；本机没有提交这个操作。";
                }
            }
        } catch (IOException | RuntimeException unavailable) {
            error = "无法确认当前 VPN 的系统设置或管理策略；本机没有提交这个操作。";
        }
        if (!running && getVpnState() == STATE_DISCONNECTED && !nativeRuntimeAlive() && !nativeStopping()) {
            stopSelfResult(startId);
        }
        if (callback != null) {
            android.os.Bundle result = new android.os.Bundle();
            if (error != null) result.putString("error", error);
            callback.send(error == null ? 0 : 1, result);
        }
        return running ? START_STICKY : START_NOT_STICKY;
    }

    private static boolean isManagedProfile(String dataDir) {
        // Check both persisted capture and application policy, without resetting either.
        return !"null".equals(nativeManagedCapturePlan(dataDir, true))
            || nativeManagedCapturePackages(dataDir).length != 0;
    }

    private synchronized void startLocalRebuildWhenReady() {
        if (pendingStart == null) {
            return;
        }
        if (nativeStopping()) {
            main.postDelayed(pendingStart, 100);
            return;
        }
        pendingStart = null;
        try {
            nativeResetManagedCapture(profileDirectory().getAbsolutePath());
        } catch (RuntimeException e) {
            startError = e.getMessage();
            Log.w(TAG, "保留现有受管 VPN 接管范围", e);
        }
        String connectionJson = relayState.consumePendingConnectionJson(currentConnectionJson());
        if (!startTunnel(lastName != null ? lastName : defaultName(), relayState.relayOverride(),
                relayState.rendezvousOverride(), connectionJson, lastDiscovery, sPowerMode)) {
            stopSelf();
        }
    }

    /** 连接设置在启动/重建前读取；损坏时按 C8 传 publicFallbackOnly JSON 并记录原因。 */
    private String currentConnectionJson() {
        File dataDir = profileDirectory();
        SharedPreferences connectionPrefs = getSharedPreferences(ConnectionSettings.PREFS, MODE_PRIVATE);
        SharedPreferences legacyPrefs = getSharedPreferences(RelayPickerActivity.PREFS, MODE_PRIVATE);
        try {
            ConnectionStore.ensureInitialized(connectionPrefs, legacyPrefs, getFilesDir(), dataDir);
        } catch (IOException e) {
            ShellDiag.event(this, "connection.load_failed", "reason", "io");
            return ConnectionSettings.publicFallbackOnly().toJson();
        }
        ConnectionStore.LoadResult loaded = ConnectionStore.load(connectionPrefs, getFilesDir(), dataDir);
        if (loaded.corrupted) {
            ShellDiag.event(this, "connection.load_failed", "reason", loaded.reason);
            return ConnectionSettings.publicFallbackOnly().toJson();
        }
        return loaded.settings.toJson();
    }

    private static String summaryFor(String connectionJson, String override, boolean relay) {
        if (override != null) return override;
        try {
            ConnectionSettings settings = ConnectionSettings.fromJson(connectionJson);
            List<String> values = relay ? settings.effectiveRelays() : settings.effectiveRendezvous();
            return String.join(",", values);
        } catch (RuntimeException e) {
            return relay ? "disabled" : "disabled";
        }
    }

    private boolean startTunnel(String name, String relayOverride, String rendezvousOverride,
                                String connectionJson, boolean discovery, String powerMode) {
        if (!BackupLock.tryLockForVpnStart()) {
            startError = "备份操作进行中，请稍后启动 VPN";
            ShellDiag.event(this, "vpn.start_failed", "error", startError);
            return false;
        }
        try {
        lastName = name;
        relayState.started(relayOverride, rendezvousOverride);
        lastConnectionJson = connectionJson;
        lastDiscovery = discovery;
        try {
            appRoutes = readAppRoutes(this);
            CaptureState plan = readManagedCapturePlan(canRebuildManagedCapture());
            EstablishedCapture next;
            try {
                next = establishCapture(plan);
            } catch (PackageManager.NameNotFoundException | RuntimeException e) {
                if (plan == null || !plan.activating) {
                    throw e;
                }
                Log.w(TAG, "无法建立新的受管 VPN 接管范围，保留原接管", e);
                next = establishCapture(readManagedCapturePlan(false));
            }
            selectCapture(next);
            try {
                startCaptureRuntime(powerMode);
            } catch (IOException | RuntimeException e) {
                if (!capture.activating) {
                    throw e;
                }
                recoverManagedCapture(captureGeneration, e.toString());
            }
            watchNetworks(powerMode);
            registerMobileReceivers();
            runningProfile = profile;
            runningCaptureService = this;
            MobilePowerController.EffectivePolicy activePolicy = effectivePolicy;
            boolean idlePollTimers = activePolicy != null && activePolicy.idlePollTimersEnabled;
            if (approvals == null) {
                approvals = new ApprovalNotifier(this, profile);
            }
            approvals.setIdlePollTimersEnabled(idlePollTimers);
            approvals.start();
            if (policyNotices == null) {
                policyNotices = new PolicyNotifier(this, profile);
            }
            policyNotices.setIdlePollTimersEnabled(idlePollTimers);
            policyNotices.start();
            startStatus();
            ShellDiag.event(this, "mobile.memory_budget", "status", NexusCore.nativeMemoryBudgetStatus());
            Log.i(TAG, "已启动：" + name);
            ShellDiag.event(this, "vpn.started",
                "relay", summaryFor(connectionJson, relayOverride, true),
                "discovery", discovery,
                "rendezvous", summaryFor(connectionJson, rendezvousOverride, false),
                "power_mode", powerMode, "full_capture", capture.full, "strict_apps", capture.strictApps,
                "bypass_apps", capture.bypass.size());
            return true;
        } catch (IOException | JSONException | PackageManager.NameNotFoundException | RuntimeException e) {
            startError = e.getMessage() == null ? "无法启动 VPN" : e.getMessage();
            Log.e(TAG, "无法启动", e);
            ShellDiag.event(this, "vpn.start_failed", "error", String.valueOf(e));
            shutdown();
            return false;
        }
        } finally {
            BackupLock.unlockForVpnStart();
        }
    }

    private boolean canRebuildManagedCapture() {
        return Build.VERSION.SDK_INT >= 29 && isAlwaysOn() && isLockdownEnabled();
    }

    private CaptureState readManagedCapturePlan(boolean allowActivation) throws JSONException {
        String raw = nativeManagedCapturePlan(profileDirectory().getAbsolutePath(), allowActivation);
        if (raw.equals("null")) {
            return null;
        }
        JSONObject plan = new JSONObject(raw);
        return parseCaptureScope(plan.getJSONObject("scope"), plan.getBoolean("activating"));
    }

    private static CaptureState parseCaptureScope(JSONObject scope, boolean activating) throws JSONException {
        Set<String> bypass = new HashSet<>();
        JSONArray packages = scope.getJSONArray("bypass");
        for (int i = 0; i < packages.length(); i++) {
            bypass.add(packages.getString(i));
        }
        boolean full = scope.getBoolean("full");
        return new CaptureState(full, full, bypass, activating);
    }

    private EstablishedCapture establishCapture(CaptureState plan) throws PackageManager.NameNotFoundException {
        Set<String> managedPackages = managedCapturePackages();
        Set<String> bypass = plan == null ? bypassPackages() : new HashSet<>(plan.bypass);
        if (bypass.removeAll(managedPackages)) {
            Log.w(TAG, "保留受管应用的 VPN 接管，排除名单与生效策略冲突");
        }
        boolean strictApps = plan == null ? (!appRoutes.isEmpty() || !managedPackages.isEmpty()) : plan.strictApps;
        boolean proxyEngine = NexusCore.nativeProxyEngineEnabled(profileDirectory().getAbsolutePath());
        boolean fullCapture = plan == null ? (strictApps || proxyEngine) : (plan.full || proxyEngine);
        if (strictApps && Build.VERSION.SDK_INT < 29) {
            throw new IllegalArgumentException("按应用选出口需要 Android 10 或更高版本");
        }
        validateAppRoutes(bypass);
        Builder b = new Builder()
            .setSession("Nexus")
            .setMtu(1500)
            .addAddress("198.18.0.1", 16)
            .addRoute("198.18.0.0", 16)
            .addDnsServer("198.18.0.2");
        if (fullCapture) {
            b.addRoute("0.0.0.0", 0).addAddress("fd00:198:18::1", 64).addRoute("::", 0);
        }
        Set<String> appliedBypass = applyDisallowedApps(b, bypass);
        // Android's seamless handover leaves the previous interface in place
        // if establish fails, and switches routing directly to the replacement otherwise.
        RegisteredWorkspaceOwner.PROCESS.runtimeDetached(this);
        ParcelFileDescriptor fd = b.establish();
        ShellDiag.event(this, "vpn.establish", "ok", fd != null, "full_capture", fullCapture);
        if (fd == null) {
            throw new IllegalStateException("系统没有授予 VPN 权限");
        }
        return new EstablishedCapture(fd, new CaptureState(fullCapture, strictApps, appliedBypass, plan != null && plan.activating));
    }

    private void selectCapture(EstablishedCapture next) {
        ParcelFileDescriptor previous = tun;
        tun = next.fd;
        capture = next.state;
        sCapture = next.state;
        captureGeneration++;
        closeTun(previous);
    }

    private void startCaptureRuntime(String powerMode) throws IOException {
        RegisteredWorkspaceOwner.PROCESS.runtimeDetached(this);
        // Keep one Java descriptor open. Packets on a replacement are held or dropped
        // while the native runtime validates the pending configuration or restores it.
        int ownedFd = tun.dup().detachFd();
        String nativeLibDir = getApplicationInfo().nativeLibraryDir;
        if (nativeLibDir == null) {
            nativeLibDir = "";
        }
        // 上次运行核心的进程是怎么结束的（R250）：系统的记录交给核心对账。
        ShellDiag.handExitReasonToCore(this, profileDirectory());
        // 蜂窝网络按电源模式保持（R104），不用核心的流量采样，所以 adaptiveCellular 为 false。
        nativeStart(profileDirectory().getAbsolutePath(), lastName, ownedFd, relayState.relayOverride(),
            relayState.rendezvousOverride(), lastConnectionJson, lastDiscovery,
            powerMode, capture.full, capture.strictApps, false, capture.activating ? captureGeneration : 0, nativeLibDir);
        sRunning = true;
        // Owner marker only; no registered-source admission or transport enabled.
        // Pending managed capture never mints a task epoch. Native owner remains
        // separately authenticated when a future dispatch is introduced.
        if (!capture.activating) {
            try {
                new NetworkProfiles(getFilesDir().toPath()).bindRegisteredRuntime(this, profile);
            } catch (IOException e) {
                RegisteredWorkspaceOwner.PROCESS.runtimeDetached(this);
                Log.w(TAG, "未绑定 Workspace 来源运行时身份", e);
            }
        }
        setVpnState(STATE_CONNECTED);
    }

    /** Called by the target-local confirmation handler, after its decision is durable. */
    private synchronized String prepareManagedCapture(String scopes) {
        CaptureState current = capture;
        if (!canRebuildManagedCapture() || current == null || !sRunning || stagedCapture != null || pendingStart != null) {
            return "系统持续 VPN 阻断不可用，或另一变更正在执行";
        }
        try {
            JSONArray requested = new JSONArray(scopes);
            CaptureState previous = parseCaptureScope(requested.getJSONObject(0), false);
            CaptureState desired = parseCaptureScope(requested.getJSONObject(1), true);
            if (previous.full != current.full || !previous.bypass.equals(current.bypass)) {
                return "VPN 接管范围已变化，请重新预检";
            }
            if (!desired.full || !desired.bypass.contains(getPackageName()) || !current.bypass.containsAll(desired.bypass)) {
                return "新接管范围会放宽现有 VPN 保护";
            }
            stagedCapture = establishCapture(desired);
        } catch (JSONException | PackageManager.NameNotFoundException | RuntimeException e) {
            Log.w(TAG, "无法建立受管 VPN 接管范围", e);
            return "Android 无法建立新的 VPN 接管范围";
        }
        // Give the owner control response time to flush before stopping its runtime.
        main.postDelayed(new Runnable() {
            @Override
            public void run() {
                restartForManagedCapture();
            }
        }, 100);
        PolicyNotifier.pollSoon(500L);
        return "";
    }

    private synchronized void restartForManagedCapture() {
        if (stagedCapture == null) {
            return;
        }
        EstablishedCapture next = stagedCapture;
        stagedCapture = null;
        selectCapture(next);
        nativeStop();
        scheduleManagedCaptureRuntime();
    }

    private void scheduleManagedCaptureRuntime() {
        pendingStart = new Runnable() {
            @Override
            public void run() {
                startManagedCaptureWhenReady();
            }
        };
        main.post(pendingStart);
    }

    private synchronized void startManagedCaptureWhenReady() {
        if (pendingStart == null || tun == null) {
            return;
        }
        if (nativeStopping()) {
            main.postDelayed(pendingStart, 100);
            return;
        }
        pendingStart = null;
        try {
            startCaptureRuntime(sPowerMode);
            report();
            PolicyNotifier.pollSoon(500L);
        } catch (IOException | RuntimeException e) {
            if (capture.activating) {
                recoverManagedCapture(captureGeneration, e.toString());
            } else {
                startError = "无法恢复原有 VPN 运行时";
                Log.e(TAG, startError, e);
            }
        }
    }

    /** JNI schedules recovery only after the new runtime stopped without forwarding. */
    private void managedCaptureStartFailed(long generation, String error) {
        main.post(new Runnable() {
            @Override
            public void run() {
                recoverManagedCapture(generation, error);
            }
        });
    }

    private synchronized void recoverManagedCapture(long generation, String error) {
        if (tun == null || captureGeneration != generation || !capture.activating) {
            return;
        }
        Log.w(TAG, "受管 VPN 生效失败，正在恢复原接管范围：" + error);
        try {
            selectCapture(establishCapture(readManagedCapturePlan(false)));
            scheduleManagedCaptureRuntime();
        } catch (JSONException | PackageManager.NameNotFoundException | RuntimeException e) {
            // Keep the established descriptor open without a forwarding runtime.
            startError = "无法恢复原有 VPN 接管范围，流量保持阻断";
            Log.e(TAG, startError, e);
        }
    }

    private String managedCaptureObservation() throws JSONException {
        CaptureState current = capture;
        if (current == null) {
            return "null";
        }
        PolicyNotifier.pollSoon(500L);
        return new JSONObject()
            .put("scope", new JSONObject().put("full", current.full).put("bypass", new JSONArray(current.bypass)))
            .put("protected", canRebuildManagedCapture())
            .put("activating", current.activating)
            .toString();
    }

    private Set<String> managedCapturePackages() {
        Set<String> result = new HashSet<>();
        Collections.addAll(result, nativeManagedCapturePackages(profileDirectory().getAbsolutePath()));
        return result;
    }

    static Map<String, String> readAppRoutes(Context context) {
        Map<String, String> routes = new HashMap<>();
        for (Map.Entry<String, ?> entry : settings(context).getAll().entrySet()) {
            if (entry.getKey().startsWith(APP_ROUTE_PREFIX) && entry.getValue() instanceof String) {
                routes.put(entry.getKey().substring(APP_ROUTE_PREFIX.length()), (String) entry.getValue());
            }
        }
        return routes;
    }

    private void validateAppRoutes(Set<String> bypass) throws PackageManager.NameNotFoundException {
        configuredUids = Collections.emptyMap();
        if (appRoutes.isEmpty()) {
            return;
        }
        if (Build.VERSION.SDK_INT < 29) {
            throw new IllegalArgumentException("按应用选出口需要 Android 10 或更高版本");
        }
        PackageManager packages = getPackageManager();
        Map<Integer, String> bypassUids = new HashMap<>();
        bypassUids.put(getApplicationInfo().uid, getPackageName());
        for (String name : bypass) {
            try {
                bypassUids.put(packages.getApplicationInfo(name, 0).uid, name);
            } catch (PackageManager.NameNotFoundException ignored) {
                // The system does not exclude an absent package.
            }
        }
        Map<Integer, String> force = new HashMap<>();
        for (Map.Entry<String, String> entry : appRoutes.entrySet()) {
            String name = entry.getKey();
            int uid = packages.getApplicationInfo(name, 0).uid;
            if (bypassUids.containsKey(uid)) {
                throw new IllegalArgumentException(name + " 与绕过 VPN 的应用 " + bypassUids.get(uid) + " 使用同一个 UID");
            }
            String previous = force.put(uid, entry.getValue());
            if (previous != null && !previous.equals(entry.getValue())) {
                throw new IllegalArgumentException(name + " 与共享 UID 的其他应用使用不同出口");
            }
        }
        configuredUids = force;
    }

    /** JNI 查询连接的 UID。未知、缺少归属或共享 UID 策略冲突返回 null，核心关闭该流。 */
    private String[] routeForConnection(int protocol, String src, int srcPort, String dst, int dstPort) {
        if (Build.VERSION.SDK_INT < 29) {
            return null;
        }
        try {
            InetSocketAddress local = new InetSocketAddress(InetAddress.getByName(src), srcPort);
            InetSocketAddress remote = new InetSocketAddress(InetAddress.getByName(dst), dstPort);
            ConnectivityManager connectivity = getSystemService(ConnectivityManager.class);
            int uid = connectivity.getConnectionOwnerUid(protocol, local, remote);
            // #407：流刚建立时 netd 的 socket 记录可能还没就绪（UDP 尤其明显），
            // 一次查不到就整流拒绝会把应用的旁路连接打成黑洞。短暂重试几次，
            // 仍查不到才按未知归属拒绝（fail-closed 边界不变）。
            for (int attempt = 0; uid < 0 && attempt < 3; attempt++) {
                try {
                    Thread.sleep(20);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                uid = connectivity.getConnectionOwnerUid(protocol, local, remote);
            }
            boolean sameProfile = uid >= 0 &&
                android.os.Process.myUserHandle().equals(UserHandle.getUserHandleForUid(uid));
            final PackageManager pm = getPackageManager();
            return UidRouteResolver.resolve(uid, sameProfile, SystemClock.elapsedRealtime(),
                appRoutes, configuredUids, nativeUidCache, new UidRouteResolver.PackageLookup() {
                    @Override
                    public String[] packagesForUid(int targetUid) {
                        return pm.getPackagesForUid(targetUid);
                    }

                    @Override
                    public String attributedPackage(int targetUid, String pkgName) {
                        return NexusVpnService.this.attributedPackage(targetUid, pkgName);
                    }
                });
        } catch (RuntimeException | UnknownHostException e) {
            return null;
        }
    }

    private String attributedPackage(int uid, String name) {
        if (!android.os.Process.myUserHandle().equals(UserHandle.getUserHandleForUid(uid))) {
            return null;
        }
        try {
            return getPackageManager().getApplicationInfo(name, 0).uid == uid ? name : null;
        } catch (PackageManager.NameNotFoundException e) {
            return null;
        }
    }

    /** JNI 预检应用绑定，结果用于本次策略校验。 */
    private String[] validateManagedApp(String packageName, boolean bypass) {
        PolicyNotifier.pollSoon(500L);
        if (Build.VERSION.SDK_INT < 29) {
            return new String[] {"unsupported", "按应用分流需要 Android 10 或更高版本"};
        }
        if (getPackageName().equals(packageName)) {
            return new String[] {"invalid_input", "Nexus 自身必须保持 VPN 防环路排除"};
        }
        PackageManager manager = getPackageManager();
        try {
            ApplicationInfo app = manager.getApplicationInfo(packageName, 0);
            String[] packages = manager.getPackagesForUid(app.uid);
            if (packages == null || packages.length != 1 || !packageName.equals(packages[0])
                    || attributedPackage(app.uid, packageName) == null) {
                return new String[] {"invalid_input", "应用 UID 无法归属到本资料内的唯一包"};
            }
        } catch (PackageManager.NameNotFoundException e) {
            return new String[] {"invalid_input", "本资料中没有可见的目标应用"};
        } catch (RuntimeException e) {
            return new String[] {"invalid_state", "无法读取本机应用信息"};
        }
        CaptureState current = capture;
        if (current == null) {
            return new String[] {"invalid_state", "Android VPN 尚未建立接管"};
        }
        if (bypass) {
            return new String[] {"unsupported", "远程策略不能为 Android 应用取消 VPN 接管"};
        }
        if (!current.full || !current.strictApps || current.bypass.contains(packageName)) {
            if (!canRebuildManagedCapture()) {
                return new String[] {"invalid_state", "VPN 重建需要系统始终开启 VPN 并阻止未使用 VPN 的连接"};
            }
            return new String[] {"vpn_rebuild", ""};
        }
        return new String[] {"hot_update", ""};
    }

    /** JNI 获取当前接管情况，以及最近收到的系统网络回调数据。 */
    private String managementSnapshot() throws JSONException {
        JSONObject snapshot = new JSONObject();
        CaptureState current = capture;
        snapshot.put("vpn_active", current != null);
        // full（0.0.0.0/0 全量接管）与 strictApps（按应用归因、未知归属拒绝）是两件事：
        // 代理引擎全量接管时 full=true 而 strictApps=false，合并上报会把状态误报成 fake_ip。
        snapshot.put("full_capture", current != null && current.full);
        snapshot.put("strict_apps", current != null && current.strictApps);
        snapshot.put("api_level", Build.VERSION.SDK_INT);
        snapshot.put("protected_rebuild", current != null && canRebuildManagedCapture());

        ConnectivityManager manager = getSystemService(ConnectivityManager.class);
        Network active = null;
        if (manager != null) {
            try {
                Network reported = manager.getActiveNetwork();
                NetworkCapabilities caps = reported == null ? null : manager.getNetworkCapabilities(reported);
                if (caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
                    active = reported;
                }
            } catch (RuntimeException ignored) {
                // VPN 或系统不给出实际接入链路时，将 active 留作未知。
            }
        }
        JSONArray links = new JSONArray();
        synchronized (ifaces) {
            snapshot.put("network_observed_at", networksObservedAt);
            for (Map.Entry<Network, String> link : ifaces.entrySet()) {
                Network net = link.getKey();
                JSONObject row = new JSONObject()
                    .put("name", link.getValue())
                    .put("transport", networkTypes.get(net))
                    .put("metered", meteredNets.get(net))
                    .put("validated", validatedNets.get(net));
                if (active != null) {
                    row.put("active", active.equals(net));
                }
                links.put(row);
            }
        }
        snapshot.put("links", links);

        JSONArray apps = new JSONArray();
        try {
            ArrayList<String> visible = new ArrayList<>();
            for (ApplicationInfo app : getPackageManager().getInstalledApplications(0)) {
                if (!getPackageName().equals(app.packageName)) {
                    visible.add(app.packageName);
                }
            }
            Collections.sort(visible);
            for (int i = 0; i < Math.min(256, visible.size()); i++) {
                apps.put(visible.get(i));
            }
        } catch (RuntimeException ignored) {
            // 应用可见能力由系统决定。查询失败时仍可读取网络状态。
        }
        return snapshot.put("apps", apps).toString();
    }

    @Override
    public void onCreate() {
        super.onCreate();
        RegisteredWorkspaceOwner.PROCESS.serviceCreated(this, getFilesDir().toPath());
        ShellDiag.event(this, "service.create", "pid", android.os.Process.myPid());
        ShellDiag.recordExitReasons(this);
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        String trimJson = NexusCore.nativeOnTrimMemory(level, SystemClock.elapsedRealtime());
        if (level >= TRIM_MEMORY_RUNNING_LOW) {
            ShellDiag.event(this, "service.trim_memory", "level", level, "result", trimJson);
        }
    }

    @Override
    public void onLowMemory() {
        super.onLowMemory();
        String trimJson = NexusCore.nativeOnTrimMemory(TRIM_MEMORY_COMPLETE, SystemClock.elapsedRealtime());
        ShellDiag.event(this, "service.low_memory", "result", trimJson);
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        super.onTaskRemoved(rootIntent);
        // 用户从最近任务里划掉应用：部分厂商系统会随后结束整个进程。
        ShellDiag.event(this, "service.task_removed");
    }

    @Override
    public void onRevoke() {
        // 另一个 VPN 接管或用户在系统里断开：不再自动启动（R147）。
        ShellDiag.event(this, "vpn.revoked", "hint", "系统收回了 VPN：另一个 VPN 应用接管，或在系统设置里断开了");
        settings(this).edit().putBoolean(VPN_ENABLED, false).apply();
        shutdown();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        ShellDiag.event(this, "service.destroy", "user_enabled", settings(this).getBoolean(VPN_ENABLED, true));
        shutdown();
        RegisteredWorkspaceOwner.PROCESS.serviceDestroyed(this);
        synchronized (this) {
            if (statusThread != null) {
                statusThread.quitSafely();
                statusThread = null;
            }
        }
        super.onDestroy();
    }

    /** 服务被拉起的方式（R147）：user / always_on / sticky / boot（升级后的 upgrade 由 extra 区分）。 */
    static String startTrigger(String action, boolean noIntent) {
        if (noIntent) {
            return "sticky";
        }
        if (VpnService.SERVICE_INTERFACE.equals(action)) {
            return "always_on";
        }
        if (ACTION_BOOT.equals(action)) {
            return "boot";
        }
        return "user";
    }

    /** VPN_ENABLED 偏好：没写过为 -1，否则 0 / 1。 */
    static int vpnEnabledPref(Context context) {
        SharedPreferences prefs = settings(context);
        if (!prefs.contains(VPN_ENABLED)) {
            return -1;
        }
        return prefs.getBoolean(VPN_ENABLED, false) ? 1 : 0;
    }

    private String resolvePowerMode(Intent intent) {
        if (intent != null && intent.getStringExtra("power_mode") != null) {
            return intent.getStringExtra("power_mode");
        }
        if (intent != null && intent.hasExtra("multipath")) {
            return intent.getBooleanExtra("multipath", false) ? "realtime" : "balanced";
        }
        String saved = readSmallFile(new File(profileDirectory(), POWER_MODE_FILE)).trim();
        return saved.isEmpty() ? "balanced" : saved;
    }

    /** 绕过 VPN 的应用（R103 的名单，归一化后，含自己）。按应用选出口时用来检查两者是否冲突。 */
    private Set<String> bypassPackages() {
        String raw = readSmallFile(new File(profileDirectory(), BYPASS_FILE));
        String effective = NexusCore.nativeEffectiveBypass(getPackageName(), raw);
        Set<String> out = new HashSet<>();
        if (effective != null) {
            for (String pkg : effective.split("\n")) {
                if (!pkg.trim().isEmpty()) {
                    out.add(pkg.trim());
                }
            }
        }
        return out;
    }

    private Set<String> applyDisallowedApps(Builder b, Set<String> bypass) throws PackageManager.NameNotFoundException {
        String self = getPackageName();
        b.addDisallowedApplication(self);
        Set<String> applied = new HashSet<>();
        applied.add(self);
        for (String name : bypass) {
            if (!applied.contains(name)) {
                try {
                    b.addDisallowedApplication(name);
                    applied.add(name);
                } catch (PackageManager.NameNotFoundException e) {
                    Log.w(TAG, "忽略未安装的绕过应用：" + name);
                }
            }
        }
        return applied;
    }

    static String readSmallFile(File file) {
        if (!file.exists() || !file.isFile()) {
            return "";
        }
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] buf = new byte[(int) Math.min(file.length(), 65536)];
            int n = in.read(buf);
            return n > 0 ? new String(buf, 0, n, StandardCharsets.UTF_8) : "";
        } catch (IOException e) {
            return "";
        }
    }

    static void writeSmallFile(File file, String content) {
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write(content.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.w(TAG, "写入文件失败：" + file.getName(), e);
        }
    }

    /** 跟踪系统的网络，把接口名和是否计费交给核心；按 N2 电源模式决定是否保持蜂窝在线。 */
    private void watchNetworks(String powerMode) {
        cm = getSystemService(ConnectivityManager.class);
        NetworkRequest all = new NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build();
        watch = new ConnectivityManager.NetworkCallback() {
            @Override
            public void onCapabilitiesChanged(Network net, NetworkCapabilities caps) {
                synchronized (ifaces) {
                    if (watch != this) {
                        return;
                    }
                    meteredNets.put(net, isMetered(caps));
                    networkTypes.put(net, networkType(caps));
                    validatedNets.put(net, caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED));
                    networksObservedAt = System.currentTimeMillis();
                }
                report();
                onNetworkEvent();
            }

            @Override
            public void onLinkPropertiesChanged(Network net, LinkProperties lp) {
                synchronized (ifaces) {
                    if (watch != this) {
                        return;
                    }
                    if (lp.getInterfaceName() == null) {
                        ifaces.remove(net);
                    } else {
                        ifaces.put(net, lp.getInterfaceName());
                    }
                    networksObservedAt = System.currentTimeMillis();
                }
                report();
                onNetworkEvent();
            }

            @Override
            public void onLost(Network net) {
                synchronized (ifaces) {
                    if (watch != this) {
                        return;
                    }
                    ifaces.remove(net);
                    meteredNets.remove(net);
                    networkTypes.remove(net);
                    validatedNets.remove(net);
                    networksObservedAt = System.currentTimeMillis();
                }
                report();
                onNetworkEvent();
            }
        };
        cm.registerNetworkCallback(all, watch);
        applyPowerMode(powerMode, false);
    }

    private void registerSystemReceiver(BroadcastReceiver receiver, IntentFilter filter) {
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(receiver, filter);
        }
    }

    private boolean isWifiPresentLocked() {
        for (String kind : networkTypes.values()) {
            if ("wifi".equals(kind)) {
                return true;
            }
        }
        return false;
    }

    private MobilePowerController.Environment seedDeviceEnvironment() {
        boolean screenOn = true;
        try {
            PowerManager pm = getSystemService(PowerManager.class);
            if (pm != null) {
                screenOn = pm.isInteractive();
            }
        } catch (RuntimeException ignored) {
        }
        boolean charging = false;
        int batteryPct = 100;
        try {
            Intent battery = registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (battery != null) {
                int status = battery.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
                int plugged = battery.getIntExtra(BatteryManager.EXTRA_PLUGGED, 0);
                charging = plugged != 0
                    || status == BatteryManager.BATTERY_STATUS_CHARGING
                    || status == BatteryManager.BATTERY_STATUS_FULL;
                int level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
                int scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, 100);
                if (level >= 0 && scale > 0) {
                    batteryPct = Math.max(0, Math.min(100, (level * 100) / scale));
                }
            }
        } catch (RuntimeException ignored) {
        }
        boolean onWifi;
        synchronized (ifaces) {
            onWifi = isWifiPresentLocked();
        }
        long now = SystemClock.elapsedRealtime();
        return new MobilePowerController.Environment(charging, onWifi, screenOn, screenOn ? -1L : now, batteryPct);
    }

    private synchronized void registerMobileReceivers() {
        if (packageReceiver == null) {
            packageReceiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (intent == null) {
                        return;
                    }
                    int uid = intent.getIntExtra(Intent.EXTRA_UID, -1);
                    UidRouteResolver.onPackageChanged(uid, nativeUidCache);
                }
            };
            IntentFilter pkgFilter = new IntentFilter();
            pkgFilter.addAction(Intent.ACTION_PACKAGE_ADDED);
            pkgFilter.addAction(Intent.ACTION_PACKAGE_REMOVED);
            pkgFilter.addAction(Intent.ACTION_PACKAGE_REPLACED);
            pkgFilter.addAction(Intent.ACTION_PACKAGE_FULLY_REMOVED);
            pkgFilter.addDataScheme("package");
            try {
                registerSystemReceiver(packageReceiver, pkgFilter);
            } catch (RuntimeException e) {
                Log.w(TAG, "注册包变更监听失败", e);
                packageReceiver = null;
            }
        }
        if (deviceEnvReceiver == null) {
            deviceEnvReceiver = new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    if (intent == null || intent.getAction() == null) {
                        return;
                    }
                    handleDeviceEnvironmentBroadcast(intent.getAction());
                }
            };
            IntentFilter envFilter = new IntentFilter();
            envFilter.addAction(Intent.ACTION_SCREEN_ON);
            envFilter.addAction(Intent.ACTION_SCREEN_OFF);
            envFilter.addAction(Intent.ACTION_POWER_CONNECTED);
            envFilter.addAction(Intent.ACTION_POWER_DISCONNECTED);
            envFilter.addAction(Intent.ACTION_BATTERY_LOW);
            envFilter.addAction(Intent.ACTION_BATTERY_OKAY);
            try {
                registerSystemReceiver(deviceEnvReceiver, envFilter);
            } catch (RuntimeException e) {
                Log.w(TAG, "注册电源环境监听失败", e);
                deviceEnvReceiver = null;
            }
        }
    }

    private synchronized void unregisterMobileReceivers() {
        if (pendingQuiesce != null) {
            main.removeCallbacks(pendingQuiesce);
            pendingQuiesce = null;
        }
        if (packageReceiver != null) {
            try {
                unregisterReceiver(packageReceiver);
            } catch (RuntimeException ignored) {
            }
            packageReceiver = null;
        }
        if (deviceEnvReceiver != null) {
            try {
                unregisterReceiver(deviceEnvReceiver);
            } catch (RuntimeException ignored) {
            }
            deviceEnvReceiver = null;
        }
    }

    private synchronized void handleDeviceEnvironmentBroadcast(String action) {
        MobilePowerController.Environment current = deviceEnv != null ? deviceEnv : seedDeviceEnvironment();
        long now = SystemClock.elapsedRealtime();
        if (Intent.ACTION_SCREEN_ON.equals(action)) {
            deviceEnv = current.withScreenOn(true, now);
        } else if (Intent.ACTION_SCREEN_OFF.equals(action)) {
            deviceEnv = current.withScreenOn(false, now);
        } else if (Intent.ACTION_POWER_CONNECTED.equals(action)) {
            deviceEnv = current.withCharging(true);
        } else if (Intent.ACTION_POWER_DISCONNECTED.equals(action)) {
            deviceEnv = current.withCharging(false);
        } else if (Intent.ACTION_BATTERY_LOW.equals(action)) {
            deviceEnv = current.withBatteryPct(MobilePowerController.DEFAULT_LOW_BATTERY_PCT);
        } else if (Intent.ACTION_BATTERY_OKAY.equals(action)) {
            deviceEnv = seedDeviceEnvironment();
        } else {
            return;
        }
        evaluateEffectivePowerPolicy(false);
    }

    private synchronized void applyPowerMode(String requested, boolean persist) {
        String normalized = MobilePowerController.normalizeRequestedMode(requested);
        sPowerMode = normalized;
        powerRules = MobilePowerController.Rules.forMode(normalized);
        if (deviceEnv == null) {
            deviceEnv = seedDeviceEnvironment();
        }
        if (persist && profile != null) {
            writeSmallFile(new File(profileDirectory(), POWER_MODE_FILE), sPowerMode);
        }
        evaluateEffectivePowerPolicy(true);
    }

    private synchronized void evaluateEffectivePowerPolicy(boolean logModeLine) {
        MobilePowerController.Rules rules = powerRules != null
            ? powerRules : MobilePowerController.Rules.forMode(sPowerMode);
        MobilePowerController.Environment env = deviceEnv != null ? deviceEnv : seedDeviceEnvironment();
        deviceEnv = env;
        long now = SystemClock.elapsedRealtime();
        MobilePowerController.EffectivePolicy localFallback =
            MobilePowerController.EffectivePolicy.resolveLocal(rules, env, now);
        String reqJson = MobilePowerController.buildResolveRequestJson(rules, env, now);
        String nativeJson = NexusCore.nativeResolvePowerPolicy(reqJson);
        MobilePowerController.EffectivePolicy policy =
            MobilePowerController.EffectivePolicy.fromNativeJson(nativeJson, localFallback);
        MobilePowerController.EffectivePolicy previous = effectivePolicy;
        effectivePolicy = policy;

        if (pendingQuiesce != null) {
            main.removeCallbacks(pendingQuiesce);
            pendingQuiesce = null;
        }
        long quiesceDelayMs = MobilePowerController.nextQuiesceDelayMs(rules, env, now);
        if (quiesceDelayMs > 0L) {
            pendingQuiesce = new Runnable() {
                @Override
                public void run() {
                    evaluateEffectivePowerPolicy(false);
                }
            };
            main.postDelayed(pendingQuiesce, quiesceDelayMs);
        }

        if (approvals != null) {
            approvals.setIdlePollTimersEnabled(policy.idlePollTimersEnabled);
        }
        if (policyNotices != null) {
            policyNotices.setIdlePollTimersEnabled(policy.idlePollTimersEnabled);
        }

        boolean changed = previous == null || !previous.profile.equals(policy.profile);
        if (changed) {
            ShellDiag.event(this, "power.policy_applied",
                "requested", sPowerMode,
                "profile", policy.profile,
                "allow_transit", policy.allowTransit,
                "idle_poll_timers", policy.idlePollTimersEnabled);
        }

        // R281 / R409：同步给运行中的核心（平滑切换，绝不重建 TUN）；核心尚未就绪时由 nativeStart 带入。
        if (sRunning && profile != null && (logModeLine || changed)) {
            boolean synced = NexusCore.nativeSetPowerMode(profileDirectory().getAbsolutePath(), policy.legacyPowerMode);
            if (!synced) {
                Log.w(TAG, "核心运行时未就绪，电源模式 " + sPowerMode + " 将在下次启动生效");
            }
        }
        if (cm == null) {
            return;
        }
        boolean wantCellular = policy.keepCellular;
        if (wantCellular) {
            if (keepCellular == null) {
                NetworkRequest cellular = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .build();
                keepCellular = new ConnectivityManager.NetworkCallback() {
                    @Override
                    public void onAvailable(android.net.Network network) {
                        updateUnderlyingNetworks(network);
                    }

                    @Override
                    public void onLost(android.net.Network network) {
                        updateUnderlyingNetworks(null);
                    }
                };
                try {
                    cm.requestNetwork(cellular, keepCellular);
                } catch (RuntimeException e) {
                    Log.w(TAG, "不能请求蜂窝网络", e);
                    keepCellular = null;
                }
            }
            if (logModeLine) {
                Log.i(TAG, "电源模式：" + sPowerMode + "（已请求保持蜂窝）");
            }
        } else {
            if (keepCellular != null) {
                try {
                    cm.unregisterNetworkCallback(keepCellular);
                } catch (RuntimeException ignored) {
                }
                keepCellular = null;
            }
            updateUnderlyingNetworks(null);
            if (logModeLine) {
                Log.i(TAG, "电源模式：" + sPowerMode + "（不主动保持蜂窝）");
            }
        }
    }


    /** D-2：实时多路径模式下向 VpnService 声明底层网络（含蜂窝网络），避免仅保活却不绑定底层网络。 */
    private void updateUnderlyingNetworks(android.net.Network extraCellular) {
        if (cm == null) {
            return;
        }
        try {
            if (extraCellular == null) {
                setUnderlyingNetworks(null);
                return;
            }
            android.net.Network active = cm.getActiveNetwork();
            if (active != null && !active.equals(extraCellular)) {
                setUnderlyingNetworks(new android.net.Network[] {active, extraCellular});
            } else {
                setUnderlyingNetworks(new android.net.Network[] {extraCellular});
            }
        } catch (RuntimeException e) {
            Log.w(TAG, "更新 VPN 底层网络失败", e);
        }
    }

    static boolean isMetered(NetworkCapabilities caps) {
        if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)) {
            return false;
        }
        return Build.VERSION.SDK_INT < 30 || !caps.hasCapability(25 /* NET_CAPABILITY_TEMPORARILY_NOT_METERED */);
    }

    private static String networkType(NetworkCapabilities caps) {
        boolean wifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
        boolean cellular = caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
        boolean ethernet = caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET);
        if ((wifi && (cellular || ethernet)) || (cellular && ethernet)) {
            return null;
        }
        if (wifi) {
            return "wifi";
        }
        if (cellular) {
            return "cellular";
        }
        return ethernet ? "ethernet" : "other";
    }

    private void report() {
        String[] names;
        boolean[] metered;
        synchronized (ifaces) {
            names = new String[ifaces.size()];
            metered = new boolean[ifaces.size()];
            int i = 0;
            for (Map.Entry<Network, String> e : ifaces.entrySet()) {
                names[i] = e.getValue();
                Boolean m = meteredNets.get(e.getKey());
                metered[i] = m != null && m;
                i++;
            }
        }
        StringBuilder sb = new StringBuilder("网络：");
        for (int i = 0; i < names.length; i++) {
            if (names[i] != null) {
                sb.append(names[i]).append(metered[i] ? "（计费） " : " ");
            }
        }
        Log.i(TAG, sb.toString().trim());
        nativeSetNetworks(names, metered);
    }

    private synchronized void shutdown() {
        RegisteredWorkspaceOwner.PROCESS.runtimeDetached(this);
        cancelPendingStart();
        unregisterMobileReceivers();
        nativeUidCache.clear();
        stopStatus();
        runningCaptureService = null;
        runningProfile = null;
        sRunning = false;
        sLatency = "";
        EnrollmentNotice.stop();
        publishStatus(null, 0, 0);
        setVpnState(STATE_DISCONNECTED);
        capture = null;
        sCapture = null;
        if (approvals != null) {
            approvals.stop();
        }
        if (policyNotices != null) {
            policyNotices.stop();
        }
        if (cm != null) {
            ConnectivityManager.NetworkCallback previous = watch;
            watch = null;
            for (ConnectivityManager.NetworkCallback cb : new ConnectivityManager.NetworkCallback[] {previous, keepCellular}) {
                if (cb != null) {
                    try {
                        cm.unregisterNetworkCallback(cb);
                    } catch (RuntimeException ignored) {
                    }
                }
            }
            keepCellular = null;
        }
        synchronized (ifaces) {
            ifaces.clear();
            meteredNets.clear();
            networkTypes.clear();
            validatedNets.clear();
            networksObservedAt = null;
        }
        nativeStop();
        closeTun(tun);
        tun = null;
        if (stagedCapture != null) {
            closeTun(stagedCapture.fd);
            stagedCapture = null;
        }
    }

    private static void closeTun(ParcelFileDescriptor fd) {
        if (fd != null) {
            try {
                fd.close();
            } catch (IOException ignored) {
                // Native owns a separate descriptor while it drains the previous interface.
            }
        }
    }

    private void unregister(ConnectivityManager.NetworkCallback callback) {
        if (callback != null) {
            try {
                cm.unregisterNetworkCallback(callback);
            } catch (RuntimeException ignored) {
                // 已经注销过
            }
        }
    }

    private void cancelPendingStart() {
        if (pendingStart != null) {
            main.removeCallbacks(pendingStart);
            pendingStart = null;
        }
    }

    private void foreground() {
        NotificationManager nm = getSystemService(NotificationManager.class);
        statusChannel(nm);
        // 刚启动时还不知道连没连上（R147）：之后由状态刷新改成真实状态。
        boolean proxyEngine = profile != null && NexusCore.nativeProxyEngineEnabled(profileDirectory().getAbsolutePath());
        JSONObject view = new JSONObject();
        try {
            view.put("title", "正在连接…").put("text", "连上你的个人网络后显示在线设备").put("level", "info")
                .put("public_title", "正在连接…").put("public_text", "连上你的个人网络后显示在线设备");
            if (proxyEngine) {
                view.put("sub_text", "本地代理引擎");
            }
        } catch (JSONException ignored) {
            // 常量键值不会失败
        }
        Notification n = statusNotification(view);
        Log.i(TAG, "通知：" + view.optString("title") + "｜" + view.optString("text"));
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(1, n);
        }
    }

    private PendingIntent openAppFromNotification() {
        // Like tapping the launcher icon, bring the app's existing task forward.
        Intent open = Intent.makeMainActivity(new ComponentName(this, MainActivity.class))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED);
        return PendingIntent.getActivity(this, 0, open, PendingIntent.FLAG_IMMUTABLE);
    }

    /** 诊断日志页（R174）。 */
    private PendingIntent openDiagnostics() {
        Intent open = new Intent(this, DiagnosticsActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        return PendingIntent.getActivity(this, 3, open, PendingIntent.FLAG_IMMUTABLE);
    }

    /** 常驻状态通知的频道（R176：系统设置里叫“连接状态”，不再只叫“Nexus”）。 */
    private static void statusChannel(NotificationManager nm) {
        NotificationChannel ch = new NotificationChannel(STATUS_CHANNEL, "连接状态", NotificationManager.IMPORTANCE_LOW);
        ch.setDescription("常驻显示是否连上个人网络、几台设备在线");
        ch.setShowBadge(false);
        nm.createNotificationChannel(ch);
    }

    /**
     * 常驻状态通知（R147 状态，R176 排版）：标题就是状态，第二行是在线设备与路径或下一步，展开看逐台列表；
     * 头部附“本地代理引擎”；锁屏上只显示不含设备名的版本。文字都由核心给出（{@code nativeVpnStatus}）。
     */
    private Notification statusNotification(JSONObject view) {
        boolean warn = "warn".equals(view.optString("level"));
        String title = view.optString("title", "Nexus");
        String text = view.optString("text");
        String subText = view.isNull("sub_text") ? null : view.optString("sub_text", null);
        Notification.Builder lock = NotificationLook.apply(this, new Notification.Builder(this, STATUS_CHANNEL), warn)
            .setContentTitle(view.optString("public_title", title))
            .setShowWhen(false);
        String publicText = view.optString("public_text");
        if (!publicText.isEmpty()) {
            lock.setContentText(publicText);
        }
        Notification.Builder b = NotificationLook.apply(this, new Notification.Builder(this, STATUS_CHANNEL), warn)
            .setContentTitle(title)
            .setContentText(text)
            .setSubText(subText)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setPublicVersion(lock.build())
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openAppFromNotification())
            .addAction(new Notification.Action.Builder(null, "诊断", openDiagnostics()).build());
        String big = view.isNull("big_text") ? "" : view.optString("big_text");
        if (!big.isEmpty()) {
            b.setStyle(new Notification.BigTextStyle().bigText(text + "\n\n" + big));
        }
        return b.build();
    }

    // ---- R147：真实连接状态与自动恢复 ----

    /** 系统网络概况：每个非 VPN 网络的类型、接口、是否验证可上网、是否计费；调用方持有 ifaces 锁。 */
    private String networkSummaryLocked() {
        if (ifaces.isEmpty()) {
            return "无网络";
        }
        java.util.List<String> parts = new java.util.ArrayList<>();
        for (Map.Entry<Network, String> e : ifaces.entrySet()) {
            Network n = e.getKey();
            parts.add(networkTypes.get(n) + ":" + e.getValue()
                + (Boolean.TRUE.equals(validatedNets.get(n)) ? "" : "(未验证)")
                + (Boolean.TRUE.equals(meteredNets.get(n)) ? "(计费)" : ""));
        }
        java.util.Collections.sort(parts);
        return android.text.TextUtils.join(",", parts);
    }

    private synchronized void startStatus() {
        if (statusThread == null) {
            statusThread = new HandlerThread("nexus-status");
            statusThread.start();
        }
        statusHandler = new Handler(statusThread.getLooper());
        reconnectAttempt = 0;
        lastState = null;
        synchronized (ifaces) {
            hadNetwork = !ifaces.isEmpty();
        }
        // 等网络回调先到一轮，免得第一次把“还没收到回调”当成没有网络。
        requestStatus("start", 1000);
    }

    private synchronized void stopStatus() {
        Handler h = statusHandler;
        statusHandler = null;
        if (h != null) {
            h.removeCallbacksAndMessages(null);
        }
        if (pendingRestart != null) {
            main.removeCallbacks(pendingRestart);
            pendingRestart = null;
        }
        lastState = null;
        lastText = null;
        try {
            getSystemService(NotificationManager.class).cancel(ALERT_ID);
        } catch (RuntimeException ignored) {
            // 没有通知可撤
        }
    }

    /** 网络回调之后：网络从无到有时记下，下一次刷新按“网络恢复”处理（马上重试，退避清零）。 */
    private void onNetworkEvent() {
        boolean now;
        boolean onWifi;
        String summary;
        synchronized (ifaces) {
            now = !ifaces.isEmpty();
            onWifi = isWifiPresentLocked();
            summary = networkSummaryLocked();
        }
        synchronized (this) {
            if (deviceEnv != null && deviceEnv.onWifi != onWifi) {
                deviceEnv = deviceEnv.withOnWifi(onWifi);
                evaluateEffectivePowerPolicy(false);
            }
        }
        if (!summary.equals(lastNetworkSummary)) {
            ShellDiag.event(this, "network", "from", lastNetworkSummary, "to", summary);
            lastNetworkSummary = summary;
        }
        if (now && !hadNetwork) {
            networkBack = true;
            reconnectAttempt = 0;
        }
        hadNetwork = now;
        // 回调往往一批到达：合并成一次刷新。
        requestStatus("network_changed", 500);
    }

    private void requestStatus(final String trigger, long delayMs) {
        final Handler h = statusHandler;
        if (h == null) {
            return;
        }
        h.removeCallbacksAndMessages(null);
        h.postDelayed(new Runnable() {
            @Override
            public void run() {
                pollStatus(h, trigger);
            }
        }, delayMs);
    }

    private String statusPowerMode() {
        MobilePowerController.EffectivePolicy policy = effectivePolicy;
        if (policy == null) {
            return sPowerMode;
        }
        // 保留旧 3 档用户固定模式对历史时间间隔的兼容；自动切档或显式 4 档使用生效档位。
        if ("realtime".equals(sPowerMode) && MobilePowerController.TIER_ALWAYS_ON.equals(policy.profile)) {
            return "realtime";
        }
        return policy.profile;
    }

    /** 在状态线程里：交出外壳的事实，拿回核心给出的状态，交给主线程显示和执行。 */
    private void pollStatus(Handler h, String trigger) {
        if (h != statusHandler) {
            return;
        }
        MobilePowerController.EffectivePolicy policy = effectivePolicy;
        long next = policy != null
            ? policy.statusPollIntervalMs
            : MobilePowerController.idleStatusPollIntervalMs(sPowerMode);
        try {
            CaptureState current = capture;
            boolean hasNetwork;
            synchronized (ifaces) {
                hasNetwork = !ifaces.isEmpty();
            }
            if (networkBack) {
                networkBack = false;
                busyRound = 0;
                trigger = "network_available";
            }
            boolean busyState = "connecting".equals(lastState) || "reconnecting".equals(lastState);
            busyRound = busyState ? Math.min(busyRound + 1, 16) : 0;
            String dataDir = profileDirectory().getAbsolutePath();
            JSONObject facts = new JSONObject()
                .put("user_enabled", settings(this).getBoolean(VPN_ENABLED, true))
                .put("service_active", current != null)
                .put("has_network", hasNetwork)
                .put("proxy_engine", NexusCore.nativeProxyEngineEnabled(dataDir))
                .put("managed_activating", current != null && current.activating)
                .put("attempt", reconnectAttempt)
                .put("busy_round", busyRound)
                .put("trigger", trigger)
                .put("power_mode", statusPowerMode());
            String prev = lastState;
            if (prev != null) {
                facts.put("prev_state", prev);
            }
            final JSONObject view = new JSONObject(NexusCore.nativeVpnStatus(dataDir, facts.toString()));
            if (view.optBoolean("ok")) {
                next = view.optLong("next_poll_ms", next);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        applyStatus(view);
                    }
                });
            } else {
                Log.w(TAG, "状态查询失败：" + view.optString("error"));
            }
        } catch (JSONException | RuntimeException e) {
            Log.w(TAG, "状态查询失败", e);
        }
        if (h == statusHandler) {
            final Handler again = h;
            h.postDelayed(new Runnable() {
                @Override
                public void run() {
                    pollStatus(again, "tick");
                }
            }, next);
        }
    }

    private synchronized void applyStatus(JSONObject view) {
        if (capture == null || statusHandler == null) {
            return; // 已经停了
        }
        String state = view.optString("state");
        String prevState = lastState;
        sEvicted = view.optBoolean("evicted", false);
        JSONObject latency = view.optJSONObject("latency");
        sLatency = latency == null ? "" : latency.toString();
        if ("connected".equals(state) || "not_joined".equals(state)) {
            reconnectAttempt = 0;
        }
        if (!state.equals(prevState)) {
            ShellDiag.event(this, "vpn.state", "from", prevState, "to", state, "runtime", view.optString("runtime"),
                "online", view.optInt("online"), "others", view.optInt("others"), "text", view.optString("text"));
        }
        lastState = state;
        if (!"connected".equals(prevState) && "connected".equals(state)) {
            // 连接刚就绪时补刷一次审批与策略提示（覆盖 startTunnel 时 ctl.sock 尚未就绪的窗口，不挂后台轮询）。
            ApprovalNotifier.pollSoon();
            PolicyNotifier.pollSoon();
        }
        publishStatus(state, view.optInt("others"), view.optInt("online"));
        String text = view.optString("title") + "｜" + view.optString("text");
        if (!text.equals(lastText)) {
            // 自动化回归（tools/android_n1_n2_e2e.py）据此核对通知文字的变化。
            Log.i(TAG, "通知：" + text);
            lastText = text;
        }
        NotificationManager nm = getSystemService(NotificationManager.class);
        nm.notify(STATUS_ID, statusNotification(view));
        if (view.optBoolean("alert")) {
            nm.createNotificationChannel(new NotificationChannel(ALERT_CHANNEL, "连接提醒", NotificationManager.IMPORTANCE_DEFAULT));
            String alertText = view.optString("alert_text");
            Log.i(TAG, "断连提醒：" + alertText.replace('\n', ' '));
            nm.notify(ALERT_ID, NotificationLook.apply(this, new Notification.Builder(this, ALERT_CHANNEL), true)
                .setContentTitle("连接已断开")
                .setContentText(alertText.split("\n", 2)[0])
                .setStyle(new Notification.BigTextStyle().bigText(alertText))
                .setCategory(Notification.CATEGORY_STATUS)
                .setAutoCancel(true)
                .setContentIntent(openAppFromNotification())
                .addAction(new Notification.Action.Builder(null, "诊断", openDiagnostics()).build())
                .build());
        } else if ("connected".equals(state)) {
            nm.cancel(ALERT_ID);
        }
        JSONObject action = view.optJSONObject("action");
        if (action != null && "restart".equals(action.optString("kind"))) {
            scheduleRestart(action.optLong("delay_ms", 1000));
        }
    }

    private void scheduleRestart(long delayMs) {
        // Native exit observation is not a healthy active owner. A stale
        // status can only retire an epoch, never create a replacement.
        RegisteredWorkspaceOwner.PROCESS.runtimeDetached(this);
        if (pendingRestart != null) {
            return;
        }
        pendingRestart = new Runnable() {
            @Override
            public void run() {
                restartRuntime();
            }
        };
        main.postDelayed(pendingRestart, delayMs);
    }

    /** 核心运行时退出后重启它（VPN 网卡保留，重启期间流量不转发也不外漏）。 */
    private synchronized void restartRuntime() {
        pendingRestart = null;
        CaptureState current = capture;
        if (tun == null || current == null || current.activating || pendingStart != null || stagedCapture != null) {
            return;
        }
        if (nativeRuntimeAlive()) {
            return;
        }
        reconnectAttempt++;
        try {
            Log.i(TAG, "重启核心运行时（第 " + reconnectAttempt + " 次）");
            ShellDiag.event(this, "runtime.restart", "attempt", reconnectAttempt);
            startCaptureRuntime(sPowerMode);
        } catch (IOException | RuntimeException e) {
            Log.w(TAG, "重启核心运行时失败", e);
            ShellDiag.event(this, "runtime.restart_failed", "attempt", reconnectAttempt, "error", String.valueOf(e));
        }
        requestStatus("tick", 2000);
    }

    private static String defaultName() {
        String m = Build.MODEL == null ? "phone" : Build.MODEL;
        String s = m.toLowerCase().replaceAll("[^a-z0-9-]", "-");
        return s.isEmpty() ? "phone" : s;
    }
}
