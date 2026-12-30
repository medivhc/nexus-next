package link.bewith.nexus;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;
import android.util.Log;
import java.io.File;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * 远程策略到达的轻提示（R153）：VPN 运行时每 5 秒问一次核心（nativePolicyNotice）。
 * 发什么、撤什么、文案和横幅都由核心决定，这里只负责显示；提示记忆原样存着，下次带回。
 * 首页的“策略到达提醒”开关写在数据目录的 {@link #OFF_FILE}：存在即关闭。
 */
final class PolicyNotifier {
    static final String CHANNEL = "policy";
    static final String OFF_FILE = "policy_notice_off";
    private static final String TAG = "NexusPolicy";
    private static final long POLL_MS = 5000;
    /** 最近一次的横幅：首页与应用分流页读它，不另问核心。 */
    static volatile String banner = "";
    private static volatile PendingView pendingView;
    private static volatile PolicyNotifier sActive;
    private final EventDrivenNotifierGate gate = new EventDrivenNotifierGate(POLL_MS, POLL_MS);
    private volatile boolean watching;
    private long vpnSession;

    private static final class PendingView {
        final String directory;
        final long session;
        final long observedAt;

        PendingView(String directory, long session) {
            this.directory = directory;
            this.session = session;
            this.observedAt = SystemClock.elapsedRealtime();
        }
    }

    static boolean pendingFor(String directory) {
        PendingView pending = pendingView;
        if (pending == null || !pending.directory.equals(directory)
                || pending.session == 0 || pending.session != NexusVpnService.getConnectedAtMs()
                || NexusVpnService.getVpnState() != NexusVpnService.STATE_CONNECTED) {
            return false;
        }
        PolicyNotifier active = sActive;
        long now = SystemClock.elapsedRealtime();
        return active != null
            ? active.gate.isPendingFresh(pending.observedAt, now)
            : (now - pending.observedAt <= 2 * POLL_MS);
    }

    private final Context context;
    private final String dataDir;
    private final NotificationManager nm;
    private HandlerThread thread;
    private Handler handler;
    private String memory = "";
    private final Runnable periodicTask = new Runnable() {
        @Override
        public void run() {
            poll();
            long nextMs = gate.nextPeriodicDelayMs();
            Handler h = handler;
            if (nextMs > 0L && h != null) {
                h.postDelayed(this, nextMs);
            }
        }
    };
    private final Runnable wakeTask = new Runnable() {
        @Override
        public void run() {
            poll();
        }
    };

    PolicyNotifier(Context context, NetworkProfiles.Selection profile) {
        this.context = context.getApplicationContext();
        this.dataDir = profile.dataDir.toString();
        this.nm = context.getSystemService(NotificationManager.class);
    }

    static boolean enabled(File directory) {
        return !new File(directory, OFF_FILE).exists();
    }

    static void setEnabled(File directory, boolean on) {
        File f = new File(directory, OFF_FILE);
        if (on) {
            f.delete();
        } else {
            NexusVpnService.writeSmallFile(f, "off");
        }
    }

    synchronized void setIdlePollTimersEnabled(boolean enabled) {
        gate.setIdlePollTimersEnabled(enabled);
        Handler h = handler;
        if (h == null) {
            return;
        }
        h.removeCallbacks(periodicTask);
        long nextMs = gate.nextPeriodicDelayMs();
        if (nextMs > 0L) {
            h.postDelayed(periodicTask, nextMs);
        }
    }

    synchronized void start() {
        if (thread != null) {
            return;
        }
        NotificationChannel ch = new NotificationChannel(CHANNEL, "联网策略", NotificationManager.IMPORTANCE_DEFAULT);
        ch.setDescription("管理设备下发的联网策略已生效，或需要你确认重建 VPN");
        nm.createNotificationChannel(ch);
        thread = new HandlerThread("nexus-policy");
        thread.start();
        handler = new Handler(thread.getLooper());
        watching = true;
        sActive = this;
        // 连接建立后主动检查一次；事件驱动模式下（idle_poll_timers_enabled=false）不再挂 5 秒后台轮询定时器。
        handler.post(periodicTask);
    }

    synchronized void stop() {
        if (thread == null) {
            return;
        }
        watching = false;
        if (sActive == this) {
            sActive = null;
        }
        gate.reset();
        clearOwnPending();
        Handler h = handler;
        handler = null;
        h.removeCallbacksAndMessages(null);
        thread.quitSafely();
        thread = null;
        // 待确认的通知随 VPN 一起撤掉：VPN 停了也就没法在本机执行确认。
        nm.cancel("policy-confirm", 0);
        banner = "";
    }

    static void pollSoon() {
        pollSoon(0L);
    }

    static void pollSoon(long delayMs) {
        PolicyNotifier active = sActive;
        if (active == null) return;
        synchronized (active) {
            Handler h = active.handler;
            if (h == null) return;
            h.removeCallbacks(active.wakeTask);
            if (delayMs > 0L) {
                h.postDelayed(active.wakeTask, delayMs);
            } else {
                h.post(active.wakeTask);
            }
        }
    }

    static void onForegroundTick(long nowElapsedMs) {
        PolicyNotifier active = sActive;
        if (active != null && active.gate.allowForegroundWake(nowElapsedMs)) {
            pollSoon();
        }
    }

    private void clearOwnPending() {
        PendingView current = pendingView;
        if (current != null && current.session == vpnSession && current.directory.equals(dataDir)) pendingView = null;
    }

    private void poll() {
        long session = NexusVpnService.getConnectedAtMs();
        String raw = NexusCore.nativePolicyNotice(dataDir, memory, enabled(new File(dataDir)));
        try {
            JSONObject v = new JSONObject(raw);
            if (!v.optBoolean("ok")) {
                clearOwnPending();
                return; // 核心暂时不可用：下次再试，通知不动。
            }
            JSONObject plan = v.getJSONObject("plan");
            banner = plan.optString("banner", "");
            JSONObject next = plan.getJSONObject("memory");
            synchronized (this) {
                if (watching && session != 0 && session == NexusVpnService.getConnectedAtMs()) {
                    vpnSession = session;
                    if (!next.isNull("pending") && !next.optString("pending", "").isEmpty()) {
                        pendingView = new PendingView(dataDir, session);
                    } else {
                        clearOwnPending();
                    }
                }
            }
            memory = next.toString();
            JSONArray cancel = plan.getJSONArray("cancel");
            for (int i = 0; i < cancel.length(); i++) {
                nm.cancel(cancel.getString(i), 0);
            }
            JSONArray notify = plan.getJSONArray("notify");
            for (int i = 0; i < notify.length(); i++) {
                JSONObject n = notify.getJSONObject(i);
                nm.notify(n.getString("key"), 0, build(n));
            }
        } catch (Exception e) {
            clearOwnPending();
            Log.w(TAG, "策略提示解析失败：" + raw, e);
        }
    }

    private Notification build(JSONObject n) throws org.json.JSONException {
        boolean confirm = "confirm".equals(n.getString("open"));
        Intent open = confirm
            ? new Intent(context, ManagementActivity.class).putExtra(ManagementActivity.EXTRA_SECTION, "confirm")
            : new Intent(context, MainActivity.class);
        open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent tap = PendingIntent.getActivity(context, confirm ? 1 : 2, open,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        String text = n.getString("text");
        return NotificationLook.apply(context, new Notification.Builder(context, CHANNEL), false)
            .setContentTitle(n.getString("title"))
            .setContentText(text)
            .setStyle(new Notification.BigTextStyle().bigText(text))
            .setContentIntent(tap)
            .setOngoing(n.optBoolean("ongoing"))
            .setAutoCancel(!n.optBoolean("ongoing"))
            .build();
    }
}
