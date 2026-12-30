package link.bewith.nexus;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.RemoteInput;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import java.util.HashSet;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * 随需审批的通知（M12.3）：VPN 运行时每 3 秒问一次核心，每张待审批单一条通知，
 * 上面有“放行一次”“放行 10 分钟”“拒绝”（可在通知里写说明）。单子有了结局后通知自动撤掉。
 * 通知的文字由核心给出（nativeApprovalList），这里只负责显示。
 * agent 提给本人的问题（R139）也走这个通道：通知上没有按钮。点通知正文（审批单和问题都一样）进收件箱（R140）。
 * 手机传感器（R141）：审批单只有“放行一次并采集”（打开采集页）和“拒绝”；每次轮询也向核心报到能采集的项，
 * 取走已放行的采集任务并打开采集页。
 */
final class ApprovalNotifier {
    static final String CHANNEL = "approvals";
    static final String TAG = "NexusApproval";
    static final String EXTRA_NODE = "node";
    static final String EXTRA_PROFILE = "profile";
    static final String EXTRA_ID = "id";
    static final String EXTRA_KEY = "key";
    static final String EXTRA_KIND = "kind";
    static final String REMOTE_NOTE = "note";
    static final long TTL_MS = 10 * 60 * 1000L;
    private static final long POLL_MS = 3000;

    private final Context context;
    private final String dataDir;
    private final String profileId;
    private final NotificationManager nm;
    private HandlerThread thread;
    private Handler handler;
    /** 正在运行的实例：推送唤醒（R136/R409）或前台刷新到达时马上取一次待办。 */
    private static volatile ApprovalNotifier sActive;
    private final EventDrivenNotifierGate gate = new EventDrivenNotifierGate(POLL_MS, POLL_MS);
    /** 现在通知栏里的单子（key）。只在工作线程里读写。 */
    private final Set<String> shown = new HashSet<>();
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
    private final Runnable followUp1Task = new Runnable() {
        @Override
        public void run() {
            pollSensors();
        }
    };
    private final Runnable followUp2Task = new Runnable() {
        @Override
        public void run() {
            pollSensors();
        }
    };
    private final Runnable followUp3Task = new Runnable() {
        @Override
        public void run() {
            pollSensors();
        }
    };

    ApprovalNotifier(Context context, NetworkProfiles.Selection profile) {
        this.context = context.getApplicationContext();
        this.dataDir = profile.dataDir.toString();
        this.profileId = profile.profile.id;
        this.nm = context.getSystemService(NotificationManager.class);
    }

    static void ensureChannel(Context context) {
        NotificationManager nm = context.getSystemService(NotificationManager.class);
        NotificationChannel ch = new NotificationChannel(CHANNEL, "待审批", NotificationManager.IMPORTANCE_HIGH);
        ch.setDescription("agent 请求的操作等你放行或拒绝");
        nm.createNotificationChannel(ch);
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
        ensureChannel(context);
        thread = new HandlerThread("nexus-approvals");
        thread.start();
        handler = new Handler(thread.getLooper());
        sActive = this;
        // 连接建立后仅主动拉取一次；事件驱动模式下（idle_poll_timers_enabled=false）不再挂 3 秒后台定时器。
        handler.post(periodicTask);
    }

    synchronized void stop() {
        if (thread == null) {
            return;
        }
        final Handler h = handler;
        handler = null;
        if (sActive == this) {
            sActive = null;
        }
        gate.reset();
        h.removeCallbacksAndMessages(null);
        h.post(new Runnable() {
            @Override
            public void run() {
                for (String key : shown) {
                    nm.cancel(key, 0);
                }
                shown.clear();
            }
        });
        thread.quitSafely();
        thread = null;
    }

    /** 仅当主界面处于前台可见时，按节流窗口触发一次刷新；退到后台或息屏后不触发。 */
    static void onForegroundTick(long nowElapsedMs) {
        ApprovalNotifier active = sActive;
        if (active != null && active.gate.allowForegroundWake(nowElapsedMs)) {
            pollSoon();
        }
    }

    /** R136 / R409：推送唤醒或界面动作到达时合并触发一次待办拉取。 */
    static void pollSoon() {
        pollSoon(false);
    }

    /** R141 / R409：显式批准或传感器操作后，追加有限次（1s/3s/7s）传感器任务跟进，绝不恢复空闲轮询。 */
    static void pollSoonWithSensorFollowup() {
        pollSoon(true);
    }

    private static void pollSoon(boolean withSensorFollowup) {
        ApprovalNotifier active = sActive;
        if (active == null) return;
        synchronized (active) {
            final Handler h = active.handler;
            if (h == null) return;
            h.removeCallbacks(active.wakeTask);
            h.post(active.wakeTask);
            if (withSensorFollowup) {
                h.removeCallbacks(active.followUp1Task);
                h.removeCallbacks(active.followUp2Task);
                h.removeCallbacks(active.followUp3Task);
                h.postDelayed(active.followUp1Task, 1000L);
                h.postDelayed(active.followUp2Task, 3000L);
                h.postDelayed(active.followUp3Task, 7000L);
            }
        }
    }

    private void poll() {
        // R409：先排空 PushHub 待消费事件队列。
        NexusCore.nativeDrainPushEvents();
        // R136：推送设置有待交给核心的改动（打开、关闭、新推送地址）时补上。
        PushWake.syncNow(context);
        pollSensors();
        String raw = NexusCore.nativeApprovalList(dataDir);
        try {
            JSONObject v = new JSONObject(raw);
            if (!v.optBoolean("ok")) {
                return; // 核心还没起来或暂时连不上：下次再试，已有的通知不动。
            }
            JSONArray list = v.getJSONArray("approvals");
            Set<String> now = new HashSet<>();
            for (int i = 0; i < list.length(); i++) {
                JSONObject a = list.getJSONObject(i);
                String key = a.getString("key");
                now.add(key);
                if (!shown.contains(key)) {
                    nm.notify(key, 0, build(a));
                    shown.add(key);
                }
            }
            for (String key : new HashSet<>(shown)) {
                if (!now.contains(key)) {
                    nm.cancel(key, 0);
                    shown.remove(key);
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "审批单解析失败：" + raw, e);
        }
    }

    /** R141：报到（让核心知道 App 在、能采集哪些项），取走已放行的任务并打开采集页。 */
    private void pollSensors() {
        String raw = NexusCore.nativeSensorHostPoll(dataDir, PhoneSensors.available(context));
        try {
            JSONArray jobs = new JSONObject(raw).optJSONArray("jobs");
            if (jobs == null) return;
            for (int i = 0; i < jobs.length(); i++) {
                JSONObject job = jobs.getJSONObject(i);
                Intent open = new Intent(context, SensorCaptureActivity.class)
                    .putExtra(SensorCaptureActivity.EXTRA_PROFILE, profileId)
                    .putExtra(SensorCaptureActivity.EXTRA_JOB, job.toString())
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
                try {
                    context.startActivity(open);
                } catch (RuntimeException e) {
                    Log.w(TAG, "打不开采集页", e);
                    NexusCore.nativeSensorHostFulfil(dataDir, job.optString("id"),
                        new JSONObject().put("error", "手机上打不开采集页").toString());
                }
            }
        } catch (Exception e) {
            Log.w(TAG, "采集任务解析失败：" + raw, e);
        }
    }

    private Notification build(JSONObject a) throws org.json.JSONException {
        String key = a.getString("key");
        String node = a.getString("node");
        String id = a.getString("id");
        String text = a.getString("text");
        Notification.Builder b = NotificationLook.apply(context, new Notification.Builder(context, CHANNEL), true)
            .setContentTitle(a.getString("title"))
            .setContentText(text.split("\n", 2)[0])
            .setStyle(new Notification.BigTextStyle().bigText(text))
            .setCategory(Notification.CATEGORY_REMINDER)
            .setAutoCancel(false)
            .setOngoing(true)
            // 显示截止时刻。不用倒计时（chronometer）：它让界面一直在刷新，uiautomator 等不到空闲，也更耗电。
            .setWhen(a.optLong("deadline_ms"))
            .setShowWhen(true);
        long left = a.optLong("deadline_ms") - System.currentTimeMillis();
        if (left > 0) {
            b.setTimeoutAfter(left + 5000);
        }
        // R140：点通知正文进收件箱（审批单与问题都在那里，也能看 agent 的会话和最近的裁决）。
        Intent open = new Intent(context, ManagementActivity.class)
            .putExtra(ManagementActivity.EXTRA_SECTION, "inbox")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        b.setContentIntent(PendingIntent.getActivity(context, key.hashCode(), open,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE));
        if (a.optBoolean("question")) {
            // R139：agent 提给本人的问题。通知只提示有问题待答，点开到收件箱回答，没有回答按钮。
            return b.build();
        }
        if (a.has("sensor")) {
            // R141：手机传感器每次只能单次放行（不能限时放行或记住），放行后在采集页完成这一次采集。
            Intent capture = new Intent(context, SensorCaptureActivity.class)
                .setAction("link.bewith.nexus.SENSOR." + profileId + "." + key)
                .putExtra(SensorCaptureActivity.EXTRA_PROFILE, profileId)
                .putExtra(SensorCaptureActivity.EXTRA_NODE, node)
                .putExtra(SensorCaptureActivity.EXTRA_ID, id)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
            PendingIntent once = PendingIntent.getActivity(context, (key + "/sensor").hashCode(), capture,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            b.addAction(new Notification.Action.Builder(null, "放行一次并采集", once).build());
            RemoteInput sensorNote = new RemoteInput.Builder(REMOTE_NOTE).setLabel("拒绝说明（可不填）").build();
            b.addAction(new Notification.Action.Builder(null, "拒绝", action(key, node, id, "deny", true))
                .addRemoteInput(sensorNote)
                .setAllowGeneratedReplies(false)
                .build());
            return b.build();
        }
        if (a.optBoolean("signed")) {
            // R137、R138：需本人签名的审批单。按钮打开签名审批页，经强生物识别用硬件密钥签名；不提供直接裁决。
            long maxTtl = a.optLong("max_ttl_ms");
            b.setContentIntent(signed(key, node, id, "once", 0));
            b.addAction(new Notification.Action.Builder(null, "本人确认放行", signed(key, node, id, "once", 0)).build());
            if (maxTtl >= TTL_MS) {
                b.addAction(new Notification.Action.Builder(null, "本人确认放行 10 分钟", signed(key, node, id, "ttl", TTL_MS)).build());
            }
            b.addAction(new Notification.Action.Builder(null, "本人确认拒绝", signed(key, node, id, "deny", 0)).build());
            return b.build();
        }
        b.addAction(new Notification.Action.Builder(null, "放行一次", action(key, node, id, "once", false)).build());
        b.addAction(new Notification.Action.Builder(null, "放行 10 分钟", action(key, node, id, "ttl", false)).build());
        RemoteInput note = new RemoteInput.Builder(REMOTE_NOTE).setLabel("拒绝说明（可不填）").build();
        b.addAction(new Notification.Action.Builder(null, "拒绝", action(key, node, id, "deny", true))
            .addRemoteInput(note)
            .setAllowGeneratedReplies(false)
            .build());
        return b.build();
    }

    private PendingIntent signed(String key, String node, String id, String kind, long ttlMs) {
        Intent i = new Intent(context, SignedApprovalActivity.class)
            .setAction("link.bewith.nexus.SIGNED." + kind + "." + profileId)
            .putExtra(SignedApprovalActivity.EXTRA_PROFILE, profileId)
            .putExtra(SignedApprovalActivity.EXTRA_KEY, key)
            .putExtra(SignedApprovalActivity.EXTRA_NODE, node)
            .putExtra(SignedApprovalActivity.EXTRA_ID, id)
            .putExtra(SignedApprovalActivity.EXTRA_KIND, kind)
            .putExtra(SignedApprovalActivity.EXTRA_TTL, ttlMs)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        return PendingIntent.getActivity(context, (key + "/signed/" + kind).hashCode(), i,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
    }

    private PendingIntent action(String key, String node, String id, String kind, boolean mutable) {
        Intent i = new Intent(context, ApprovalReceiver.class)
            .setAction("link.bewith.nexus.APPROVAL." + kind + "." + profileId)
            .putExtra(EXTRA_PROFILE, profileId)
            .putExtra(EXTRA_KEY, key)
            .putExtra(EXTRA_NODE, node)
            .putExtra(EXTRA_ID, id)
            .putExtra(EXTRA_KIND, kind);
        // 带输入框的按钮要可变（系统要把输入填进去）；其他按钮不可变。
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (android.os.Build.VERSION.SDK_INT >= 31) {
            flags |= mutable ? PendingIntent.FLAG_MUTABLE : PendingIntent.FLAG_IMMUTABLE;
        } else if (!mutable) {
            flags |= PendingIntent.FLAG_IMMUTABLE;
        }
        return PendingIntent.getBroadcast(context, (key + "/" + kind).hashCode(), i, flags);
    }
}
