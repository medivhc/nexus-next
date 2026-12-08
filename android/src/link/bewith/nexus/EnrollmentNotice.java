package link.bewith.nexus;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.HandlerThread;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Reports only that the authenticated signer has a pending inbox, never a decision. */
final class EnrollmentNotice {
    private static final String CHANNEL = "enrollment-inbox";
    private static final String TAG = "nexus-enrollment-inbox";
    private static final int ID = 1;
    private static final long POLL_MS = 60_000L;
    private static EnrollmentNotice current;

    private final Context context;
    private final String directory;
    private final String signer;
    private final long session;
    private final long expiresAt;
    private final NotificationManager manager;
    private final HandlerThread thread = new HandlerThread("nexus-enrollment-inbox");
    private final Runnable task = new Runnable() {
        @Override public void run() { poll(); }
    };
    private Handler handler;
    private int failures;
    private Set<String> previous = new HashSet<>();
    private Map<String, Long> verified = new HashMap<>();
    private long observedAt;

    private EnrollmentNotice(Context context, String directory, String signer, long session, long expiresAt) {
        this.context = context.getApplicationContext();
        this.directory = directory;
        this.signer = signer;
        this.session = session;
        this.expiresAt = expiresAt;
        this.manager = context.getSystemService(NotificationManager.class);
    }

    private static boolean sameSession(long session) {
        return session != 0 && NexusVpnService.getVpnState() == NexusVpnService.STATE_CONNECTED
            && session == NexusVpnService.getConnectedAtMs();
    }

    private boolean usable() {
        return sameSession(session) && System.currentTimeMillis() < expiresAt
            && manager != null && manager.areNotificationsEnabled()
            && manager.getNotificationChannel(CHANNEL) != null
            && manager.getNotificationChannel(CHANNEL).getImportance() != NotificationManager.IMPORTANCE_NONE;
    }

    private static JSONObject read(String directory, String signer) throws JSONException {
        JSONObject request = new JSONObject().put("operation", "enrollment_approver_inbox").put("signer", signer);
        String output = NexusCore.nativeManagement(directory, request.toString());
        return new JSONObject(output == null ? "{}" : output);
    }

    static JSONObject enable(Context context, String directory, String signer) throws JSONException {
        long session = NexusVpnService.getConnectedAtMs();
        if (!signer.matches("node:[a-f0-9]{64}") || !sameSession(session)) {
            return error("请连接当前网络并先查看委托收件箱");
        }
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager == null || !manager.areNotificationsEnabled()) {
            return error("请先在系统设置中打开 Nexus 通知");
        }
        JSONObject reply = read(directory, signer);
        if (!reply.optBoolean("ok")) return error("签发设备未确认有效的入网审批授权");
        JSONObject inbox = reply.getJSONObject("data");
        long expires = inbox.optLong("grant_expires_at", 0);
        synchronized (EnrollmentNotice.class) {
            // Network changes while the authenticated query is in flight must not arm a new watcher.
            if (!sameSession(session) || expires <= System.currentTimeMillis()) {
                return error("网络已切换或审批授权已过期");
            }
            NotificationChannel channel = new NotificationChannel(CHANNEL, "入网提醒", NotificationManager.IMPORTANCE_HIGH);
            channel.setDescription("仅提示有待审申请，打开应用后核对");
            channel.setLockscreenVisibility(Notification.VISIBILITY_SECRET);
            manager.createNotificationChannel(channel);
            EnrollmentNotice next = new EnrollmentNotice(context, directory, signer, session, expires);
            if (!next.usable()) return error("请先在系统设置中打开入网提醒");
            stop();
            current = next;
            next.thread.start();
            next.handler = new Handler(next.thread.getLooper());
            next.accept(inbox);
            next.schedule();
            return status();
        }
    }

    static synchronized JSONObject status() throws JSONException {
        if (current != null && !current.usable()) stop();
        return new JSONObject().put("ok", true).put("data", new JSONObject().put("enabled", current != null));
    }

    /** Reuse a successful, authenticated inbox read; never issue a second query from the home screen. */
    static synchronized int pendingCount(String directory) {
        EnrollmentNotice watch = current;
        if (watch == null || !watch.directory.equals(directory) || !watch.usable()) return 0;
        long now = System.currentTimeMillis();
        if (watch.observedAt <= 0 || now < watch.observedAt || now - watch.observedAt > POLL_MS + 5_000L) return 0;
        int count = 0;
        for (Long deadline : watch.verified.values()) {
            if (deadline > now) count++;
        }
        return count;
    }

    static synchronized void stop() {
        EnrollmentNotice old = current;
        current = null;
        if (old != null) {
            old.manager.cancel(TAG, ID);
            old.handler.removeCallbacksAndMessages(null);
            old.thread.quitSafely();
        }
    }

    private static JSONObject error(String message) throws JSONException {
        return new JSONObject().put("ok", false).put("error",
            new JSONObject().put("code", "enrollment_notice").put("message", message));
    }

    private void schedule() {
        handler.postDelayed(task, Math.max(0L, Math.min(POLL_MS, expiresAt - System.currentTimeMillis())));
    }

    private void poll() {
        synchronized (EnrollmentNotice.class) {
            if (current != this) return;
            if (!usable()) { stop(); return; }
        }
        JSONObject reply = null;
        try {
            reply = read(directory, signer);
        } catch (JSONException | RuntimeException ignored) {
            // Fail closed without printing native replies or identifiers.
        }
        synchronized (EnrollmentNotice.class) {
            if (current != this) return;
            if (!usable()) { stop(); return; }
            JSONObject data = reply == null ? null : reply.optJSONObject("data");
            if (reply == null || !reply.optBoolean("ok") || data == null) {
                verified.clear();
                observedAt = 0;
                manager.cancel(TAG, ID);
                JSONObject error = reply == null ? null : reply.optJSONObject("error");
                String code = error == null ? "" : error.optString("code");
                if ("denied".equals(code) || "not_found".equals(code) || "invalid_state".equals(code)
                        || ++failures >= 3) { stop(); return; }
            } else if (data.optLong("grant_expires_at", 0) != expiresAt) {
                stop(); // A new delegation is not authorization to extend this session's watch.
                return;
            } else {
                failures = 0;
                accept(data);
            }
            schedule();
        }
    }

    // Caller holds the same lock as stop(), so an old result cannot resurrect a notification.
    private void accept(JSONObject inbox) {
        Set<String> pending = new HashSet<>();
        Map<String, Long> deadlines = new HashMap<>();
        JSONArray rows = inbox.optJSONArray("pending");
        final long now = System.currentTimeMillis();
        long latest = now;
        boolean foundNew = false;
        if (rows != null) {
            for (int i = 0; i < rows.length(); i++) {
                JSONObject row = rows.optJSONObject(i);
                if (row == null) continue;
                long deadline = Math.min(expiresAt, row.optLong("expires_at", 0));
                String id = row.optString("request_id", "");
                if (deadline <= now || !id.matches("[a-f0-9]{32}")) continue;
                pending.add(id);
                Long existing = deadlines.get(id);
                deadlines.put(id, existing == null ? deadline : Math.min(existing, deadline));
                latest = Math.max(latest, deadline);
                foundNew |= !previous.contains(id);
            }
        }
        previous = pending;
        verified = deadlines;
        observedAt = now;
        if (pending.isEmpty()) {
            manager.cancel(TAG, ID);
        } else if (foundNew) {
            Intent intent = new Intent(context, ManagementActivity.class)
                .setAction("link.bewith.nexus.OPEN_ENROLLMENT_INBOX")
                .setFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP)
                .putExtra(ManagementActivity.EXTRA_SECTION, "enrollment");
            PendingIntent open = PendingIntent.getActivity(context, ID, intent, PendingIntent.FLAG_IMMUTABLE);
            Notification notification = new Notification.Builder(context, CHANNEL)
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setContentTitle("有待审入网申请")
                .setContentText("解锁后打开 Nexus 核对。")
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setAutoCancel(true)
                .setContentIntent(open)
                .setTimeoutAfter(latest - now)
                .build();
            manager.notify(TAG, ID, notification);
        }
    }
}
