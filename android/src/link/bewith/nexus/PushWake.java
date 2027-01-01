package link.bewith.nexus;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.VpnService;
import android.util.Log;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.json.JSONObject;

/**
 * 审批与询问的推送唤醒（R136）。推送通道是可替换的一层，现在用 UnifiedPush（开放标准，推送服务器可以自建，例如 ntfy），
 * 不依赖 Google Play 服务；以后接 FCM 只换这一层。
 *
 * 这里按 UnifiedPush 的 Android 广播协议自己实现连接方（不引入第三方库）：向分发器（例如 ntfy App）发 REGISTER /
 * UNREGISTER，分发器回 NEW_ENDPOINT / MESSAGE / UNREGISTERED / REGISTRATION_FAILED（见 {@link UnifiedPushReceiver}）。
 * 拿到推送地址后交给核心（nativePushSet），核心经 Nexus 端到端通道在本机是其审批设备的设备上登记“推送地址 + 随机唤醒句柄”。
 * 推送到达时只核对句柄；内容（审批单、问题）一律经 Nexus 通道取回，推送里没有业务信息。
 */
final class PushWake {
    static final String TAG = "NexusPush";
    static final String DIST_REGISTER = "org.unifiedpush.android.distributor.REGISTER";
    static final String DIST_UNREGISTER = "org.unifiedpush.android.distributor.UNREGISTER";
    static final String DIST_MESSAGE_ACK = "org.unifiedpush.android.distributor.MESSAGE_ACK";
    static final String NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT";
    static final String REGISTRATION_FAILED = "org.unifiedpush.android.connector.REGISTRATION_FAILED";
    static final String UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED";
    static final String MESSAGE = "org.unifiedpush.android.connector.MESSAGE";
    static final String FEATURE_BYTES = "org.unifiedpush.android.distributor.feature.BYTES_MESSAGE";
    static final String CHANNEL = "push_wake";

    private static final String PREFS = "push_wake";
    private static final String K_ENABLED = "enabled";
    private static final String K_TOKEN = "token";
    private static final String K_DISTRIBUTOR = "distributor";
    private static final String K_ENDPOINT = "endpoint";
    private static final String K_PENDING = "pending_sync";
    private static final String K_STATE = "state";

    private PushWake() {}

    static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static boolean enabled(Context context) {
        return prefs(context).getBoolean(K_ENABLED, false);
    }

    static String token(Context context) {
        return prefs(context).getString(K_TOKEN, "");
    }

    static String distributor(Context context) {
        return prefs(context).getString(K_DISTRIBUTOR, "");
    }

    static String endpoint(Context context) {
        return prefs(context).getString(K_ENDPOINT, "");
    }

    /** 给人看的推送通道状态（等待分发器、已登记、登记失败……）。 */
    static String state(Context context) {
        return prefs(context).getString(K_STATE, "");
    }

    static void setState(Context context, String text) {
        prefs(context).edit().putString(K_STATE, text).apply();
    }

    /** 装在这台手机上的 UnifiedPush 分发器（包名）。 */
    static List<String> distributors(Context context) {
        List<String> out = new ArrayList<>();
        PackageManager pm = context.getPackageManager();
        List<ResolveInfo> found = pm.queryBroadcastReceivers(new Intent(DIST_REGISTER), 0);
        for (ResolveInfo info : found) {
            if (info.activityInfo == null) continue;
            String pkg = info.activityInfo.packageName;
            if (!pkg.equals(context.getPackageName()) && !out.contains(pkg)) out.add(pkg);
        }
        return out;
    }

    static String label(Context context, String pkg) {
        try {
            PackageManager pm = context.getPackageManager();
            return pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString();
        } catch (PackageManager.NameNotFoundException e) {
            return pkg;
        }
    }

    private static PendingIntent identity(Context context) {
        // 分发器用它确认是哪个应用在登记（UnifiedPush AND_3）。
        Intent self = new Intent(context, UnifiedPushReceiver.class);
        return PendingIntent.getBroadcast(context, 0, self, PendingIntent.FLAG_IMMUTABLE);
    }

    /** 打开推送唤醒：向分发器登记，等它回 NEW_ENDPOINT。 */
    static void enable(Context context, String pkg) {
        String token = UUID.randomUUID().toString();
        prefs(context).edit()
            .putBoolean(K_ENABLED, true)
            .putString(K_TOKEN, token)
            .putString(K_DISTRIBUTOR, pkg)
            .putString(K_ENDPOINT, "")
            .putString(K_STATE, "正在向分发器 " + label(context, pkg) + " 申请推送地址")
            .apply();
        Intent register = new Intent(DIST_REGISTER)
            .setPackage(pkg)
            .putExtra("token", token)
            .putExtra("application", context.getPackageName())
            .putExtra("message", "Nexus 审批与询问唤醒")
            .putExtra("features", new String[] {FEATURE_BYTES})
            .putExtra("pi", identity(context));
        context.sendBroadcast(register);
    }

    /** 关闭推送唤醒：通知分发器注销；核心作废全部句柄并通知各设备删除登记（核心没在运行时下次启动再做）。 */
    static void disable(Context context) {
        String pkg = distributor(context);
        String token = token(context);
        if (!pkg.isEmpty() && !token.isEmpty()) {
            Intent unregister = new Intent(DIST_UNREGISTER)
                .setPackage(pkg)
                .putExtra("token", token)
                .putExtra("application", context.getPackageName())
                .putExtra("pi", identity(context));
            try {
                context.sendBroadcast(unregister);
            } catch (RuntimeException e) {
                Log.w(TAG, "通知分发器注销失败", e);
            }
        }
        prefs(context).edit()
            .putBoolean(K_ENABLED, false)
            .putString(K_TOKEN, "")
            .putString(K_DISTRIBUTOR, "")
            .putString(K_ENDPOINT, "")
            .putString(K_STATE, "已关闭")
            .putBoolean(K_PENDING, true)
            .apply();
        syncNow(context);
    }

    /** 分发器给了推送地址。 */
    static void onNewEndpoint(Context context, String token, String endpoint) {
        if (!enabled(context) || !token.equals(token(context)) || endpoint == null || endpoint.isEmpty()) {
            Log.w(TAG, "忽略不认识的 NEW_ENDPOINT");
            return;
        }
        prefs(context).edit()
            .putString(K_ENDPOINT, endpoint)
            .putString(K_STATE, "已拿到推送地址，正在向各设备登记")
            .putBoolean(K_PENDING, true)
            .apply();
        syncNow(context);
    }

    static void onRegistrationFailed(Context context, String token, String reason) {
        if (!token.equals(token(context))) return;
        prefs(context).edit()
            .putBoolean(K_ENABLED, false)
            .putString(K_TOKEN, "")
            .putString(K_ENDPOINT, "")
            .putString(K_STATE, "分发器拒绝登记" + (reason == null ? "" : "（" + reason + "）"))
            .putBoolean(K_PENDING, true)
            .apply();
        syncNow(context);
    }

    static void onUnregistered(Context context, String token) {
        if (!token.equals(token(context))) return;
        prefs(context).edit()
            .putBoolean(K_ENABLED, false)
            .putString(K_TOKEN, "")
            .putString(K_ENDPOINT, "")
            .putString(K_STATE, "分发器已注销推送")
            .putBoolean(K_PENDING, true)
            .apply();
        syncNow(context);
    }

    private static String dataDir(Context context) {
        try {
            return new NetworkProfiles(context.getFilesDir().toPath()).activeSelection().dataDir.toString();
        } catch (IOException e) {
            return null;
        }
    }

    /** 把推送设置交给核心。核心没在运行时留到下次（ApprovalNotifier 轮询时再试）。返回核心的回答（JSON）或 null。 */
    static String syncNow(Context context) {
        if (!prefs(context).getBoolean(K_PENDING, false) || !NexusVpnService.isVpnRunning()) return null;
        String dir = dataDir(context);
        if (dir == null) return null;
        String endpoint = enabled(context) ? endpoint(context) : "";
        if (enabled(context) && endpoint.isEmpty()) return null; // 还在等分发器
        String raw = NexusCore.nativePushSet(dir, endpoint);
        try {
            JSONObject v = new JSONObject(raw);
            if (v.optBoolean("ok")) {
                prefs(context).edit()
                    .putBoolean(K_PENDING, false)
                    .putString(K_STATE, enabled(context) ? "已登记" : "已关闭")
                    .apply();
            } else {
                setState(context, "登记失败：" + v.optString("error"));
            }
        } catch (Exception e) {
            Log.w(TAG, "推送登记结果解析失败", e);
        }
        return raw;
    }

    private static final java.util.concurrent.atomic.AtomicLong sPushEventSeq =
        new java.util.concurrent.atomic.AtomicLong(1L);

    /**
     * 推送到达。只认本机向分发器登记时用的 token；内容是核心发出的唤醒句柄，由核心核对。
     * 核心在运行：核对句柄，认得就写入 PushHub 并马上取一次待办。核心没在运行：用户上次开着 VPN 时把它拉起来（拉起后照常取待办发通知），
     * 系统不允许后台拉起时只显示一条不含任何内容的提示。
     */
    static void onMessage(Context context, String token, byte[] bytes, String id) {
        if (!enabled(context) || token == null || !token.equals(token(context))) {
            Log.w(TAG, "忽略不认识的推送");
            return;
        }
        String pkg = distributor(context);
        if (id != null && !pkg.isEmpty()) {
            Intent ack = new Intent(DIST_MESSAGE_ACK).setPackage(pkg).putExtra("token", token).putExtra("id", id);
            try {
                context.sendBroadcast(ack);
            } catch (RuntimeException e) {
                Log.w(TAG, "回执失败", e);
            }
        }
        String message = bytes == null ? "" : new String(bytes, StandardCharsets.UTF_8).trim();
        if (NexusVpnService.isVpnRunning()) {
            String dir = dataDir(context);
            if (dir == null) return;
            try {
                JSONObject v = new JSONObject(NexusCore.nativePushWake(dir, message));
                if (v.optBoolean("known")) {
                    String node = v.optString("node");
                    Log.i(TAG, "唤醒来自 " + node + "：马上取待办");
                    JSONObject event = new JSONObject()
                        .put("event_id", sPushEventSeq.getAndIncrement())
                        .put("kind", "peer_wake")
                        .put("peer_short_hex", node);
                    NexusCore.nativeOnPushEvent(event.toString());
                    ApprovalNotifier.pollSoon();
                    PolicyNotifier.pollSoon();
                } else {
                    Log.w(TAG, "不认识的唤醒句柄（旧句柄或伪造），已忽略");
                }
            } catch (Exception e) {
                Log.w(TAG, "核对唤醒句柄失败", e);
            }
            return;
        }
        if (NexusVpnService.vpnEnabledPref(context) == 1 && VpnService.prepare(context) == null) {
            Intent start = new Intent(context, NexusVpnService.class)
                .setAction(NexusVpnService.ACTION_BOOT)
                .putExtra(NexusVpnService.EXTRA_AUTO_TRIGGER, "push");
            try {
                context.startForegroundService(start);
                Log.i(TAG, "推送唤醒：拉起 VPN 核心取待办");
                return;
            } catch (RuntimeException e) {
                Log.w(TAG, "系统不允许后台拉起 VPN，改为提示", e);
            }
        }
        remind(context);
    }

    /** 不含任何内容的提示：点开 Nexus 连接后在收件箱查看。 */
    static void remind(Context context) {
        NotificationManager nm = context.getSystemService(NotificationManager.class);
        android.app.NotificationChannel ch = new android.app.NotificationChannel(
            CHANNEL, "推送唤醒", NotificationManager.IMPORTANCE_HIGH);
        ch.setDescription("有待处理的 agent 审批或问题时提醒（不含内容）");
        nm.createNotificationChannel(ch);
        Intent open = new Intent(context, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent pi = PendingIntent.getActivity(context, 136, open,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        Notification n = NotificationLook.apply(context, new Notification.Builder(context, CHANNEL), true)
            .setContentTitle("有待处理的审批或问题")
            .setContentText("打开后在收件箱查看；没人裁决时到期自动拒绝")
            .setContentIntent(pi)
            .setAutoCancel(true)
            .setCategory(Notification.CATEGORY_REMINDER)
            .build();
        nm.notify(CHANNEL, 136, n);
    }
}
