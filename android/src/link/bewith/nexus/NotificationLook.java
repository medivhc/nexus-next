package link.bewith.nexus;

import android.app.Notification;
import android.content.Context;

/**
 * 所有 Nexus 通知共用的外观（R176）：自己的单色小图标代替系统默认图标，统一强调色。
 * 外壳不用 Gradle，没有生成的 R 类，按名字取资源；取不到时退回系统图标，通知照常发出。
 */
final class NotificationLook {
    static final int ACCENT = 0xFF0071E3;
    static final int WARN = 0xFFD97706;

    private NotificationLook() {}

    static int icon(Context context, boolean warn) {
        int id = context.getResources().getIdentifier(warn ? "ic_stat_nexus_warn" : "ic_stat_nexus", "drawable",
            context.getPackageName());
        if (id != 0) {
            return id;
        }
        return warn ? android.R.drawable.stat_sys_warning : android.R.drawable.stat_notify_sync_noanim;
    }

    /** 图标与强调色：`warn` 为真时用琥珀色的“需要注意”图标。 */
    static Notification.Builder apply(Context context, Notification.Builder b, boolean warn) {
        return b.setSmallIcon(icon(context, warn)).setColor(warn ? WARN : ACCENT);
    }
}
