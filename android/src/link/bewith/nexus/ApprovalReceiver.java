package link.bewith.nexus;

import android.app.Notification;
import android.app.NotificationManager;
import android.app.RemoteInput;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import org.json.JSONObject;

/** 审批通知上的按钮（M12.3）：在后台线程里把裁决交给核心，成功就撤掉通知，失败就在通知里写明原因。 */
public final class ApprovalReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        final Context app = context.getApplicationContext();
        final String key = intent.getStringExtra(ApprovalNotifier.EXTRA_KEY);
        final String node = intent.getStringExtra(ApprovalNotifier.EXTRA_NODE);
        final String id = intent.getStringExtra(ApprovalNotifier.EXTRA_ID);
        final String kind = intent.getStringExtra(ApprovalNotifier.EXTRA_KIND);
        if (key == null || node == null || id == null || kind == null) {
            return;
        }
        String typed = "";
        Bundle input = RemoteInput.getResultsFromIntent(intent);
        if (input != null && input.getCharSequence(ApprovalNotifier.REMOTE_NOTE) != null) {
            typed = input.getCharSequence(ApprovalNotifier.REMOTE_NOTE).toString();
        }
        final String note = typed;
        final PendingResult pending = goAsync();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    decide(app, key, node, id, kind, note);
                } finally {
                    pending.finish();
                }
            }
        }, "nexus-approval-decide").start();
    }

    private static void decide(Context app, String key, String node, String id, String kind, String note) {
        NotificationManager nm = app.getSystemService(NotificationManager.class);
        String raw = NexusCore.nativeApprovalDecide(app.getFilesDir().getAbsolutePath(), node, id, kind, ApprovalNotifier.TTL_MS, note);
        String error;
        try {
            JSONObject v = new JSONObject(raw);
            if (v.optBoolean("ok")) {
                Log.i(ApprovalNotifier.TAG, key + " → " + v.optString("outcome"));
                nm.cancel(key, 0);
                return;
            }
            error = v.optString("error", raw);
        } catch (Exception e) {
            error = raw;
        }
        Log.w(ApprovalNotifier.TAG, key + " 裁决失败：" + error);
        ApprovalNotifier.ensureChannel(app);
        Notification n = new Notification.Builder(app, ApprovalNotifier.CHANNEL)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("没能裁决审批单")
            .setContentText(error)
            .setStyle(new Notification.BigTextStyle().bigText(error))
            .setAutoCancel(true)
            .build();
        nm.notify(key, 0, n);
    }
}
