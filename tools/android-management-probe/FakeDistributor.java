package link.bewith.nexus.e2e.distributor;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import java.nio.charset.StandardCharsets;

/**
 * AOSP 验收用的假 UnifiedPush 分发器（R136）：按 UnifiedPush 的 Android 广播协议回应 REGISTER / UNREGISTER，
 * 推送地址由测试用 CONFIG 广播给出（宿主机上的假推送中继）；测试收到推送后用 FORWARD 广播让它把内容按 MESSAGE 投给 Nexus。
 */
public class FakeDistributor extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent.getAction();
        SharedPreferences prefs = context.getSharedPreferences("fake", Context.MODE_PRIVATE);
        if ("link.bewith.nexus.e2e.CONFIG".equals(action)) {
            prefs.edit().putString("endpoint", intent.getStringExtra("endpoint")).commit();
        } else if ("org.unifiedpush.android.distributor.REGISTER".equals(action)) {
            String token = intent.getStringExtra("token");
            String app = intent.getStringExtra("application");
            prefs.edit().putString("token", token).putString("app", app).putInt("registers", prefs.getInt("registers", 0) + 1).commit();
            Intent reply = new Intent("org.unifiedpush.android.connector.NEW_ENDPOINT")
                .setPackage(app)
                .putExtra("token", token)
                .putExtra("endpoint", prefs.getString("endpoint", "http://127.0.0.1:9/none"));
            context.sendBroadcast(reply);
        } else if ("org.unifiedpush.android.distributor.UNREGISTER".equals(action)) {
            String app = prefs.getString("app", "");
            String token = intent.getStringExtra("token");
            prefs.edit().remove("token").putInt("unregisters", prefs.getInt("unregisters", 0) + 1).commit();
            if (!app.isEmpty()) {
                context.sendBroadcast(new Intent("org.unifiedpush.android.connector.UNREGISTERED").setPackage(app).putExtra("token", token));
            }
        } else if ("link.bewith.nexus.e2e.FORWARD".equals(action)) {
            String app = prefs.getString("app", "");
            String token = prefs.getString("token", "");
            String message = intent.getStringExtra("message");
            if (app.isEmpty() || token.isEmpty() || message == null) return;
            int n = prefs.getInt("forwarded", 0) + 1;
            prefs.edit().putInt("forwarded", n).commit();
            context.sendBroadcast(new Intent("org.unifiedpush.android.connector.MESSAGE")
                .setPackage(app)
                .putExtra("token", token)
                .putExtra("id", "m" + n)
                .putExtra("bytesMessage", message.getBytes(StandardCharsets.UTF_8)));
        } else if ("org.unifiedpush.android.distributor.MESSAGE_ACK".equals(action)) {
            prefs.edit().putString("acked", intent.getStringExtra("id")).commit();
        }
    }
}
