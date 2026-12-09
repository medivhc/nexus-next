package link.bewith.nexus;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.util.Log;
import java.nio.charset.StandardCharsets;

/**
 * UnifiedPush 连接方的广播接收器（R136）：分发器（例如 ntfy App）发来的 NEW_ENDPOINT、MESSAGE、UNREGISTERED、
 * REGISTRATION_FAILED。按协议必须导出；只认本机登记时给分发器的 token，推送内容只是唤醒句柄，由核心核对，
 * 所以伪造的广播最多让 App 多取一次待办。处理可能要联网（登记、核对），放到后台线程。
 */
public class UnifiedPushReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || intent.getAction() == null) return;
        final Context app = context.getApplicationContext();
        final String action = intent.getAction();
        final String token = intent.getStringExtra("token");
        if (token == null) return;
        final String endpoint = intent.getStringExtra("endpoint");
        final String reason = intent.getStringExtra("reason");
        final String id = intent.getStringExtra("id");
        byte[] bytes = intent.getByteArrayExtra("bytesMessage");
        if (bytes == null && intent.getStringExtra("message") != null) {
            bytes = intent.getStringExtra("message").getBytes(StandardCharsets.UTF_8);
        }
        final byte[] message = bytes;
        final PendingResult pending = goAsync();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    if (PushWake.NEW_ENDPOINT.equals(action)) {
                        PushWake.onNewEndpoint(app, token, endpoint);
                    } else if (PushWake.MESSAGE.equals(action)) {
                        PushWake.onMessage(app, token, message, id);
                    } else if (PushWake.UNREGISTERED.equals(action)) {
                        PushWake.onUnregistered(app, token);
                    } else if (PushWake.REGISTRATION_FAILED.equals(action)) {
                        PushWake.onRegistrationFailed(app, token, reason);
                    }
                } catch (RuntimeException e) {
                    Log.w(PushWake.TAG, "处理 UnifiedPush 广播失败：" + action, e);
                } finally {
                    pending.finish();
                }
            }
        }, "nexus-push").start();
    }
}
