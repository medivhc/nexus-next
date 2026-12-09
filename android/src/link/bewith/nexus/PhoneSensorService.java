package link.bewith.nexus;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

/**
 * 手机传感器（R141）采集期间的前台服务：只负责在状态栏显示“正在为 agent 采集”的前台通知，
 * 并按采集的项声明前台服务类型（camera / microphone / location）。采集本身在 SensorCaptureActivity 里，
 * 采集结束就停止。没有后台持续采集。
 */
public final class PhoneSensorService extends Service {
    static final String CHANNEL = "sensors";
    static final String EXTRA_KIND = "kind";
    static final String EXTRA_AGENT = "agent";
    private static final int NOTIFICATION_ID = 0x5141;

    static void start(Context context, String kind, String agent) {
        Intent i = new Intent(context, PhoneSensorService.class).putExtra(EXTRA_KIND, kind).putExtra(EXTRA_AGENT, agent);
        context.startForegroundService(i);
    }

    static void stop(Context context) {
        context.stopService(new Intent(context, PhoneSensorService.class));
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String kind = intent == null ? "location" : intent.getStringExtra(EXTRA_KIND);
        String agent = intent == null ? "" : intent.getStringExtra(EXTRA_AGENT);
        NotificationManager nm = getSystemService(NotificationManager.class);
        NotificationChannel ch = new NotificationChannel(CHANNEL, "手机传感器采集中", NotificationManager.IMPORTANCE_LOW);
        ch.setDescription("agent 按次借用手机传感器时显示");
        nm.createNotificationChannel(ch);
        Notification n = new Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.ic_menu_camera)
            .setContentTitle("正在为 agent " + (agent == null ? "" : agent) + " " + PhoneSensors.verb(kind))
            .setContentText("这一次放行的采集，完成后自动结束；结果只交给它一次，手机不留副本")
            .setOngoing(true)
            .build();
        if (Build.VERSION.SDK_INT >= 30) {
            int type;
            if ("photo".equals(kind)) {
                type = ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA;
            } else if ("audio".equals(kind)) {
                type = ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE;
            } else {
                type = ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION;
            }
            try {
                startForeground(NOTIFICATION_ID, n, type);
            } catch (RuntimeException e) {
                // 系统不允许（例如权限刚被收回）：不采集。采集页会因权限检查失败而交回原因。
                stopSelf();
                return START_NOT_STICKY;
            }
        } else {
            startForeground(NOTIFICATION_ID, n);
        }
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
