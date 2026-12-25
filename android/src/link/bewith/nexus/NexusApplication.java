package link.bewith.nexus;

import android.app.ActivityManager;
import android.app.Application;
import android.content.Context;
import android.os.Build;
import android.os.Process;

/** 进程入口（R299 S18）：任何界面/VPN 前先幂等恢复未完成导入事务。
 *  只在主进程执行：:guest 等子进程不得触碰备份事务，更不得因引用
 *  NexusVpnService 静态初始化把核心库加载进访客进程。 */
public final class NexusApplication extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        if (isMainProcess(this)) {
            BackupAndroid.recover(this);
        }
    }

    static boolean isMainProcess(Context context) {
        String process = currentProcessName(context);
        // fail-closed：进程未知时不触碰备份事务/核心库；主路径在 MainActivity/VpnService 另有冗余恢复。
        return process != null && process.equals(context.getPackageName());
    }

    private static String currentProcessName(Context context) {
        if (Build.VERSION.SDK_INT >= 28) {
            return Application.getProcessName();
        }
        ActivityManager manager =
            (ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
        if (manager != null && manager.getRunningAppProcesses() != null) {
            for (ActivityManager.RunningAppProcessInfo info : manager.getRunningAppProcesses()) {
                if (info.pid == Process.myPid()) {
                    return info.processName;
                }
            }
        }
        return null;
    }
}
