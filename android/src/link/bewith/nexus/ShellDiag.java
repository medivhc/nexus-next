package link.bewith.nexus;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.util.Log;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * 外壳的连接诊断日志（R174）：VPN 服务的生命周期、网络变化、系统杀进程的原因等，一行一个 JSON，
 * 写到应用私有目录 files/diag-shell.jsonl（超过 512 KB 轮换出一份 .1）。同时写一行到 logcat（标签 NexusDiag）。
 * 只记事件种类和原因，不记流量内容、密钥、加入码。
 */
final class ShellDiag {
    static final String FILE = "diag-shell.jsonl";
    static final String LOG_TAG = "NexusDiag";
    private static final long MAX_BYTES = 512 * 1024;
    private static final String PREFS = "nexus_diag";
    private static final String K_LAST_EXIT = "last_exit_ts";

    private ShellDiag() {}

    static File file(Context context) {
        return new File(context.getFilesDir(), FILE);
    }

    static File rotated(Context context) {
        return new File(context.getFilesDir(), "diag-shell.1.jsonl");
    }

    static void event(Context context, String kind, Object... keyValues) {
        JSONObject o = new JSONObject();
        try {
            o.put("t", System.currentTimeMillis());
            o.put("src", "shell");
            o.put("kind", kind);
            for (int i = 0; i + 1 < keyValues.length; i += 2) {
                Object v = keyValues[i + 1];
                o.put(String.valueOf(keyValues[i]), v == null ? JSONObject.NULL : v);
            }
        } catch (JSONException e) {
            return;
        }
        String line = o.toString();
        Log.i(LOG_TAG, line);
        write(context.getApplicationContext(), line);
    }

    private static synchronized void write(Context context, String line) {
        File f = file(context);
        try {
            if (f.length() > MAX_BYTES) {
                File old = rotated(context);
                //noinspection ResultOfMethodCallIgnored
                old.delete();
                //noinspection ResultOfMethodCallIgnored
                f.renameTo(old);
            }
            FileOutputStream out = new FileOutputStream(f, true);
            try {
                out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
            } finally {
                out.close();
            }
        } catch (IOException e) {
            Log.w(LOG_TAG, "写诊断日志失败", e);
        }
    }

    /**
     * 记下上次以来系统给出的进程退出原因（Android 11+）：被系统杀（低内存、厂商省电）、崩溃、ANR、用户划掉……
     * 已经记过的按时间戳跳过。
     */
    static void recordExitReasons(Context context) {
        if (Build.VERSION.SDK_INT < 30) {
            return;
        }
        try {
            ActivityManager am = context.getSystemService(ActivityManager.class);
            List<ApplicationExitInfo> list = am.getHistoricalProcessExitReasons(null, 0, 10);
            SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            long last = prefs.getLong(K_LAST_EXIT, 0);
            long newest = last;
            for (int i = list.size() - 1; i >= 0; i--) {
                ApplicationExitInfo info = list.get(i);
                if (info.getTimestamp() <= last) {
                    continue;
                }
                newest = Math.max(newest, info.getTimestamp());
                event(context, "process.exit",
                    "at", info.getTimestamp(),
                    "process", info.getProcessName(),
                    "reason", exitReason(info.getReason()),
                    "importance", info.getImportance(),
                    "status", info.getStatus(),
                    "description", info.getDescription());
            }
            if (newest != last) {
                prefs.edit().putLong(K_LAST_EXIT, newest).apply();
            }
        } catch (RuntimeException e) {
            Log.w(LOG_TAG, "读不到进程退出原因", e);
        }
    }

    /** 最近一次进程退出（给诊断页显示），没有时为 null。 */
    static String lastExitText(Context context) {
        if (Build.VERSION.SDK_INT < 30) {
            return null;
        }
        try {
            List<ApplicationExitInfo> list = context.getSystemService(ActivityManager.class)
                .getHistoricalProcessExitReasons(null, 0, 1);
            if (list.isEmpty()) {
                return null;
            }
            ApplicationExitInfo info = list.get(0);
            String d = info.getDescription();
            return exitReason(info.getReason()) + (d == null || d.isEmpty() ? "" : "（" + d + "）")
                + " · " + DiagReport.ago(System.currentTimeMillis() - info.getTimestamp());
        } catch (RuntimeException e) {
            return null;
        }
    }

    static String exitReason(int reason) {
        switch (reason) {
            case ApplicationExitInfo.REASON_EXIT_SELF: return "自己退出";
            case ApplicationExitInfo.REASON_SIGNALED: return "收到信号被结束";
            case ApplicationExitInfo.REASON_LOW_MEMORY: return "被系统杀死（低内存）";
            case ApplicationExitInfo.REASON_CRASH: return "崩溃（Java）";
            case ApplicationExitInfo.REASON_CRASH_NATIVE: return "崩溃（本地代码）";
            case ApplicationExitInfo.REASON_ANR: return "无响应（ANR）";
            case ApplicationExitInfo.REASON_INITIALIZATION_FAILURE: return "初始化失败";
            case ApplicationExitInfo.REASON_PERMISSION_CHANGE: return "权限变化";
            case ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE: return "资源用量过多";
            case ApplicationExitInfo.REASON_USER_REQUESTED: return "用户结束（划掉或强行停止）";
            case ApplicationExitInfo.REASON_USER_STOPPED: return "用户停止";
            case ApplicationExitInfo.REASON_DEPENDENCY_DIED: return "依赖进程退出";
            case ApplicationExitInfo.REASON_OTHER: return "被系统结束（其他原因，常见于厂商省电/后台管理）";
            case ApplicationExitInfo.REASON_FREEZER: return "冻结中被结束";
            case ApplicationExitInfo.REASON_PACKAGE_STATE_CHANGE: return "包状态变化";
            case ApplicationExitInfo.REASON_PACKAGE_UPDATED: return "安装/升级";
            default: return "未知（" + reason + "）";
        }
    }
}
