package link.bewith.nexus;

import android.app.Activity;
import android.app.ActivityManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * 诊断日志页（R174，Stitch 6585d2455c2e4d2a84c3babf57df41d8）：最近一小时的断开摘要、系统可能限制后台的设置、
 * 最近事件，以及「分享日志 / 保存到文件 / 复制摘要」。入口：长按应用图标的快捷方式、断连通知与状态通知上的「诊断」。
 */
public final class DiagnosticsActivity extends Activity {
    private static final int SAVE_REQUEST = 7401;
    private static final int RECENT = 150;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private TextView summary;
    private TextView background;
    private LinearLayout events;
    private List<String> summaryRows = new ArrayList<>();
    private List<String> headerRows = new ArrayList<>();
    private String pendingReport;

    @Override
    protected void onCreate(Bundle state) {
        NexusTheme.apply(this);
        super.onCreate(state);
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int inset = dp(20);
        content.setPadding(inset, inset, inset, inset);
        scroll.addView(content);

        Button back = new Button(this);
        back.setText("返回");
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
        content.addView(back);
        title(content, "诊断日志");

        title(content, "最近一小时");
        summary = new TextView(this);
        summary.setContentDescription("r174_summary");
        content.addView(summary);

        title(content, "系统可能限制后台");
        background = new TextView(this);
        background.setContentDescription("r174_background");
        content.addView(background);
        Button settings = new Button(this);
        settings.setText("去设置（省电策略选「无限制」）");
        settings.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { openBatterySettings(); }
        });
        content.addView(settings);

        Button share = new Button(this);
        share.setText("分享日志");
        share.setContentDescription("r174_share");
        share.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { buildReport(Action.SHARE); }
        });
        content.addView(share);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button save = new Button(this);
        save.setText("保存到文件");
        save.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { buildReport(Action.SAVE); }
        });
        row.addView(save);
        Button copy = new Button(this);
        copy.setText("复制摘要");
        copy.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { copySummary(); }
        });
        row.addView(copy);
        content.addView(row);
        TextView hint = new TextView(this);
        hint.setText("日志含设备名、节点号前 8 位、网络地址、路径类型与断开原因，不含流量内容、密钥和加入码。分享出去的是一个文本文件，可以先打开看。");
        content.addView(hint);

        title(content, "最近事件（新的在上）");
        events = new LinearLayout(this);
        events.setOrientation(LinearLayout.VERTICAL);
        events.setContentDescription("r174_events");
        content.addView(events);
        setContentView(scroll);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private int dp(int v) {
        return (int) (getResources().getDisplayMetrics().density * v);
    }

    private void title(LinearLayout section, String name) {
        TextView label = new TextView(this);
        label.setText(name);
        label.setTextSize(18);
        label.setPadding(0, dp(12), 0, dp(4));
        if (Build.VERSION.SDK_INT >= 28) label.setAccessibilityHeading(true);
        section.addView(label);
    }

    private File coreDir() {
        try {
            return new NetworkProfiles(getFilesDir().toPath()).activeSelection().dataDir.toFile();
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    private void refresh() {
        background.setText("读取中…");
        worker.execute(new Runnable() {
            @Override public void run() {
                ShellDiag.recordExitReasons(DiagnosticsActivity.this);
                final List<String> header = deviceRows();
                final List<String> rows = new ArrayList<>();
                final List<String[]> recent = new ArrayList<>();
                File dir = coreDir();
                long now = System.currentTimeMillis();
                if (dir != null) {
                    try {
                        JSONObject s = new JSONObject(NexusCore.nativeDiagSummary(dir.getAbsolutePath(), now, RECENT));
                        int panics = s.optInt("panics");
                        if (panics > 0) rows.add("核心崩溃 " + panics + " 次（详情在日志里）");
                        JSONArray drops = s.optJSONArray("drops");
                        for (int i = 0; drops != null && i < drops.length(); i++) {
                            JSONObject d = drops.getJSONObject(i);
                            String lived = d.isNull("shortest_ms") ? ""
                                : String.format(Locale.ROOT, "，最短只连了 %.1f 秒", d.getLong("shortest_ms") / 1000.0);
                            rows.add(d.optString("peer") + " 断开 " + d.optInt("drops") + " 次" + lived
                                + "，最后原因：" + d.optString("last_reason"));
                        }
                        JSONArray r = s.optJSONArray("recent");
                        for (int i = 0; r != null && i < r.length(); i++) {
                            JSONObject e = r.getJSONObject(i);
                            recent.add(new String[] {String.valueOf(e.optLong("t")), "核心", strip(e.optString("text"))});
                        }
                    } catch (JSONException | RuntimeException | UnsatisfiedLinkError e) {
                        rows.add("读不到核心日志：" + e.getMessage());
                    }
                }
                List<String> shell = DiagReport.lines(readTail(ShellDiag.file(DiagnosticsActivity.this), 256 * 1024));
                for (int i = shell.size() - 1, n = 0; i >= 0 && n < RECENT; i--, n++) {
                    recent.add(new String[] {String.valueOf(DiagReport.timeOf(shell.get(i))), "外壳", shellText(shell.get(i))});
                }
                java.util.Collections.sort(recent, new java.util.Comparator<String[]>() {
                    @Override public int compare(String[] a, String[] b) {
                        return Long.compare(Long.parseLong(b[0]), Long.parseLong(a[0]));
                    }
                });
                main.post(new Runnable() {
                    @Override public void run() { show(header, rows, recent); }
                });
            }
        });
    }

    /** 核心给的行以 UTC 时间开头：去掉，界面上按本地时间另显示。 */
    private static String strip(String human) {
        int z = human.indexOf("Z ");
        return z > 0 && z < 30 ? human.substring(z + 2) : human;
    }

    private static String shellText(String line) {
        try {
            JSONObject o = new JSONObject(line);
            StringBuilder sb = new StringBuilder(o.optString("kind"));
            java.util.Iterator<String> keys = o.keys();
            while (keys.hasNext()) {
                String k = keys.next();
                if (k.equals("t") || k.equals("src") || k.equals("kind")) continue;
                sb.append(' ').append(k).append('=').append(o.opt(k));
            }
            return sb.toString();
        } catch (JSONException e) {
            return line;
        }
    }

    private void show(List<String> header, List<String> rows, List<String[]> recent) {
        headerRows = header;
        summaryRows = rows;
        summary.setText(rows.isEmpty() ? "最近一小时没有断开" : join(rows));
        background.setText(join(header));
        events.removeAllViews();
        SimpleDateFormat time = new SimpleDateFormat("MM-dd HH:mm:ss", Locale.ROOT);
        int n = 0;
        for (String[] e : recent) {
            if (n++ >= RECENT) break;
            TextView line = new TextView(this);
            line.setTypeface(Typeface.MONOSPACE);
            line.setTextSize(11);
            line.setText(time.format(new Date(Long.parseLong(e[0]))) + " " + e[1] + " " + e[2]);
            events.addView(line);
        }
        if (recent.isEmpty()) {
            TextView empty = new TextView(this);
            empty.setText("还没有记录。打开一次 VPN 后再来看。");
            events.addView(empty);
        }
    }

    private static String join(List<String> rows) {
        StringBuilder sb = new StringBuilder();
        for (String r : rows) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(r);
        }
        return sb.toString();
    }

    /** 设备与系统状态：型号、系统版本、应用版本、电池优化、后台限制、省电模式、待机分组、上次进程退出、VPN 状态。 */
    private List<String> deviceRows() {
        List<String> rows = new ArrayList<>();
        rows.add("型号：" + Build.MANUFACTURER + " " + Build.MODEL + "（Android " + Build.VERSION.RELEASE + "，API " + Build.VERSION.SDK_INT + "）");
        if (Build.VERSION.INCREMENTAL != null) rows.add("系统版本号：" + Build.VERSION.INCREMENTAL + "（" + Build.DISPLAY + "）");
        try {
            rows.add("Nexus 版本：" + getPackageManager().getPackageInfo(getPackageName(), 0).versionName);
        } catch (Exception e) {
            rows.add("Nexus 版本：未知");
        }
        PowerManager pm = getSystemService(PowerManager.class);
        boolean exempt = pm.isIgnoringBatteryOptimizations(getPackageName());
        rows.add("电池优化：" + (exempt ? "已豁免" : "未豁免（可能被系统冻结或结束）"));
        rows.add("省电模式：" + (pm.isPowerSaveMode() ? "开" : "关"));
        if (Build.VERSION.SDK_INT >= 23) rows.add("设备空闲（Doze）：" + (pm.isDeviceIdleMode() ? "是" : "否"));
        if (Build.VERSION.SDK_INT >= 28) {
            ActivityManager am = getSystemService(ActivityManager.class);
            rows.add("后台限制：" + (am.isBackgroundRestricted() ? "已限制（系统会停掉后台工作）" : "未限制"));
            android.app.usage.UsageStatsManager us = getSystemService(android.app.usage.UsageStatsManager.class);
            if (us != null) rows.add("待机分组：" + bucket(us.getAppStandbyBucket()));
        } else {
            rows.add("后台限制：未知");
        }
        String exit = ShellDiag.lastExitText(this);
        rows.add("上次进程退出：" + (exit == null ? "未知" : exit));
        rows.add("VPN：" + (NexusVpnService.isVpnRunning() ? "运行中" : "未运行"));
        return rows;
    }

    private static String bucket(int b) {
        switch (b) {
            case 5: return "豁免";
            case 10: return "活跃";
            case 20: return "工作集";
            case 30: return "常用";
            case 40: return "很少用（后台受限）";
            case 45: return "受限";
            default: return String.valueOf(b);
        }
    }

    private void openBatterySettings() {
        // 小米/HyperOS 的「省电策略」在应用详情里；其他系统同样能从这里进电池设置。
        Intent details = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + getPackageName()));
        try {
            startActivity(details);
        } catch (RuntimeException e) {
            startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
        }
    }

    private void copySummary() {
        List<String> rows = new ArrayList<>(summaryRows);
        rows.addAll(headerRows);
        ClipboardManager cb = getSystemService(ClipboardManager.class);
        cb.setPrimaryClip(ClipData.newPlainText("Nexus 诊断摘要", rows.isEmpty() ? "最近一小时没有断开" : join(rows)));
        Toast.makeText(this, "已复制摘要", Toast.LENGTH_SHORT).show();
    }

    private enum Action { SHARE, SAVE }

    private void buildReport(final Action action) {
        Toast.makeText(this, "正在整理日志…", Toast.LENGTH_SHORT).show();
        worker.execute(new Runnable() {
            @Override public void run() {
                ShellDiag.event(DiagnosticsActivity.this, "diag.export", "action", action.name().toLowerCase(Locale.ROOT));
                final String report = report();
                main.post(new Runnable() {
                    @Override public void run() { deliver(action, report); }
                });
            }
        });
    }

    private String report() {
        File dir = coreDir();
        List<String> core = new ArrayList<>();
        String daemonLog = "";
        if (dir != null) {
            core.addAll(DiagReport.lines(readTail(new File(dir, "diag.1.jsonl"), 1024 * 1024)));
            core.addAll(DiagReport.lines(readTail(new File(dir, "diag.jsonl"), 1024 * 1024)));
            daemonLog = readTail(new File(dir, "daemon.log"), 128 * 1024);
        }
        List<String> shell = new ArrayList<>();
        shell.addAll(DiagReport.lines(readTail(ShellDiag.rotated(this), 512 * 1024)));
        shell.addAll(DiagReport.lines(readTail(ShellDiag.file(this), 512 * 1024)));
        List<String> header = deviceRows();
        String generated = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss ZZZZ", Locale.ROOT).format(new Date());
        return DiagReport.build(generated, header, summaryRows, DiagReport.merge(core, shell, 4000), daemonLog, logcat());
    }

    /** 本应用的 logcat（应用只能读到自己 UID 的日志，含之前崩溃的进程）。 */
    private static String logcat() {
        try {
            Process p = new ProcessBuilder("logcat", "-d", "-v", "threadtime", "-t", "3000").redirectErrorStream(true).start();
            String out = new String(readAll(p.getInputStream()), StandardCharsets.UTF_8);
            p.destroy();
            return out;
        } catch (IOException | RuntimeException e) {
            return "读不到 logcat：" + e.getMessage();
        }
    }

    private void deliver(Action action, String report) {
        String name = "nexus-diag-" + new SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(new Date()) + ".txt";
        if (action == Action.SAVE) {
            pendingReport = report;
            Intent save = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType("text/plain")
                .putExtra(Intent.EXTRA_TITLE, name);
            startActivityForResult(save, SAVE_REQUEST);
            return;
        }
        try {
            File out = DiagFileProvider.write(this, name, report);
            Intent send = new Intent(Intent.ACTION_SEND)
                .setType("text/plain")
                .putExtra(Intent.EXTRA_SUBJECT, "Nexus 诊断日志")
                .putExtra(Intent.EXTRA_STREAM, DiagFileProvider.uri(this, out))
                .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(send, "分享诊断日志"));
        } catch (IOException | RuntimeException e) {
            Toast.makeText(this, "分享失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request != SAVE_REQUEST) return;
        final String report = pendingReport;
        pendingReport = null;
        if (result != RESULT_OK || data == null || data.getData() == null || report == null) return;
        try {
            OutputStream out = getContentResolver().openOutputStream(data.getData());
            if (out == null) throw new IOException("打不开文件");
            try {
                out.write(report.getBytes(StandardCharsets.UTF_8));
            } finally {
                out.close();
            }
            Toast.makeText(this, "已保存", Toast.LENGTH_SHORT).show();
        } catch (IOException | RuntimeException e) {
            Toast.makeText(this, "保存失败：" + e.getMessage(), Toast.LENGTH_LONG).show();
        }
    }

    static String readTail(File f, int max) {
        if (f == null || !f.exists()) return "";
        try {
            RandomAccessFile raf = new RandomAccessFile(f, "r");
            try {
                long len = raf.length();
                long start = Math.max(0, len - max);
                byte[] buf = new byte[(int) (len - start)];
                raf.seek(start);
                raf.readFully(buf);
                String text = new String(buf, StandardCharsets.UTF_8);
                if (start > 0) {
                    int nl = text.indexOf('\n');
                    text = nl >= 0 ? text.substring(nl + 1) : text;
                }
                return text;
            } finally {
                raf.close();
            }
        } catch (IOException e) {
            return "";
        }
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        in.close();
        return out.toByteArray();
    }
}
