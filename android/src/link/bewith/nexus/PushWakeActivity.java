package link.bewith.nexus;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.RadioGroup;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.IOException;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * 「安全设置 → 推送唤醒」（R136）：选 UnifiedPush 分发器、打开或关闭推送唤醒、看各设备的登记结果。
 * 没有分发器时说明推送不可用、打开按钮置灰；官方推送中继未部署，只能用自建的 UnifiedPush 服务器（例如 ntfy）。
 * Stitch 稿：项目 10588054358127838992，屏幕 3f5f62d76f574199ae8ea547c537cabb。
 */
public final class PushWakeActivity extends Activity {
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private TextView state;
    private TextView unavailable;
    private RadioGroup choices;
    private Button enable;
    private Button disable;
    private TextView nodes;
    private boolean visible;
    private final Runnable refreshLater = new Runnable() {
        @Override public void run() { refresh(); }
    };

    @Override protected void onCreate(Bundle saved) {
        NexusTheme.Palette theme = NexusTheme.apply(this);
        super.onCreate(saved);
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int inset = (int) (getResources().getDisplayMetrics().density * 20);
        content.setPadding(inset, inset, inset, inset);
        scroll.addView(content);

        Button back = new Button(this);
        back.setText("返回安全设置");
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
        content.addView(back);

        title(content, "推送唤醒（审批与询问）");
        text(content, "App 不在运行时，agent 的审批单和提问可经推送唤醒这台手机并显示通知。推送只带一个随机唤醒句柄，"
            + "不含 agent、命令、资源、理由、网络或设备名；内容在手机被唤醒后经 Nexus 端到端通道取回。"
            + "推送丢失或不可用时结果不变：没人裁决仍按超时拒绝。");

        title(content, "推送通道");
        text(content, "通道：UnifiedPush（开放标准，可自建，例如 ntfy）");
        unavailable = text(content, "");
        unavailable.setContentDescription("r136_unavailable");
        unavailable.setBackgroundColor(theme.night ? theme.primarySoft : 0xFFFEF3C7);
        choices = new RadioGroup(this);
        content.addView(choices);
        state = text(content, "");
        state.setContentDescription("r136_state");

        enable = new Button(this);
        enable.setText("打开推送唤醒");
        enable.setContentDescription("r136_enable");
        enable.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { turnOn(); }
        });
        content.addView(enable);
        disable = new Button(this);
        disable.setText("关闭推送唤醒");
        disable.setContentDescription("r136_disable");
        disable.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { turnOff(); }
        });
        content.addView(disable);
        text(content, "关闭后本机发出的唤醒句柄全部失效，各设备删除登记。");
        TextView official = text(content, "官方推送中继未部署，线上默认不可用；可用自建的 ntfy 服务器。");
        official.setTextColor(theme.textSecondary);
        official.setContentDescription("r136_official");

        title(content, "各设备的登记结果");
        nodes = text(content, "未读取");
        nodes.setContentDescription("r136_nodes");
        text(content, "只有本机是其审批设备的设备接受登记。可在电脑上运行 nexus doctor 查看推送是否可用。");
        setContentView(scroll);
    }

    private void title(LinearLayout section, String name) {
        TextView label = new TextView(this);
        label.setText(name);
        label.setTextSize(20);
        if (android.os.Build.VERSION.SDK_INT >= 28) label.setAccessibilityHeading(true);
        section.addView(label);
    }

    private TextView text(LinearLayout section, String body) {
        TextView t = new TextView(this);
        t.setText(body);
        section.addView(t);
        return t;
    }

    @Override protected void onResume() {
        super.onResume();
        visible = true;
        refresh();
    }

    @Override protected void onPause() {
        super.onPause();
        visible = false;
        main.removeCallbacks(refreshLater);
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private String dataDir() {
        try {
            return new NetworkProfiles(getFilesDir().toPath()).activeSelection().dataDir.toString();
        } catch (IOException e) {
            return null;
        }
    }

    private void refresh() {
        if (!visible) return;
        main.removeCallbacks(refreshLater);
        List<String> found = PushWake.distributors(this);
        boolean on = PushWake.enabled(this);
        String current = PushWake.distributor(this);
        choices.removeAllViews();
        for (int i = 0; i < found.size(); i++) {
            RadioButton r = new RadioButton(this);
            r.setId(View.generateViewId());
            r.setText(PushWake.label(this, found.get(i)));
            r.setTag(found.get(i));
            choices.addView(r);
            if (found.get(i).equals(current) || (current.isEmpty() && i == 0)) r.setChecked(true);
        }
        if (found.isEmpty() && !on) {
            unavailable.setVisibility(View.VISIBLE);
            unavailable.setText("推送不可用：没有找到 UnifiedPush 分发器。请先安装分发器（例如 ntfy）并在其中选择服务器；"
                + "没有推送时审批通知只在 Nexus 运行时出现。");
        } else {
            unavailable.setVisibility(View.GONE);
        }
        enable.setEnabled(!found.isEmpty() && !on);
        disable.setEnabled(on);
        String s = PushWake.state(this);
        state.setText(on ? "已打开 · 分发器 " + PushWake.label(this, current) + (s.isEmpty() ? "" : " · " + s)
            : "未打开" + (s.isEmpty() ? "" : " · " + s));
        final String dir = dataDir();
        if (dir == null || !NexusVpnService.isVpnRunning()) {
            nodes.setText("Nexus 未连接：连接后显示各设备的登记结果");
            main.postDelayed(refreshLater, 3000);
            return;
        }
        worker.execute(new Runnable() {
            @Override public void run() {
                final String raw = NexusCore.nativePushStatus(dir);
                main.post(new Runnable() {
                    @Override public void run() { showNodes(raw); }
                });
            }
        });
        main.postDelayed(refreshLater, 3000);
    }

    private void showNodes(String raw) {
        if (!visible) return;
        try {
            JSONObject v = new JSONObject(raw);
            if (!v.optBoolean("ok")) {
                nodes.setText("暂时读不到：" + v.optString("error"));
                return;
            }
            StringBuilder b = new StringBuilder();
            if (v.optBoolean("enabled")) {
                b.append("推送中继：").append(v.optString("endpoint_host")).append('\n');
            }
            JSONArray list = v.optJSONArray("nodes");
            for (int i = 0; list != null && i < list.length(); i++) {
                JSONObject n = list.getJSONObject(i);
                b.append(n.optString("node")).append("：");
                if (n.optBoolean("registered")) {
                    b.append("已登记");
                } else {
                    b.append("未登记（").append(n.optString("error")).append("）");
                }
                b.append('\n');
            }
            Object wake = v.opt("last_wake_ms");
            b.append("最近一次唤醒：").append(wake instanceof Number ? new java.util.Date(((Number) wake).longValue()).toString() : "未测");
            nodes.setText(b.toString());
        } catch (Exception e) {
            nodes.setText("暂时读不到登记结果");
        }
    }

    private void turnOn() {
        View checked = choices.findViewById(choices.getCheckedRadioButtonId());
        if (checked == null || !(checked.getTag() instanceof String)) return;
        PushWake.enable(this, (String) checked.getTag());
        refresh();
    }

    private void turnOff() {
        disable.setEnabled(false);
        final android.content.Context app = getApplicationContext();
        worker.execute(new Runnable() {
            @Override public void run() {
                PushWake.disable(app);
                main.post(new Runnable() {
                    @Override public void run() { refresh(); }
                });
            }
        });
    }
}
