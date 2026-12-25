package link.bewith.nexus;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * 「中继与碰头」设置页（R298）：中继/碰头候选可编辑、删除、添加、清空与公共后备开关。
 * 保存前只改表单；保存用 commit 同步落盘，VPN 运行中才触发重建。保留中继 /ping 测速。
 */
public final class RelayPickerActivity extends Activity {
    static final String PREFS = "nexus_relay";
    static final String KEY_SELECTED = "selected";
    static final String KEY_CUSTOM = "custom";
    private static final int TIMEOUT_MS = 3000;
    private static final int SAMPLES = 3;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Map<String, Long> latency = new HashMap<>();
    private ConnectionSettings working;
    private ConnectionSettings savedSettings;
    private boolean wasCorrupted;
    private LinearLayout content;
    private LinearLayout relayList;
    private LinearLayout rendezvousList;
    private TextView banner;
    private TextView relayEmpty;
    private TextView rendezvousEmpty;
    private TextView errorText;
    private CheckBox relayFallback;
    private CheckBox rendezvousFallback;
    private boolean rendering;

    private int COLOR_BG;
    private int COLOR_CARD;
    private int COLOR_PRIMARY;
    private int COLOR_TEXT;
    private int COLOR_MUTED;
    private int COLOR_BORDER;
    private int COLOR_ERROR;

    static String selected(Context context) {
        ConnectionStore.LoadResult loaded = ConnectionStore.load(
            context.getSharedPreferences(ConnectionSettings.PREFS, MODE_PRIVATE),
            context.getFilesDir(), context.getFilesDir());
        List<String> relays = loaded.settings.effectiveRelays();
        return relays.isEmpty() ? "default" : relays.get(0);
    }

    private File currentDataDir() {
        try {
            return new NetworkProfiles(getFilesDir().toPath()).activeSelection().dataDir.toFile();
        } catch (IOException | RuntimeException e) {
            return getFilesDir();
        }
    }

    @Override
    protected void onCreate(Bundle state) {
        NexusTheme.Palette pal = NexusTheme.apply(this);
        COLOR_BG = pal.canvas;
        COLOR_CARD = pal.card;
        COLOR_PRIMARY = pal.primary;
        COLOR_TEXT = pal.text;
        COLOR_MUTED = pal.textSecondary;
        COLOR_BORDER = pal.border;
        COLOR_ERROR = pal.danger;
        super.onCreate(state);
        SharedPreferences connectionPrefs = getSharedPreferences(ConnectionSettings.PREFS, MODE_PRIVATE);
        SharedPreferences legacyPrefs = getSharedPreferences(PREFS, MODE_PRIVATE);
        File dataDir = currentDataDir();
        banner = text("", 13, true, COLOR_ERROR);
        banner.setVisibility(View.GONE);
        try {
            ConnectionSettings ensured = ConnectionStore.ensureInitialized(
                connectionPrefs, legacyPrefs, getFilesDir(), dataDir);
            ConnectionStore.LoadResult loaded = ConnectionStore.load(connectionPrefs, getFilesDir(), dataDir);
            savedSettings = loaded.corrupted ? ConnectionSettings.publicFallbackOnly() : loaded.settings;
            working = copy(savedSettings);
            wasCorrupted = loaded.corrupted;
            if (loaded.corrupted) {
                banner.setText("连接设置损坏，当前临时使用公共后备。请在连接设置中修复或清空后保存。");
                banner.setVisibility(View.VISIBLE);
            }
            if (ensured == null) working = ConnectionSettings.publicFallbackOnly();
        } catch (IOException e) {
            savedSettings = ConnectionSettings.publicFallbackOnly();
            working = copy(savedSettings);
            wasCorrupted = true;
            Toast.makeText(this, "初始化连接设置失败，使用临时公共后备", Toast.LENGTH_LONG).show();
        }

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(COLOR_BG);
        ScrollView scroll = new ScrollView(this);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20), dp(16), dp(20), dp(16));
        scroll.addView(content);
        root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        Button back = flatButton("返回");
        back.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { finish(); }
        });
        bar.addView(back);
        TextView title = text("中继与碰头", 20, true, COLOR_TEXT);
        bar.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        content.addView(bar);
        content.addView(text("这些是本机候选，不是网络强制策略；公共后备可单独开关。", 13, false, COLOR_MUTED));
        content.addView(banner);
        errorText = text("", 13, true, COLOR_ERROR);
        errorText.setVisibility(View.GONE);
        content.addView(errorText);
        Button restorePresets = flatButton("恢复预置候选");
        restorePresets.setContentDescription("r285_restore_presets");
        restorePresets.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                // 只填入表单默认候选，不自动保存；用户点「保存并应用」才落盘生效。
                working = working.withPresetCandidates();
                errorText.setVisibility(View.GONE);
                render();
                Toast.makeText(RelayPickerActivity.this, "已填入预置候选，点击「保存并应用」后生效", Toast.LENGTH_SHORT).show();
            }
        });
        content.addView(restorePresets);

        // 中继区
        content.addView(text("中继候选", 16, true, COLOR_TEXT));
        relayList = new LinearLayout(this);
        relayList.setOrientation(LinearLayout.VERTICAL);
        relayList.setContentDescription("r285_relay_list");
        content.addView(relayList);
        relayEmpty = text("", 13, false, COLOR_MUTED);
        content.addView(relayEmpty);
        LinearLayout relayActions = new LinearLayout(this);
        relayActions.setOrientation(LinearLayout.HORIZONTAL);
        Button addRelay = primaryButton("添加中继", false);
        addRelay.setContentDescription("r285_relay_add");
        addRelay.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                editCandidateDialog(true, -1, null);
            }
        });
        relayActions.addView(addRelay);
        Button clearRelay = flatButton("清空中继");
        clearRelay.setContentDescription("r285_relay_clear");
        clearRelay.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                try {
                    working.setRelayCandidates(new ArrayList<String>());
                    errorText.setVisibility(View.GONE);
                    render();
                } catch (IllegalArgumentException e) {
                    showError(e.getMessage());
                }
            }
        });
        relayActions.addView(clearRelay);
        content.addView(relayActions);
        relayFallback = new CheckBox(this);
        relayFallback.setText("公共中继作为后备（iroh 官方公共中继）");
        relayFallback.setContentDescription("r285_relay_public_fallback");
        relayFallback.setOnCheckedChangeListener(new android.widget.CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(android.widget.CompoundButton buttonView, boolean isChecked) {
                if (!rendering) {
                    working.setRelayPublicFallback(isChecked);
                    renderEmptyStates();
                }
            }
        });
        content.addView(relayFallback);

        // 碰头区
        content.addView(text("碰头服务候选", 16, true, COLOR_TEXT));
        rendezvousList = new LinearLayout(this);
        rendezvousList.setOrientation(LinearLayout.VERTICAL);
        rendezvousList.setContentDescription("r285_rendezvous_list");
        content.addView(rendezvousList);
        rendezvousEmpty = text("", 13, false, COLOR_MUTED);
        content.addView(rendezvousEmpty);
        LinearLayout rendezvousActions = new LinearLayout(this);
        rendezvousActions.setOrientation(LinearLayout.HORIZONTAL);
        Button addRendezvous = primaryButton("添加碰头服务", false);
        addRendezvous.setContentDescription("r285_rendezvous_add");
        addRendezvous.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                editCandidateDialog(false, -1, null);
            }
        });
        rendezvousActions.addView(addRendezvous);
        Button clearRendezvous = flatButton("清空碰头服务");
        clearRendezvous.setContentDescription("r285_rendezvous_clear");
        clearRendezvous.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                try {
                    working.setRendezvousCandidates(new ArrayList<String>());
                    errorText.setVisibility(View.GONE);
                    render();
                } catch (IllegalArgumentException e) {
                    showError(e.getMessage());
                }
            }
        });
        rendezvousActions.addView(clearRendezvous);
        content.addView(rendezvousActions);
        rendezvousFallback = new CheckBox(this);
        rendezvousFallback.setText("公共碰头作为后备（dns.iroh.link）");
        rendezvousFallback.setContentDescription("r285_rendezvous_public_fallback");
        rendezvousFallback.setOnCheckedChangeListener(new android.widget.CompoundButton.OnCheckedChangeListener() {
            @Override public void onCheckedChanged(android.widget.CompoundButton buttonView, boolean isChecked) {
                if (!rendering) {
                    working.setRendezvousPublicFallback(isChecked);
                    renderEmptyStates();
                }
            }
        });
        content.addView(rendezvousFallback);

        LinearLayout footer = new LinearLayout(this);
        footer.setOrientation(LinearLayout.VERTICAL);
        footer.setPadding(dp(20), dp(8), dp(20), dp(12));
        footer.setBackgroundColor(COLOR_CARD);
        Button save = primaryButton("保存并应用", true);
        save.setContentDescription("r285_save");
        save.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { saveAndApply(); }
        });
        footer.addView(save);
        root.addView(footer);

        setContentView(root);
        render();
    }

    private ConnectionSettings copy(ConnectionSettings source) {
        List<String> relays = new ArrayList<>(source.getRelayCandidates());
        List<String> rendezvous = new ArrayList<>(source.getRendezvousCandidates());
        return ConnectionSettings.of(
            source.relayPublicFallback(), relays,
            source.rendezvousPublicFallback(), rendezvous);
    }

    private void render() {
        rendering = true;
        relayFallback.setChecked(working.relayPublicFallback());
        rendezvousFallback.setChecked(working.rendezvousPublicFallback());
        rendering = false;
        relayList.removeAllViews();
        List<String> relays = working.getRelayCandidates();
        for (int i = 0; i < relays.size(); i++) {
            relayRow(relays.get(i), i);
        }
        rendezvousList.removeAllViews();
        List<String> rendezvous = working.getRendezvousCandidates();
        for (int i = 0; i < rendezvous.size(); i++) {
            rendezvousRow(rendezvous.get(i), i);
        }
        renderEmptyStates();
    }

    private void renderEmptyStates() {
        List<String> relays = working.getRelayCandidates();
        if (relays.isEmpty()) {
            relayEmpty.setVisibility(View.VISIBLE);
            relayEmpty.setText(working.relayPublicFallback()
                ? "当前使用公共后备" : "不使用中继（仅能直连）");
        } else {
            relayEmpty.setVisibility(View.GONE);
        }
        List<String> rendezvous = working.getRendezvousCandidates();
        if (rendezvous.isEmpty()) {
            rendezvousEmpty.setVisibility(View.VISIBLE);
            rendezvousEmpty.setText(working.rendezvousPublicFallback()
                ? "当前使用公共后备" : "不使用碰头服务（短加入码不可用）");
        } else {
            rendezvousEmpty.setVisibility(View.GONE);
        }
    }

    private void relayRow(final String url, final int index) {
        LinearLayout card = card(relayList);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setContentDescription("r285_relay_row_" + index);
        TextView value = text(url, 14, true, COLOR_TEXT);
        value.setTypeface(Typeface.MONOSPACE);
        card.addView(value);
        if (url.startsWith("http://")) {
            card.addView(text("HTTP 不加密元数据，仅用于你信任的节点", 11, false, COLOR_MUTED));
        }
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        Button edit = flatButton("编辑");
        edit.setContentDescription("r285_relay_edit_" + index);
        edit.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { editCandidateDialog(true, index, url); }
        });
        actions.addView(edit);
        Button remove = flatButton("删除");
        remove.setContentDescription("r285_relay_remove_" + index);
        remove.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { removeCandidate(true, index); }
        });
        actions.addView(remove);
        Button ping = flatButton("测速");
        ping.setContentDescription("r285_relay_ping_" + index);
        Long ms = latency.get(url);
        ping.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { measureRelay(url); }
        });
        actions.addView(ping);
        if (ms != null) actions.addView(text(RelayChoice.latencyText(ms), 12, false, COLOR_MUTED));
        card.addView(actions);
    }

    private void rendezvousRow(final String url, final int index) {
        LinearLayout card = card(rendezvousList);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setContentDescription("r285_rendezvous_row_" + index);
        TextView value = text(url, 14, true, COLOR_TEXT);
        value.setTypeface(Typeface.MONOSPACE);
        card.addView(value);
        if (url.startsWith("http://")) {
            card.addView(text("HTTP 不加密元数据，仅用于你信任的节点", 11, false, COLOR_MUTED));
        }
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        Button edit = flatButton("编辑");
        edit.setContentDescription("r285_rendezvous_edit_" + index);
        edit.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { editCandidateDialog(false, index, url); }
        });
        actions.addView(edit);
        Button remove = flatButton("删除");
        remove.setContentDescription("r285_rendezvous_remove_" + index);
        remove.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { removeCandidate(false, index); }
        });
        actions.addView(remove);
        card.addView(actions);
    }

    private void removeCandidate(boolean relay, int index) {
        try {
            List<String> list = new ArrayList<>(relay ? working.getRelayCandidates() : working.getRendezvousCandidates());
            if (index >= 0 && index < list.size()) {
                list.remove(index);
                if (relay) working.setRelayCandidates(list);
                else working.setRendezvousCandidates(list);
                errorText.setVisibility(View.GONE);
                render();
            }
        } catch (IllegalArgumentException e) {
            showError(e.getMessage());
        }
    }

    private void editCandidateDialog(final boolean relay, final int index, String initial) {
        final EditText input = new EditText(this);
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        input.setTypeface(Typeface.MONOSPACE);
        input.setContentDescription(relay ? "r285_relay_input" : "r285_rendezvous_input");
        if (initial != null) input.setText(initial);
        input.setHint(relay ? "https://中继地址" : "https://主机/pkarr");
        new AlertDialog.Builder(this)
            .setTitle(relay ? (index < 0 ? "添加中继" : "编辑中继") : (index < 0 ? "添加碰头服务" : "编辑碰头服务"))
            .setView(input)
            .setNegativeButton("取消", null)
            .setPositiveButton("确定", new DialogInterface.OnClickListener() {
                @Override public void onClick(DialogInterface dialog, int which) {
                    applyCandidateInput(relay, index, input.getText().toString());
                }
            }).show();
    }

    private void applyCandidateInput(boolean relay, int index, String raw) {
        try {
            String normalized = relay
                ? ConnectionSettings.normalizeRelayCandidate(raw)
                : ConnectionSettings.normalizeRendezvousCandidate(raw);
            List<String> list = new ArrayList<>(relay ? working.getRelayCandidates() : working.getRendezvousCandidates());
            if (index < 0) {
                if (list.contains(normalized)) {
                    // UI 添加时重复项忽略（去重，不改变原顺序）并提示。
                    Toast.makeText(this, "该地址已在列表中", Toast.LENGTH_SHORT).show();
                    return;
                }
                if (list.size() >= ConnectionSettings.MAX_CANDIDATES) {
                    showError("每类最多 32 个候选");
                    return;
                }
                list.add(normalized);
            } else if (index >= 0 && index < list.size()) {
                List<String> next = new ArrayList<>(list);
                next.set(index, normalized);
                list = next;
            }
            if (relay) working.setRelayCandidates(list);
            else working.setRendezvousCandidates(list);
            errorText.setVisibility(View.GONE);
            render();
        } catch (IllegalArgumentException e) {
            showError(e.getMessage());
        }
    }

    private void showError(String message) {
        errorText.setText(message);
        errorText.setVisibility(View.VISIBLE);
    }

    private void saveAndApply() {
        SharedPreferences connectionPrefs = getSharedPreferences(ConnectionSettings.PREFS, MODE_PRIVATE);
        boolean changed = wasCorrupted || !savedSettings.equals(working);
        try {
            ConnectionStore.save(connectionPrefs, working);
        } catch (IOException e) {
            // 内存状态与界面回滚，不触发 VPN 重建。
            working = copy(savedSettings);
            render();
            showError("保存连接设置失败，原设置未改变");
            return;
        }
        savedSettings = copy(working);
        wasCorrupted = false;
        banner.setVisibility(View.GONE);
        errorText.setVisibility(View.GONE);
        ShellDiag.event(this, "connection.updated",
            "relay_count", working.getRelayCandidates().size(),
            "rendezvous_count", working.getRendezvousCandidates().size(),
            "relay_public", working.relayPublicFallback(),
            "rendezvous_public", working.rendezvousPublicFallback());
        if (!changed) {
            Toast.makeText(this, "连接设置未改变", Toast.LENGTH_SHORT).show();
        } else if (NexusVpnService.isVpnRunning()) {
            Intent rebuild = new Intent(this, NexusVpnService.class)
                .setAction(NexusVpnService.ACTION_RELAY)
                .putExtra(NexusVpnService.EXTRA_CONNECTION_JSON, working.toJson());
            startService(rebuild);
            Toast.makeText(this, "已保存，VPN 将重连", Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this, "已保存", Toast.LENGTH_SHORT).show();
        }
        finish();
    }

    private void measureRelay(final String relay) {
        latency.put(relay, RelayChoice.PENDING);
        render();
        worker.execute(new Runnable() {
            @Override public void run() {
                long ms = probe(relay);
                main.post(new Runnable() {
                    @Override public void run() {
                        latency.put(relay, ms);
                        render();
                    }
                });
            }
        });
    }

    private static long probe(String relay) {
        List<Long> samples = new ArrayList<>();
        for (int i = 0; i < SAMPLES; i++) {
            if (Thread.currentThread().isInterrupted()) break;
            samples.add(pingOnce(relay));
        }
        return RelayChoice.median(samples);
    }

    private static long pingOnce(String relay) {
        long start = System.nanoTime();
        try {
            URL url = new URL(RelayChoice.pingUrl(relay));
            if ("https".equals(url.getProtocol())) {
                HttpURLConnection c = (HttpURLConnection) url.openConnection();
                c.setConnectTimeout(TIMEOUT_MS);
                c.setReadTimeout(TIMEOUT_MS);
                c.setUseCaches(false);
                try {
                    int code = c.getResponseCode();
                    if (code < 200 || code >= 400) return RelayChoice.DOWN;
                } finally {
                    c.disconnect();
                }
            } else {
                int port = url.getPort() > 0 ? url.getPort() : 80;
                try (Socket s = new Socket()) {
                    s.connect(new InetSocketAddress(url.getHost(), port), TIMEOUT_MS);
                    s.setSoTimeout(TIMEOUT_MS);
                    String host = url.getPort() > 0 ? url.getHost() + ":" + port : url.getHost();
                    OutputStream out = s.getOutputStream();
                    out.write(("GET " + url.getPath() + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")
                        .getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    InputStream in = s.getInputStream();
                    byte[] head = new byte[12];
                    int n = 0;
                    while (n < head.length) {
                        int r = in.read(head, n, head.length - n);
                        if (r < 0) break;
                        n += r;
                    }
                    String status = new String(head, 0, n, StandardCharsets.US_ASCII);
                    if (!status.startsWith("HTTP/1.") || n < 12 || (status.charAt(9) != '2' && status.charAt(9) != '3')) {
                        return RelayChoice.DOWN;
                    }
                }
            }
            return (System.nanoTime() - start) / 1_000_000L;
        } catch (Exception e) {
            return RelayChoice.DOWN;
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        worker.shutdownNow();
    }

    private LinearLayout card(LinearLayout parent) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(12), dp(10), dp(12), dp(10));
        card.setBackground(rounded(COLOR_CARD, COLOR_BORDER, 14, 1));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(8);
        parent.addView(card, lp);
        return card;
    }

    private TextView text(String s, int sp, boolean bold, int color) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setPadding(0, dp(2), 0, dp(2));
        if (bold) t.setTypeface(Typeface.DEFAULT_BOLD);
        return t;
    }

    private Button flatButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(COLOR_PRIMARY);
        b.setBackgroundColor(0x00000000);
        return b;
    }

    private Button primaryButton(String label, boolean filled) {
        Button b = new Button(this);
        b.setText(label);
        b.setAllCaps(false);
        b.setTextColor(filled ? 0xFFFFFFFF : COLOR_PRIMARY);
        b.setBackground(rounded(filled ? COLOR_PRIMARY : COLOR_CARD, COLOR_PRIMARY, 10, 1));
        return b;
    }

    private GradientDrawable rounded(int fill, int border, int radiusDp, int strokeDp) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(fill);
        bg.setCornerRadius(dp(radiusDp));
        bg.setStroke(dp(strokeDp), border);
        return bg;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
