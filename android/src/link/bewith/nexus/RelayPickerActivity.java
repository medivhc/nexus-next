package link.bewith.nexus;

import android.app.Activity;
import android.content.Context;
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
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RadioButton;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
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
 * 选择中继（R180，Stitch 56599fbf78ba4e75855fa3fb307f8e5c）：入网前（以及之后任何时候）选手机用哪个中继，
 * 每个候选都现场测延迟。默认是公共中继（iroh 自动选最近的）；也可以加自建中继的地址。
 * 选好后保存；VPN 在运行时自动重连，加入码里带的就是新中继。
 */
public final class RelayPickerActivity extends Activity {
    static final String PREFS = "nexus_relay";
    static final String KEY_SELECTED = "selected";
    static final String KEY_CUSTOM = "custom";
    private static final int TIMEOUT_MS = 3000;
    private static final int SAMPLES = 3;

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newFixedThreadPool(6);
    private final Map<String, Long> latency = new HashMap<>();
    private final long[] publicLatency = new long[RelayChoice.PUBLIC.length];
    private List<String> custom = new ArrayList<>();
    private String selected = RelayChoice.DEFAULT;
    private LinearLayout list;
    private EditText input;
    private TextView inputError;
    private int generation;

    // 主题 token 来自 NexusTheme（对齐 MainActivity 与 DESIGN.md）。
    private int COLOR_BG;
    private int COLOR_CARD;
    private int COLOR_PRIMARY;
    private int COLOR_TEXT;
    private int COLOR_MUTED;
    private int COLOR_BORDER;

    /** 手机当前要用的中继（传给核心的字符串）：default 或一个自建地址。 */
    static String selected(Context context) {
        SharedPreferences p = context.getSharedPreferences(PREFS, MODE_PRIVATE);
        return RelayChoice.effective(p.getString(KEY_SELECTED, RelayChoice.DEFAULT),
            RelayChoice.decodeList(p.getString(KEY_CUSTOM, "")));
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
        super.onCreate(state);
        SharedPreferences p = getSharedPreferences(PREFS, MODE_PRIVATE);
        custom = RelayChoice.decodeList(p.getString(KEY_CUSTOM, ""));
        selected = selected(this);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(COLOR_BG);
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = new LinearLayout(this);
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
        TextView title = text("选择中继", 20, true, COLOR_TEXT);
        bar.addView(title, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button retest = flatButton("重新测速");
        retest.setContentDescription("r180_retest");
        retest.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { measureAll(); }
        });
        bar.addView(retest);
        content.addView(bar);

        content.addView(text("手机经中继和其他设备通信。选延迟最低、最稳定的那个；改了以后 VPN 会自动重连。",
            13, false, COLOR_MUTED));

        list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setContentDescription("r180_relay_list");
        content.addView(list);

        LinearLayout addCard = card(content);
        input = new EditText(this);
        input.setHint("添加中继地址（http:// 或 https://）");
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        input.setTypeface(Typeface.MONOSPACE);
        input.setContentDescription("r180_add_input");
        addCard.addView(input);
        inputError = text("", 12, false, 0xFFBA1A1A);
        inputError.setVisibility(View.GONE);
        addCard.addView(inputError);
        Button add = primaryButton("测速并添加", false);
        add.setContentDescription("r180_add");
        add.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { addRelay(); }
        });
        addCard.addView(add);

        LinearLayout footer = new LinearLayout(this);
        footer.setOrientation(LinearLayout.VERTICAL);
        footer.setPadding(dp(20), dp(8), dp(20), dp(12));
        footer.setBackgroundColor(COLOR_CARD);
        Button use = primaryButton("使用所选中继", true);
        use.setContentDescription("r180_use");
        use.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { apply(); }
        });
        footer.addView(use);
        TextView note = text("入网前选好中继，加入码里会带上它", 12, false, COLOR_MUTED);
        note.setGravity(Gravity.CENTER_HORIZONTAL);
        footer.addView(note);
        root.addView(footer);

        setContentView(root);
        measureAll();
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        worker.shutdownNow();
    }

    private void render() {
        list.removeAllViews();
        row(RelayChoice.DEFAULT, RelayChoice.displayName(RelayChoice.DEFAULT), RelayChoice.publicSummary(publicLatency),
            fastestPublic(), false);
        for (String relay : custom) {
            Long ms = latency.get(relay);
            row(relay, RelayChoice.displayName(relay), relay, ms == null ? RelayChoice.PENDING : ms, true);
        }
    }

    private long fastestPublic() {
        for (long l : publicLatency) if (l == RelayChoice.PENDING) return RelayChoice.PENDING;
        int i = RelayChoice.fastest(publicLatency);
        return i < 0 ? RelayChoice.DOWN : publicLatency[i];
    }

    private void row(final String relay, String name, String subtitle, long ms, boolean removable) {
        boolean chosen = relay.equals(selected);
        LinearLayout card = card(list);
        card.setOrientation(LinearLayout.HORIZONTAL);
        card.setGravity(Gravity.CENTER_VERTICAL);
        card.setBackground(rounded(COLOR_CARD, chosen ? COLOR_PRIMARY : COLOR_BORDER, 14, chosen ? 2 : 1));
        card.setContentDescription("r180_row " + relay);
        RadioButton radio = new RadioButton(this);
        radio.setChecked(chosen);
        radio.setClickable(false);
        card.addView(radio);
        LinearLayout middle = new LinearLayout(this);
        middle.setOrientation(LinearLayout.VERTICAL);
        middle.addView(text(name, 15, true, COLOR_TEXT));
        TextView sub = text(subtitle, 12, false, COLOR_MUTED);
        if (removable) sub.setTypeface(Typeface.MONOSPACE);
        middle.addView(sub);
        card.addView(middle, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView pill = text(RelayChoice.latencyText(ms), 12, true, pillInk(ms));
        pill.setPadding(dp(10), dp(4), dp(10), dp(4));
        pill.setBackground(rounded(pillFill(ms), pillFill(ms), 999, 1));
        pill.setContentDescription("r180_latency " + relay);
        card.addView(pill);
        if (removable) {
            Button remove = flatButton("删除");
            remove.setContentDescription("r180_remove " + relay);
            remove.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) {
                    custom.remove(relay);
                    if (relay.equals(selected)) selected = RelayChoice.DEFAULT;
                    saveList();
                    render();
                }
            });
            card.addView(remove);
        }
        card.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                selected = relay;
                render();
            }
        });
    }

    private void addRelay() {
        final String relay;
        try {
            relay = RelayChoice.normalize(input.getText().toString());
        } catch (IllegalArgumentException e) {
            inputError.setText(e.getMessage());
            inputError.setVisibility(View.VISIBLE);
            return;
        }
        inputError.setVisibility(View.GONE);
        input.setText("");
        if (!custom.contains(relay)) custom.add(relay);
        selected = relay;
        saveList();
        latency.put(relay, RelayChoice.PENDING);
        render();
        measure(relay, generation);
    }

    private void saveList() {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_CUSTOM, RelayChoice.encodeList(custom)).apply();
    }

    private void apply() {
        String before = selected(this);
        getSharedPreferences(PREFS, MODE_PRIVATE).edit().putString(KEY_SELECTED, selected).apply();
        ShellDiag.event(this, "relay.selected", "from", before, "to", selected,
            "latency_ms", RelayChoice.DEFAULT.equals(selected) ? fastestPublic() : latency.get(selected));
        if (!before.equals(selected) && NexusVpnService.isVpnRunning()) {
            startService(new Intent(this, NexusVpnService.class).setAction(NexusVpnService.ACTION_RELAY));
            Toast.makeText(this, "已切换到 " + RelayChoice.displayName(selected) + "，VPN 正在重连", Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this, "已选 " + RelayChoice.displayName(selected), Toast.LENGTH_SHORT).show();
        }
        finish();
    }

    private void measureAll() {
        final int gen = ++generation;
        for (int i = 0; i < publicLatency.length; i++) publicLatency[i] = RelayChoice.PENDING;
        for (String relay : custom) latency.put(relay, RelayChoice.PENDING);
        render();
        for (int i = 0; i < RelayChoice.PUBLIC.length; i++) {
            final int index = i;
            worker.execute(new Runnable() {
                @Override public void run() {
                    final long ms = probe(RelayChoice.PUBLIC[index][1]);
                    main.post(new Runnable() {
                        @Override public void run() {
                            if (gen != generation) return;
                            publicLatency[index] = ms;
                            render();
                        }
                    });
                }
            });
        }
        for (String relay : custom) measure(relay, gen);
    }

    private void measure(final String relay, final int gen) {
        worker.execute(new Runnable() {
            @Override public void run() {
                final long ms = probe(relay);
                main.post(new Runnable() {
                    @Override public void run() {
                        if (gen != generation || !custom.contains(relay)) return;
                        latency.put(relay, ms);
                        render();
                    }
                });
            }
        });
    }

    /** 测几次 GET /ping，取成功的中位数（包括建连）；都失败是 DOWN。 */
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
                // 明文中继：应用的网络安全配置不许 HttpURLConnection 走明文，这里直接用套接字发一个 GET。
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

    private int pillFill(long ms) {
        switch (RelayChoice.level(ms)) {
            case "good": return 0xFFDCF5E8;
            case "ok": return 0xFFFFF1D6;
            case "slow": return 0xFFFFE2C2;
            case "down": return 0xFFFFDAD6;
            default: return 0xFFE6E8EC;
        }
    }

    private int pillInk(long ms) {
        switch (RelayChoice.level(ms)) {
            case "good": return 0xFF14663C;
            case "ok": return 0xFF8A4700;
            case "slow": return 0xFF8A4700;
            case "down": return 0xFFBA1A1A;
            default: return COLOR_MUTED;
        }
    }

    private LinearLayout card(LinearLayout parent) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(12), dp(10), dp(12), dp(10));
        card.setBackground(rounded(COLOR_CARD, COLOR_BORDER, 14, 1));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(10);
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
