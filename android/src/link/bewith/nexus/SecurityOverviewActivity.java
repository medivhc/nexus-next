package link.bewith.nexus;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.IOException;
import java.text.DateFormat;
import java.util.Date;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/** Local, read-only view of Agent approvals and Vault aggregate metadata. */
public final class SecurityOverviewActivity extends Activity {
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private TextView approvalStatus;
    private LinearLayout approvalList;
    private TextView vaultSummary;
    private Button refresh;
    private boolean visible;
    private int generation;
    private long shownSession;
    private boolean partial;
    private JSONArray displayed = new JSONArray();
    private final Runnable sync = new Runnable() {
        @Override public void run() { readSnapshot(); }
    };
    private final Runnable expire = new Runnable() {
        @Override public void run() { renderApprovals(); }
    };
    private final NexusVpnService.StateListener stateListener = new NexusVpnService.StateListener() {
        @Override public void onVpnStateChanged(int state, long changedAtMs) {
            if (!visible) return;
            generation++;
            clear();
            refresh.setEnabled(true);
            main.removeCallbacks(sync);
            if (NexusVpnService.isVpnRunning()) main.post(sync);
        }
    };

    private static native String nativeVaultSummary(String dataDir);

    @Override protected void onCreate(Bundle state) {
        NexusTheme.apply(this);
        super.onCreate(state);
        // Agent reasons/resource labels are private, even though no secret material is shown.
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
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

        title(content, "Agent 待审批");
        TextView hint = new TextView(this);
        hint.setText("这里只查看 Agent 请求，不是设备入网。需要裁决时，请核对系统审批通知。");
        content.addView(hint);
        approvalStatus = new TextView(this);
        approvalStatus.setContentDescription("m7_agent_status");
        content.addView(approvalStatus);
        approvalList = new LinearLayout(this);
        approvalList.setOrientation(LinearLayout.VERTICAL);
        content.addView(approvalList);

        Button signedApproval = new Button(this);
        signedApproval.setText("签名审批（本人签名确认）");
        signedApproval.setContentDescription("r137_signed_open");
        signedApproval.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new android.content.Intent(SecurityOverviewActivity.this, SignedApprovalActivity.class));
            }
        });
        content.addView(signedApproval);

        title(content, "Vault 只读摘要");
        vaultSummary = new TextView(this);
        vaultSummary.setContentDescription("m7_vault_summary");
        content.addView(vaultSummary);
        refresh = new Button(this);
        refresh.setText("刷新");
        refresh.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { readSnapshot(); }
        });
        content.addView(refresh);
        setContentView(scroll);
    }

    private void title(LinearLayout section, String name) {
        TextView label = new TextView(this);
        label.setText(name);
        label.setTextSize(20);
        if (android.os.Build.VERSION.SDK_INT >= 28) label.setAccessibilityHeading(true);
        section.addView(label);
    }

    @Override protected void onResume() {
        super.onResume();
        visible = true;
        NexusVpnService.addStateListener(stateListener);
        readSnapshot();
    }

    @Override protected void onPause() {
        super.onPause();
        visible = false;
        NexusVpnService.removeStateListener(stateListener);
        generation++;
        main.removeCallbacks(sync);
        clear();
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private void clear() {
        displayed = new JSONArray();
        partial = false;
        shownSession = 0;
        main.removeCallbacks(expire);
        approvalList.removeAllViews();
        approvalStatus.setText("待审批状态未读取");
        vaultSummary.setText("摘要未读取");
    }

    private String activePath() {
        try {
            return new NetworkProfiles(getFilesDir().toPath()).activeSelection().dataDir.toString();
        } catch (IOException e) {
            return null;
        }
    }

    private void readSnapshot() {
        if (!visible) return;
        main.removeCallbacks(sync);
        final int attempt = ++generation;
        final long session = NexusVpnService.getConnectedAtMs();
        final String dataDir = activePath();
        clear();
        if (session == 0 || dataDir == null || !NexusVpnService.isVpnRunning()) {
            approvalStatus.setText("请先连接当前网络");
            refresh.setEnabled(true);
            return;
        }
        refresh.setEnabled(false);
        approvalStatus.setText("正在读取待审批");
        vaultSummary.setText("正在读取本机摘要");
        worker.execute(new Runnable() {
            @Override public void run() {
                // nativeApprovalList also loads the shared JNI library via NexusCore.
                final JSONObject approvals = parse(NexusCore.nativeApprovalList(dataDir));
                final JSONObject vault = parse(nativeVaultSummary(dataDir));
                main.post(new Runnable() {
                    @Override public void run() {
                        if (!visible || generation != attempt) return;
                        refresh.setEnabled(true);
                        if (!NexusVpnService.isVpnRunning()
                                || session != NexusVpnService.getConnectedAtMs()
                                || !dataDir.equals(activePath())) {
                            clear();
                            return;
                        }
                        shownSession = session;
                        JSONArray entries = approvals.optJSONArray("approvals");
                        if (approvals.optBoolean("ok") && entries != null) {
                            displayed = entries;
                            JSONArray unreachable = approvals.optJSONArray("unreachable");
                            partial = unreachable != null && unreachable.length() > 0;
                            renderApprovals();
                        } else {
                            approvalStatus.setText("暂时无法读取 Agent 待审批");
                        }
                        int count = vault.optInt("count", -1);
                        if (vault.optBoolean("ok") && count >= 0) {
                            long latest = vault.optLong("latest_update_ms", 0);
                            vaultSummary.setText("本机可见条目：" + count + (latest > 0
                                ? " · 最近更新 " + formatTime(latest) : ""));
                        } else {
                            vaultSummary.setText("暂时无法读取 Vault 摘要");
                        }
                    }
                });
            }
        });
    }

    private void renderApprovals() {
        main.removeCallbacks(expire);
        approvalList.removeAllViews();
        if (!visible || shownSession != NexusVpnService.getConnectedAtMs()) return;
        long now = System.currentTimeMillis();
        long nextExpiry = Long.MAX_VALUE;
        int count = 0;
        for (int i = 0; i < displayed.length(); i++) {
            JSONObject row = displayed.optJSONObject(i);
            if (row == null || row.optLong("deadline_ms", 0) <= now) continue;
            long deadline = row.optLong("deadline_ms");
            nextExpiry = Math.min(nextExpiry, deadline);
            TextView item = new TextView(this);
            item.setText(row.optString("title", "Agent 请求") + "\n"
                + row.optString("text") + "\n截止 " + formatTime(deadline) + "\n");
            approvalList.addView(item);
            count++;
        }
        String status = count == 0 ? "本次未查到待审批的 Agent 请求" : "本次待审批：" + count + " 条";
        approvalStatus.setText(status + (partial ? " · 有设备未响应，列表可能不完整" : ""));
        if (nextExpiry != Long.MAX_VALUE) {
            main.postDelayed(expire, Math.min(60_000L, Math.max(1L, nextExpiry - now)));
        }
    }

    private static String formatTime(long time) {
        return DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(new Date(time));
    }

    private static JSONObject parse(String value) {
        try {
            return new JSONObject(value == null ? "{}" : value);
        } catch (JSONException e) {
            return new JSONObject();
        }
    }
}
