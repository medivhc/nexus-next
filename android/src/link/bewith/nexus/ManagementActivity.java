package link.bewith.nexus;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.Toast;
import java.io.IOException;

/** Compatibility entry for notification deep links; normal navigation lives in MainActivity. */
public final class ManagementActivity extends Activity {
    static final String EXTRA_SECTION = "section";
    private ManagementPane pane;

    @Override
    protected void onCreate(Bundle state) {
        NexusTheme.apply(this);
        super.onCreate(state);
        try {
            String dir = new NetworkProfiles(getFilesDir().toPath()).activeSelection().dataDir.toString();
            pane = new ManagementPane(this, dir, new Runnable() {
                @Override public void run() { ManagementActivity.this.finish(); }
            });
        } catch (IOException e) {
            Toast.makeText(this, "无法读取当前网络身份", Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        setContentView(pane.view());
        open(getIntent());
    }

    private void open(Intent intent) {
        String section = intent == null ? null : intent.getStringExtra(EXTRA_SECTION);
        if (pane == null) return;
        ApprovalNotifier.pollSoon();
        PolicyNotifier.pollSoon();
        // R139：从“有问题要问你”通知打开时到「agent 提问」页（页面读 #questions）。
        if ("confirm".equals(section) || "enrollment".equals(section) || "questions".equals(section)
                || "sensors".equals(section)) {
            pane.open(section);
        } else if ("inbox".equals(section)) {
            // R140：审批与提问通知点进来落在收件箱（只有收件箱与 agent 提问两个页面）。
            pane.open("mobile-inbox");
        } else {
            pane.open("devices");
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (pane == null) return;
        ApprovalNotifier.pollSoon();
        PolicyNotifier.pollSoon();
        String section = intent.getStringExtra(EXTRA_SECTION);
        if ("confirm".equals(section)) {
            pane.view().evaluateJavascript("location.hash = 'confirm'", null);
        } else if ("questions".equals(section)) {
            pane.view().evaluateJavascript("location.hash = 'questions'", null);
        } else if ("sensors".equals(section)) {
            pane.view().evaluateJavascript("location.hash = 'sensors'", null);
        } else if ("inbox".equals(section)) {
            pane.view().evaluateJavascript(
                "if (location.hash === '#inbox' || location.hash === '#mobile-inbox') {"
                    + " window.dispatchEvent(new Event('nexus-pane-activate')); } else { location.hash = 'inbox'; }", null);
        } else if ("enrollment".equals(section)) {
            pane.view().evaluateJavascript(
                "if (location.hash === '#enrollment') { location.reload(); } else { location.hash = 'enrollment'; }", null);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (pane != null) pane.syncTheme();
        ApprovalNotifier.pollSoon();
        PolicyNotifier.pollSoon();
    }

    @Override
    protected void onDestroy() {
        if (pane != null) pane.destroy();
        super.onDestroy();
    }
}
