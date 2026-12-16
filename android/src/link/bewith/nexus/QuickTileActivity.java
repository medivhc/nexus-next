package link.bewith.nexus;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.Toast;

/**
 * 下拉快捷开关（R197）的不可见启动页：不导出，只由 {@link NexusTileService} 打开。
 * 还没有 VPN 授权时弹出系统授权框，同意后启动 VPN；已授权时直接启动。做完就关掉，不停留在任何页面上。
 */
public class QuickTileActivity extends Activity {
    private static final int REQUEST_VPN = 1;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        if (savedInstanceState != null) {
            return; // 授权框还开着时被重建：等它的结果。
        }
        Intent consent = VpnService.prepare(this);
        if (consent == null) {
            start();
            return;
        }
        try {
            startActivityForResult(consent, REQUEST_VPN);
        } catch (RuntimeException e) {
            Toast.makeText(this, "无法打开 VPN 授权，请在 Nexus 里点「启动 VPN」", Toast.LENGTH_LONG).show();
            finish();
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (request != REQUEST_VPN) {
            return;
        }
        if (result == RESULT_OK) {
            start();
        } else {
            Toast.makeText(this, "没有 VPN 授权，Nexus 未连接", Toast.LENGTH_SHORT).show();
            finish();
        }
    }

    private void start() {
        ShellDiag.event(this, "quick_tile.start_from_activity");
        startForegroundService(new Intent(this, NexusVpnService.class).setAction(NexusVpnService.ACTION_START));
        finish();
    }
}
