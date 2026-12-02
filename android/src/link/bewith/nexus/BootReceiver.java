package link.bewith.nexus;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.util.Log;

/**
 * 开机自启（R147）：只有用户上次开着 VPN（VPN_ENABLED 为 true）且已经授权过 VPN 时才启动；
 * 开机广播里不能弹授权框，没授权时什么都不做。是否启动由核心判断（NexusCore.nativeShouldAutoStart）。
 */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null || !Intent.ACTION_BOOT_COMPLETED.equals(intent.getAction())) {
            return;
        }
        if (!NexusCore.nativeShouldAutoStart("boot", NexusVpnService.vpnEnabledPref(context))) {
            return;
        }
        if (VpnService.prepare(context) != null) {
            Log.w("nexus", "开机自启跳过：VPN 还没有授权，请打开 Nexus 手动启动");
            return;
        }
        Intent start = new Intent(context, NexusVpnService.class).setAction(NexusVpnService.ACTION_BOOT);
        try {
            context.startForegroundService(start);
        } catch (RuntimeException e) {
            Log.w("nexus", "开机自启失败", e);
        }
    }
}
