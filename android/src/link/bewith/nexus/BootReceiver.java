package link.bewith.nexus;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.util.Log;

/**
 * 开机与应用升级后自启（R147）：只有用户上次开着 VPN（VPN_ENABLED 为 true）且已经授权过 VPN 时才启动；
 * 广播里不能弹授权框，没授权时什么都不做。是否启动由核心判断（NexusCore.nativeShouldAutoStart）。
 * 升级（MY_PACKAGE_REPLACED）会结束原进程和 VPN，不处理的话用户升级后 VPN 不会回来。
 */
public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        String action = intent == null ? null : intent.getAction();
        String trigger;
        if (Intent.ACTION_BOOT_COMPLETED.equals(action)) {
            trigger = "boot";
        } else if (Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            trigger = "upgrade";
        } else {
            return;
        }
        if (!NexusCore.nativeShouldAutoStart(trigger, NexusVpnService.vpnEnabledPref(context))) {
            return;
        }
        if (VpnService.prepare(context) != null) {
            Log.w("nexus", "自启跳过（" + trigger + "）：VPN 还没有授权，请打开 Nexus 手动启动");
            return;
        }
        Log.i("nexus", "自启（" + trigger + "）");
        Intent start = new Intent(context, NexusVpnService.class)
            .setAction(NexusVpnService.ACTION_BOOT)
            .putExtra(NexusVpnService.EXTRA_AUTO_TRIGGER, trigger);
        try {
            context.startForegroundService(start);
        } catch (RuntimeException e) {
            Log.w("nexus", "自启失败（" + trigger + "）", e);
        }
    }
}
