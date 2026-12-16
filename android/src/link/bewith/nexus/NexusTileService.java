package link.bewith.nexus;

import android.app.PendingIntent;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.os.Build;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

/**
 * 下拉快捷开关（R197）：在系统下拉的快捷设置里一键连接 / 断开 Nexus。
 *
 * 显示什么、点按做什么都由核心给出（{@code NexusCore.nativeQuickTile}），这里只收集事实、画图块、执行。
 * 点按：已授权时直接启动 VPN；运行中（含连接中）时停止；没有 VPN 授权时打开授权页，同意后启动。
 * 锁屏时断开或授权要先解锁；长按由系统打开 Nexus 首页（清单里 MainActivity 的 QS_TILE_PREFERENCES）。
 */
public class NexusTileService extends TileService {
    private static final String TAG = "nexus";
    /** 用户是否已把图块加进快捷设置（首页据此隐藏「添加到下拉快捷开关」）。 */
    static final String TILE_ADDED = "quick_tile_added";

    private final NexusVpnService.StateListener stateListener = new NexusVpnService.StateListener() {
        @Override
        public void onVpnStateChanged(int state, long changedAtMs) {
            refresh();
        }
    };
    private final Runnable statusListener = new Runnable() {
        @Override
        public void run() {
            refresh();
        }
    };

    @Override
    public void onTileAdded() {
        NexusVpnService.settings(this).edit().putBoolean(TILE_ADDED, true).apply();
        ShellDiag.event(this, "quick_tile.added");
        refresh();
    }

    @Override
    public void onTileRemoved() {
        NexusVpnService.settings(this).edit().putBoolean(TILE_ADDED, false).apply();
        ShellDiag.event(this, "quick_tile.removed");
    }

    @Override
    public void onStartListening() {
        NexusVpnService.addStateListener(stateListener);
        NexusVpnService.addStatusListener(statusListener);
        refresh();
    }

    @Override
    public void onStopListening() {
        NexusVpnService.removeStateListener(stateListener);
        NexusVpnService.removeStatusListener(statusListener);
    }

    @Override
    public void onClick() {
        final JSONObject view = currentView();
        final String click = view.optString("click", "consent");
        ShellDiag.event(this, "quick_tile.click", "click", click, "locked", isLocked());
        Runnable run = new Runnable() {
            @Override
            public void run() {
                perform(click);
            }
        };
        if (view.optBoolean("unlock_first") && isLocked()) {
            unlockAndRun(run);
        } else {
            run.run();
        }
    }

    private void perform(String click) {
        if ("stop".equals(click)) {
            try {
                startService(new Intent(this, NexusVpnService.class).setAction(NexusVpnService.ACTION_STOP));
            } catch (RuntimeException e) {
                Log.w(TAG, "快捷开关：停止 VPN 失败", e);
            }
        } else if ("start".equals(click) && VpnService.prepare(this) == null) {
            try {
                startForegroundService(new Intent(this, NexusVpnService.class).setAction(NexusVpnService.ACTION_START));
            } catch (RuntimeException e) {
                // 个别系统不许从后台拉起前台服务：改由前台的小页面启动。
                Log.w(TAG, "快捷开关：后台启动被系统拒绝，改从前台启动", e);
                openStarter();
            }
        } else {
            openStarter();
        }
        refresh();
    }

    /** 打开不可见的启动页：需要时弹系统 VPN 授权，同意后启动，然后自己关掉。 */
    @SuppressWarnings("deprecation")
    private void openStarter() {
        Intent intent = new Intent(this, QuickTileActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT));
        } else {
            startActivityAndCollapse(intent);
        }
    }

    private JSONObject currentView() {
        try {
            JSONObject facts = new JSONObject()
                .put("service", serviceName(NexusVpnService.getVpnState()))
                .put("others", NexusVpnService.lastOthers())
                .put("online", NexusVpnService.lastOnline())
                .put("vpn_permission", VpnService.prepare(this) == null)
                .put("locked", isLocked() && isSecure());
            String last = NexusVpnService.lastStatusState();
            if (last != null) {
                facts.put("last_state", last);
            }
            return new JSONObject(NexusCore.nativeQuickTile(facts.toString()));
        } catch (JSONException | RuntimeException e) {
            Log.w(TAG, "快捷开关：状态计算失败", e);
            return new JSONObject();
        }
    }

    static String serviceName(int state) {
        if (state == NexusVpnService.STATE_CONNECTED) return "connected";
        if (state == NexusVpnService.STATE_CONNECTING) return "connecting";
        return "disconnected";
    }

    private void refresh() {
        Tile tile = getQsTile();
        if (tile == null) {
            return;
        }
        JSONObject view = currentView();
        tile.setState("active".equals(view.optString("state")) ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
        tile.setLabel(view.optString("label", "Nexus"));
        tile.setIcon(Icon.createWithResource(this, getResources().getIdentifier("ic_stat_nexus", "drawable", getPackageName())));
        String subtitle = view.optString("subtitle");
        if (Build.VERSION.SDK_INT >= 29) {
            tile.setSubtitle(subtitle);
        }
        if (Build.VERSION.SDK_INT >= 30) {
            tile.setStateDescription(subtitle);
        }
        tile.setContentDescription(view.optString("description", "Nexus"));
        tile.updateTile();
    }
}
