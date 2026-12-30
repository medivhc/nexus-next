package link.bewith.nexus;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.DialogInterface;
import android.content.ComponentName;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.Configuration;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.Uri;
import android.os.Build;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import android.widget.Toast;
import java.io.File;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Nexus Next Android 客户端（N1 / N2 完整操作闭环）：
 * 原生底栏固定为总览、设备终端、分流规则、诊断、安全设置。
 *
 * 兼容自动化测试：经 {@code .Automation} 入口（只有 adb shell 等持有 DUMP 权限的调用方能用）传入
 * name/relay/discovery/power_mode/action=stop 时保留既有自动启停行为；从图标或其他应用进来的这些参数一律忽略。
 */
public class MainActivity extends Activity {
    private static final int REQUEST_VPN = 1;
    /** Android 13 起发通知要用户同意（M12.3 审批通知）。 */
    private static final int REQUEST_NOTIFY = 2;
    private static final int REQUEST_APP_LIST = 7;
    private static final long REFRESH_MS = 2000;

    // 主题 token 统一来自 NexusTheme.Palette（对齐 docs/design/DESIGN.md）；
    // 保留这些字段别名以最小化既有绘制代码的改动面。
    private boolean night;
    private int COLOR_BG;
    private int COLOR_CARD;
    private int COLOR_PRIMARY;
    private int COLOR_DANGER;
    private int COLOR_SUCCESS;
    private int COLOR_WARN;
    private int COLOR_MUTED;
    private int COLOR_TEXT;
    private int COLOR_BORDER;
    private int navSelected;
    private int navInk;

    /** 从统一主题调色板刷新所有颜色字段；主题偏好变化时调用。 */
    private void applyPalette(NexusTheme.Palette p) {
        night = p.night;
        COLOR_BG = p.canvas;
        COLOR_CARD = p.card;
        COLOR_PRIMARY = p.primary;
        COLOR_DANGER = p.danger;
        COLOR_SUCCESS = p.success;
        COLOR_WARN = p.warn;
        COLOR_MUTED = p.textSecondary;
        COLOR_TEXT = p.text;
        COLOR_BORDER = p.border;
        navSelected = p.navSelected;
        navInk = p.navInk;
    }

    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private String held = "";
    private boolean renew;
    private boolean busy;
    private int currentTab = 0;
    private String powerMode = "balanced";
    private Bundle launchExtras;
    private File networkDataDir;
    private boolean selectingNetwork;
    // Only read/written on the main thread. Survives activity recreation during native enrollment.
    private static boolean enrollingNetwork;
    private String lastOnlineSummary = "";
    /** R196：首页测量面板。 */
    private View latencyDotView;
    private TextView latencyValue;
    private TextView latencyCaption;
    private TextView throughputValue;
    private TextView throughputCaption;
    private Button speedTestButton;
    private int speedStatus = SpeedPanel.IDLE;
    private String speedError = "";
    private static final String SPEED_PREFS = "nexus_speedtest";
    private String lastJoinStateLabel = "";
    private String logFilterMode = "core";
    /** R251：首页「添加到下拉快捷开关」。 */
    private Button quickTileButton;
    private final NexusVpnService.StateListener vpnStateListener = new NexusVpnService.StateListener() {
        @Override
        public void onVpnStateChanged(int state, long changedAtMs) {
            if (isFinishing() || isDestroyed()) {
                return;
            }
            updateVpnCardUi();
            if (state == NexusVpnService.STATE_CONNECTED) {
                tick();
            }
        }
    };

    private final Runnable ticker = new Runnable() {
        @Override
        public void run() {
            tick();
        }
    };

    // 底部导航与页面容器（阶段 2 新 IA：连接 / 设备 / 路由 / 安全 / 诊断）
    // 常量语义名不变，仅安全/诊断的相对位置对调；tab_0..tab_4 contentDescription 保持稳定。
    private static final int HOME = 0, DEVICES = 1, ROUTES = 2, SECURITY = 3, DIAGNOSTICS = 4;
    private static final String[] TAB_LABELS = {"连接", "设备", "路由", "安全", "诊断"};
    private final View[] tabPages = new View[TAB_LABELS.length];
    private final Button[] tabButtons = new Button[TAB_LABELS.length];
    private final ManagementPane[] managementPanes = new ManagementPane[TAB_LABELS.length];
    private View appRoutesPage;
    private View localRulesPage;
    private Button appsSegment;
    private Button rulesSegment;
    /** 阶段 2：右上角设置面板（承载低频系统配置）。 */
    private View settingsPage;
    private Button proxySegment;
    private boolean showingProxy;
    private FrameLayout securityContent;
    private FrameLayout routeManagement;
    private FrameLayout diagnosticManagement;
    private ManagementPane routePane;
    private ManagementPane diagnosticPane;
    private boolean showingRules;
    private TextView pageSubtitle;

    // Tab 0：首页控件
    private TextView vpnBadge;
    private TextView headerVpnState;
    private LinearLayout savedNetworkRows;
    private TextView vpnSubtext;
    private TextView proxyEngineStatusText;
    // R153：当前生效的策略版本与管理来源（首页、应用分流页同一行）与提醒开关
    private Button pendingEnrollmentHome;
    private Button pendingPolicyHome;
    private Button topologyHome;
    private String topologySummary = "";
    private long topologySession;
    private TextView policyBannerHome;
    private TextView policyBannerApps;
    private CheckBox policyNoticeSwitch;
    private Button vpnToggleButton;
    private Button btnModeBalanced;
    private Button btnModePowerSave;
    private Button btnModeRealtime;
    private TextView modeHint;
    private TextView batteryStatusText;
    private TextView notifyPermStatusText;
    private Button batteryOptimizeButton;
    private TextView title;
    private TextView message;
    private TextView shortCode;
    private LinearLayout shortCodeActionsRow;
    private Button copyShortCodeBtn;
    private Button copyApproveCmdBtn;
    private ImageView qr;
    private TextView longCode;
    private Button copyLongCodeBtn;
    private Button renewButton;
    /** 入网卡片底部的「中继」入口（R180）。 */
    private Button relayButton;
    /** 「离开这个网络并重新加入」（R181）。 */
    private Button leaveButton;
    private static final String PREF_REJOIN_START = "rejoin_autostart";
    private TextView devices;
    private NetworkProfiles.Profile selectedNetwork;

    // Tab 1：应用分流控件（R167、R168）
    private EditText appSearchInput;
    private LinearLayout appListContainer;
    private TextView appSummaryText;
    private LinearLayout appRestrictBanner;
    private TextView appRestrictText;
    private Button appGrantBtn;
    private final Button[] appFilterChips = new Button[3];
    /** -1：有设置时默认「已设置」，否则「全部应用」。 */
    private int appFilter = -1;
    private final List<AppRouting.App> allApps = new ArrayList<>();
    private final Set<String> selectedBypass = new HashSet<>();
    private final Map<String, String> configuredAppRoutes = new TreeMap<>();
    private final List<AppRouting.Peer> lastPeers = new ArrayList<>();
    private boolean appsLoaded = false;
    private boolean appListRestricted = false;
    private boolean vendorPermissionDefined = false;
    private final ExecutorService appLoader = Executors.newSingleThreadExecutor();
    private static final String PEER_NAMES_PREF = "app_route_peer_names";
    private static final String SOCKS5_UPSTREAMS_PREF = "socks5_upstreams";
    private LinearLayout socksListContainer;
    private TextView socksTitle;

    // Tab 2：规则管理控件
    private TextView rulesCountText;
    private LinearLayout rulesListContainer;
    private EditText importViaInput;
    private EditText importSocks5Input;
    private EditText importYamlInput;
    private TextView importReportText;

    // Tab 3：诊断控件
    private TextView healthCheckResultText;
    private Button btnLogCore;
    private Button btnLogWarn;
    private Button btnLogError;
    private Button btnLogAll;
    private EditText explainInput;
    private TextView explainResultText;
    private EditText dnsProbeInput;
    private TextView dnsProbeResultText;
    private TextView auditResultText;
    private TextView flowEventsText;
    private TextView daemonLogText;


    @Override
    protected void onCreate(Bundle state) {
        NexusTheme.Palette palette = NexusTheme.apply(this);
        applyPalette(palette);
        super.onCreate(state);
        BackupTransaction.RecoveryResult recovery = BackupAndroid.recover(this);
        if ("blocked".equals(recovery.state)) {
            Toast.makeText(this, recovery.message == null || recovery.message.isEmpty()
                ? BackupTransaction.ROLLBACK_FAILED_MESSAGE : recovery.message, Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        try {
            NetworkProfiles.Selection selection = new NetworkProfiles(getFilesDir().toPath()).activeSelection();
            networkDataDir = selection.dataDir.toFile();
            selectedNetwork = selection.profile;
        } catch (IOException e) {
            Toast.makeText(this, "无法读取当前网络身份，未加载其他网络", Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        loadSavedPowerMode();
        // R298：首次启动/升级在这里完成一次性连接设置迁移或默认注入，再显示入口摘要。
        currentConnectionSettings();
        buildRootUi();
        if (state != null) {
            setRuleSection(state.getBoolean("rule_section"));
            showingProxy = state.getBoolean("proxy_section");
            int restored = state.getInt("main_tab", HOME);
            if (restored >= HOME && restored < TAB_LABELS.length) switchTab(restored);
        }
        handleIncomingIntent(getIntent(), true);
        android.content.SharedPreferences prefs = getSharedPreferences(RelayPickerActivity.PREFS, MODE_PRIVATE);
        if (prefs.getBoolean(PREF_REJOIN_START, false)) {
            prefs.edit().putBoolean(PREF_REJOIN_START, false).apply();
            requestStartVpn(false);
        }
    }

    /** R181：离开当前网络并换名字重新加入。先停 VPN，等它完全退出，再换成新的空身份并重新启动。 */
    private void confirmLeaveAndRejoin() {
        if (new File(networkDataDir, "root_key.bin").exists()) {
            new AlertDialog.Builder(this).setTitle("不能离开这个网络")
                .setMessage("这台手机持有网络的根密钥（它是建网的设备），离开会让整个网络失去管理设备。")
                .setPositiveButton("知道了", null).show();
            return;
        }
        final EditText nameInput = new EditText(this);
        styleInput(nameInput);
        nameInput.setSingleLine(true);
        nameInput.setHint("新名字");
        nameInput.setContentDescription("r181_name");
        String current = selectedNetwork != null && !selectedNetwork.deviceName.isEmpty() ? selectedNetwork.deviceName
            : Build.MODEL == null ? "phone" : Build.MODEL.toLowerCase().replaceAll("[^a-z0-9-]", "-");
        nameInput.setText(current);
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);
        TextView help = new TextView(this);
        help.setText("会停止 VPN，换一个新的本机身份，再显示新的加入码。旧身份不会再用；管理员可以用 nexus device revoke 清掉旧记录。"
            + "\n\n新名字（管理设备批准时看到的名字）：");
        help.setTextColor(COLOR_MUTED);
        box.addView(help);
        box.addView(nameInput);
        new AlertDialog.Builder(this).setTitle("离开这个网络并重新加入")
            .setView(box)
            .setNegativeButton("取消", null)
            .setPositiveButton("离开并重新加入", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                    String name = nameInput.getText().toString().trim();
                    if (name.isEmpty() || name.length() > 64) {
                        showVpnNote("名字不能为空，最长 64 个字。");
                        return;
                    }
                    leaveAndRejoin(name);
                }
            }).show();
    }

    private void leaveAndRejoin(final String name) {
        if (enrollingNetwork || selectingNetwork) {
            showVpnNote("请等其他网络操作完成后再试。");
            return;
        }
        final String expected = selectedNetwork == null ? NetworkProfiles.LEGACY : selectedNetwork.id;
        enrollingNetwork = true;
        ShellDiag.event(this, "network.leave", "profile", expected);
        stopVpn();
        showVpnNote("正在停止 VPN 并换新身份…");
        worker.execute(new Runnable() {
            @Override
            public void run() {
                String error = null;
                // 等 VPN 与核心完全退出（最多 20 秒），否则核心还拿着旧目录。
                for (int i = 0; i < 100 && NexusVpnService.enrollmentLocalBlockReason() != null
                        && Build.VERSION.SDK_INT >= 29; i++) {
                    try { Thread.sleep(200); } catch (InterruptedException e) { return; }
                }
                if (Build.VERSION.SDK_INT >= 29 && NexusVpnService.enrollmentLocalBlockReason() != null) {
                    error = "VPN 还没完全停下，没有换身份。稍后再试。";
                } else {
                    try {
                        new NetworkProfiles(getFilesDir().toPath()).rejoinFresh(expected, name);
                    } catch (IOException e) {
                        error = "没有换身份：" + (e.getMessage() != null && e.getMessage().contains("root key")
                            ? "这台持有根密钥" : "请确认没有进行中的入网申请");
                    }
                }
                final String failed = error;
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        enrollingNetwork = false;
                        if (failed != null) {
                            showVpnNote(failed);
                            return;
                        }
                        ShellDiag.event(MainActivity.this, "network.rejoin", "name", name);
                        getSharedPreferences(RelayPickerActivity.PREFS, MODE_PRIVATE).edit()
                            .putBoolean(PREF_REJOIN_START, true).apply();
                        recreate();
                    }
                });
            }
        });
    }

    @Override
    protected void onSaveInstanceState(Bundle state) {
        state.putInt("main_tab", currentTab);
        state.putBoolean("rule_section", showingRules);
        state.putBoolean("proxy_section", showingProxy);
        super.onSaveInstanceState(state);
    }

    @Override
    public void onBackPressed() {
        if (currentTab != HOME) switchTab(HOME);
        else super.onBackPressed();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (networkDataDir == null) return;
        setIntent(intent);
        handleIncomingIntent(intent, false);
    }

    private void handleIncomingIntent(Intent intent, boolean isInitialCreate) {
        if (intent != null && Intent.ACTION_VIEW.equals(intent.getAction()) && intent.getData() != null) {
            String supplied = intent.getDataString();
            // Never resume or publish an untrusted invite merely by opening a link.
            intent.setData(null);
            String invite = NetworkInviteLink.parse(supplied);
            if (invite != null) {
                switchTab(HOME);
                displayNetworkInvitePreview(invite);
            } else {
                showVpnNote("不是有效的 Nexus 网络邀请链接。");
            }
            return;
        }
        if (intent == null || !fromAutomation(intent)) {
            updateVpnCardUi();
            if (NexusVpnService.isVpnRunning()) {
                tick();
            }
            return;
        }
        if ("stop".equals(intent.getStringExtra("action"))) {
            stopVpn();
            return;
        }
        String extraMode = intent.getStringExtra("power_mode");
        if (extraMode != null && !extraMode.isEmpty()) {
            setPowerMode(extraMode.trim().toLowerCase());
        } else if (intent.hasExtra("multipath")) {
            setPowerMode(intent.getBooleanExtra("multipath", false) ? "realtime" : "balanced");
        }
        if (intent.getExtras() != null) {
            launchExtras = new Bundle(intent.getExtras());
        }
        // 自动化脚本带参数拉起（name/relay/discovery/rendezvous）时自动启动 VPN；
        // 普通用户点图标启动时停留在首页，由用户主动控制启停（如果 VPN 已在运行则直接同步状态）。
        boolean hasAutoStartExtra = intent.hasExtra("name")
            || intent.hasExtra("relay")
            || intent.hasExtra("discovery")
            || intent.hasExtra("rendezvous");
        if (isInitialCreate && hasAutoStartExtra) {
            requestStartVpn(false);
        } else {
            updateVpnCardUi();
            if (NexusVpnService.isVpnRunning()) {
                tick();
            }
        }
    }

    /** 是否经 {@code .Automation} 入口启动（清单里要求 DUMP 权限，第三方应用拿不到）。 */
    private boolean fromAutomation(Intent intent) {
        ComponentName c = intent.getComponent();
        return c != null && (getPackageName() + ".Automation").equals(c.getClassName());
    }

    private void loadSavedPowerMode() {
        String saved = NexusVpnService.readSmallFile(new File(networkDataDir, NexusVpnService.POWER_MODE_FILE)).trim();
        if (!saved.isEmpty()) {
            powerMode = saved;
        } else {
            powerMode = NexusVpnService.getActivePowerMode();
        }
    }

    private void requestStartVpn() {
        requestStartVpn(true);
    }

    private void requestStartVpn(boolean fromUser) {
        if (enrollingNetwork) {
            showVpnNote("请等本次入网核对结束，再启动 VPN。");
            return;
        }
        final Intent consent = VpnService.prepare(this);
        if (consent != null) {
            if (!fromUser) {
                startActivityForResult(consent, REQUEST_VPN);
                return;
            }
            new AlertDialog.Builder(this)
                .setTitle("VPN 权限说明")
                .setMessage("Nexus 需要系统 VPN 权限以建立个人私密网络隧道（虚拟网段 198.18.0.0/16 与 .internal 私有域名解析）。\n\n"
                    + "• 未开启代理引擎或按应用出口时，公网流量继续直连原网络。\n"
                    + "• 随时可在首页一键停止 VPN 或在「应用分流」中排除指定应用。")
                .setNegativeButton("取消", null)
                .setPositiveButton("继续授权", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        startActivityForResult(consent, REQUEST_VPN);
                    }
                })
                .show();
        } else {
            onActivityResult(REQUEST_VPN, RESULT_OK, null);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        if (request != REQUEST_VPN) {
            return;
        }
        if (result != RESULT_OK) {
            show(title, "需要 VPN 授权");
            show(message, "Nexus 通过系统 VPN 接入个人网络与分流规则。请点击上方「启动 VPN」并同意授权。");
            updateVpnCardUi();
            return;
        }
        if (enrollingNetwork) {
            showVpnNote("请等本次入网核对结束，再启动 VPN。");
            return;
        }
        Intent start = new Intent(this, NexusVpnService.class).setAction(NexusVpnService.ACTION_START);
        if (launchExtras != null) {
            start.putExtras(launchExtras);
        }
        start.putExtra("power_mode", powerMode);
        startForegroundService(start);
        askForNotifications();
        updateVpnCardUi();
        main.postDelayed(ticker, 400);
    }

    /** 审批通知（M12.3）要通知权限：VPN 启动后问一次，拒绝也不影响其他功能。 */
    private void askForNotifications() {
        if (Build.VERSION.SDK_INT < 33) {
            return;
        }
        String perm = "android.permission.POST_NOTIFICATIONS";
        if (checkSelfPermission(perm) != android.content.pm.PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {perm}, REQUEST_NOTIFY);
        }
    }

    private ConnectionSettings currentConnectionSettings() {
        File dataDir = networkDataDir == null ? getFilesDir() : networkDataDir;
        SharedPreferences connectionPrefs = getSharedPreferences(ConnectionSettings.PREFS, MODE_PRIVATE);
        SharedPreferences legacyPrefs = getSharedPreferences(RelayPickerActivity.PREFS, MODE_PRIVATE);
        try {
            ConnectionStore.ensureInitialized(connectionPrefs, legacyPrefs, getFilesDir(), dataDir);
        } catch (IOException e) {
            Toast.makeText(this, "初始化连接设置失败，使用临时公共后备", Toast.LENGTH_SHORT).show();
            return ConnectionSettings.publicFallbackOnly();
        }
        ConnectionStore.LoadResult loaded = ConnectionStore.load(connectionPrefs, getFilesDir(), dataDir);
        if (loaded.corrupted) {
            ShellDiag.event(this, "connection.load_failed", "reason", loaded.reason);
            return ConnectionSettings.publicFallbackOnly();
        }
        return loaded.settings;
    }

    private void updateRelayButton() {
        if (relayButton != null) {
            relayButton.setText("中继与碰头：" + currentConnectionSettings().summaryLabel() + "（更改）");
        }
    }

    /** 主题偏好变化时重建：onSaveInstanceState 已保存当前底栏与分段状态。 */
    private void switchTheme(NexusTheme.Mode mode) {
        NexusTheme.setMode(this, mode);
        recreate();
    }

    /** All existing panes, including lazily created secondary panes. */
    private void syncManagementThemes() {
        for (ManagementPane pane : managementPanes) {
            if (pane != null) pane.syncTheme();
        }
        if (routePane != null) routePane.syncTheme();
        if (diagnosticPane != null) diagnosticPane.syncTheme();
    }

    @Override
    public void onConfigurationChanged(Configuration config) {
        super.onConfigurationChanged(config);
        // 仅在 SYSTEM 模式跟随系统深浅色变化；强制浅/深色时不随系统切换。
        if (NexusTheme.followsSystem(this) && night != NexusTheme.resolvedNight(this)) {
            applyPalette(NexusTheme.palette(this));
            recreate();
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (NexusTheme.followsSystem(this) && night != NexusTheme.resolvedNight(this)) {
            applyPalette(NexusTheme.palette(this));
            recreate();
            return;
        }
        syncManagementThemes();
        updateRelayButton();
        updateQuickTileButton();
        refreshSavedNetworkRows();
        if (networkDataDir == null) return;
        NexusVpnService.addStateListener(vpnStateListener);
        updateVpnCardUi();
        if (currentTab == ROUTES && !showingRules && !showingProxy && appsLoaded) {
            // 回到应用时重读列表：从系统设置授权回来（R167）或新装了应用都能马上看到。
            loadInstalledApps();
        }
        if (NexusVpnService.isVpnRunning() || NexusVpnService.getVpnState() == NexusVpnService.STATE_CONNECTING) {
            tick();
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        NexusVpnService.removeStateListener(vpnStateListener);
        main.removeCallbacks(ticker);
    }

    @Override
    protected void onDestroy() {
        for (ManagementPane pane : managementPanes) if (pane != null) pane.destroy();
        if (routePane != null) routePane.destroy();
        if (diagnosticPane != null) diagnosticPane.destroy();
        super.onDestroy();
        main.removeCallbacks(ticker);
        worker.shutdownNow();
        appLoader.shutdownNow();
    }

    private void stopVpn() {
        main.removeCallbacks(ticker);
        startService(new Intent(this, NexusVpnService.class).setAction(NexusVpnService.ACTION_STOP));
        held = "";
        lastOnlineSummary = "";
        lastJoinStateLabel = "";
        hideNetworkViews();
        show(title, "VPN 已停止");
        show(message, "系统已恢复原有网络。随时点击上方「启动 VPN」重新连接，或切换到「应用分流」调整绕过名单。");
        updateVpnCardUi();
        // B-05：延迟补刷一次状态，确保与服务停止状态完全一致。
        main.postDelayed(new Runnable() {
            @Override
            public void run() {
                updateVpnCardUi();
                updateProxyEngineSummaryUi();
            }
        }, 600);
    }

    private void setPowerMode(String mode) {
        mode = MobilePowerController.normalizeRequestedMode(mode);
        powerMode = mode;
        NexusVpnService.writeSmallFile(new File(networkDataDir, NexusVpnService.POWER_MODE_FILE), powerMode);
        if (NexusVpnService.isVpnRunning()) {
            Intent intent = new Intent(this, NexusVpnService.class)
                .setAction(NexusVpnService.ACTION_POWER_MODE)
                .putExtra("power_mode", powerMode);
            startService(intent);
        }
        updatePowerModeUi();
    }

    private void showNetworkProfiles() {
        try {
            NetworkProfiles store = new NetworkProfiles(getFilesDir().toPath());
            NetworkProfiles.Snapshot saved = store.snapshot();
            NetworkProfiles.StagedEnrollment pending = store.pendingEnrollment();
            String[] entries = new String[saved.profiles.size()];
            for (int i = 0; i < entries.length; i++) {
                NetworkProfiles.Profile entry = saved.profiles.get(i);
                String label = entry.networkName.isEmpty() ? "已有网络" : entry.networkName;
                String device = entry.deviceName.isEmpty() ? "" : " · " + entry.deviceName;
                entries[i] = (entry.id.equals(saved.activeId) ? "当前 · " : "") + label + device;
            }
            new AlertDialog.Builder(this).setTitle("已保存的网络")
                .setItems(entries, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        NetworkProfiles.Profile target = saved.profiles.get(which);
                        if (!target.id.equals(saved.activeId)) chooseDisconnectedNetwork(saved.activeId, target);
                    }
                }).setNeutralButton("验证入网邀请", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        showNetworkInvitePreview();
                    }
                })
                .setNegativeButton(pending == null ? null : "放弃待处理申请", pending == null ? null
                    : new DialogInterface.OnClickListener() {
                        @Override
                        public void onClick(DialogInterface dialog, int which) {
                            confirmDiscardEnrollment(pending);
                        }
                    })
                .setPositiveButton(pending == null ? "关闭" : "查看待入网申请", pending == null ? null
                    : new DialogInterface.OnClickListener() {
                        @Override
                        public void onClick(DialogInterface dialog, int which) {
                            runStagedEnrollment(pending, "", "", "");
                        }
                    }).show();
        } catch (IOException e) {
            Toast.makeText(this, "无法读取已保存的网络", Toast.LENGTH_LONG).show();
        }
    }


    private void confirmDiscardEnrollment(NetworkProfiles.StagedEnrollment pending) {
        if (enrollingNetwork || !enrollmentAllowed()) {
            showVpnNote("请先断开 VPN，等入网检查完成后再放弃。");
            return;
        }
        new AlertDialog.Builder(this).setTitle("放弃这台手机的入网申请？")
            .setMessage("删除这次申请在本机的临时身份，不影响已保存的网络。若申请已送达管理员，请对方拒绝；本操作不会撤销远端记录。")
            .setNegativeButton("取消", null)
            .setPositiveButton("放弃申请", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                if (enrollingNetwork || !enrollmentAllowed()) {
                    showVpnNote("状态已改变，请断开后重试。");
                    return;
                }
                enrollingNetwork = true;
                worker.execute(new Runnable() {
                    @Override
                    public void run() {
                    String message;
                    try {
                        requireServiceEnrollmentPermission();
                        boolean cleaned = new NetworkProfiles(getFilesDir().toPath()).discardEnrollment(pending.profile.id);
                        message = cleaned ? "已放弃本机申请。已保存的网络未改动。"
                            : "已放弃本机申请，但临时文件未能全部清理。它不会出现在网络列表。";
                    } catch (IOException | RuntimeException e) {
                        message = "未放弃申请，状态已改变。请重新打开网络列表核对。";
                    }
                    final String result = message;
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                        enrollingNetwork = false;
                        if (!isFinishing() && !isDestroyed()) {
                            refreshSavedNetworkRows();
                            showVpnNote(result);
                        }
                        }
                    });
                    }
                });
                }
            }).show();
    }

    // R122: paste and offline verification never submit enrollment or select a network.
    private void showNetworkInvitePreview() {
        EditText field = new EditText(this);
        styleInput(field);
        field.setHint("粘贴 nxi1- 开头的邀请码");
        field.setContentDescription("preview_network_invite_input");
        field.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        field.setSingleLine(true);
        field.setFilters(new android.text.InputFilter[] { new android.text.InputFilter.LengthFilter(2049) });
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle("验证入网邀请")
            .setMessage("只离线验证签名、有效期和网络身份，不会申请入网。请先确认邀请来自你信任的管理员。")
            .setView(field)
            .setNegativeButton("取消", null)
            .setPositiveButton("验证", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface ignored, int which) {
                    String raw = field.getText().toString();
                    field.setText("");
                    displayNetworkInvitePreview(raw);
                }
            }).create();
        dialog.setOnDismissListener(new DialogInterface.OnDismissListener() {
            @Override
            public void onDismiss(DialogInterface ignored) {
                field.setText("");
            }
        });
        android.view.Window window = dialog.getWindow();
        if (window != null) window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
    }

    private void displayNetworkInvitePreview(String invite) {
        String summary = "不是有效的原始 Nexus 入网邀请码，或邀请已过期。";
        boolean verified = false;
        String expectedNetwork = "";
        String discoveryOrigin = "";
        if (invite.length() <= 2048) {
            try {
                String reply = NexusCore.nativePreviewNetworkInvite(invite);
                JSONObject result = new JSONObject(reply == null ? "{}" : reply);
                if (result.optBoolean("ok")) {
                    JSONObject data = result.getJSONObject("data");
                    expectedNetwork = data.getString("network_id");
                    discoveryOrigin = data.optString("provider_origin", "");
                    if ("null".equals(discoveryOrigin)) discoveryOrigin = "";
                    long expires = data.getLong("expires_at");
                    String time = java.text.DateFormat.getDateTimeInstance().format(new java.util.Date(expires));
                    summary = "网络公钥指纹：" + expectedNetwork + "\n有效至：" + time
                        + (discoveryOrigin.isEmpty() ? "\n没有可用的签名发现服务地址，不能提交。"
                            : "\n发现服务：" + discoveryOrigin)
                        + "\n请先与可信管理员核对。尚未申请入网，当前网络不变。";
                    verified = true;
                }
            } catch (JSONException e) {
                // Never show the invitation or report success on an invalid reply.
            }
        }
        AlertDialog.Builder result = new AlertDialog.Builder(this)
            .setTitle(verified ? "邀请签名有效" : "邀请未通过验证")
            .setMessage(summary)
            .setPositiveButton("知道了", null);
        final String expected = expectedNetwork;
        final String origin = discoveryOrigin;
        if (verified && !expected.isEmpty() && !origin.isEmpty()) {
            result.setNeutralButton("继续申请", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                    confirmNetworkEnrollment(invite, expected, origin);
                }
            });
        }
        result.show();
    }

    private boolean enrollmentAllowed() {
        return !isFinishing() && !isDestroyed() && !selectingNetwork
            && NexusVpnService.enrollmentLocalBlockReason() == null;
    }

    // The Android VPN service checks its own always-on/lockdown status using the public API.
    // Called on the enrollment worker, never on the main thread.
    private void requireServiceEnrollmentPermission() throws IOException {
        java.util.concurrent.CountDownLatch checked = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicReference<String> error = new java.util.concurrent.atomic.AtomicReference<>();
        android.os.ResultReceiver callback = new android.os.ResultReceiver(main) {
            @Override
            protected void onReceiveResult(int code, Bundle data) {
                if (code != 0) {
                    error.set(data == null ? "无法确认 VPN 状态" : data.getString("error", "无法确认 VPN 状态"));
                }
                checked.countDown();
            }
        };
        try {
            startService(new Intent(this, NexusVpnService.class).setAction(NexusVpnService.ACTION_CHECK_ENROLLMENT)
                .putExtra(NexusVpnService.EXTRA_ENROLLMENT_DIRECTORY, networkDataDir.getAbsolutePath())
                .putExtra(NexusVpnService.EXTRA_SELECTION_CALLBACK, callback));
            if (!checked.await(6, java.util.concurrent.TimeUnit.SECONDS)) throw new IOException("VPN 状态检查超时");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("VPN 状态检查已中断");
        }
        String rejection = error.get();
        if (rejection != null) throw new IOException(rejection);
        if (NexusVpnService.enrollmentLocalBlockReason() != null) throw new IOException("VPN 状态已改变");
    }

    private void confirmNetworkEnrollment(String raw, String expected, String origin) {
        if (isFinishing() || isDestroyed()) return;
        String block = enrollingNetwork || selectingNetwork ? "另一个网络操作仍在进行，请稍后重试。"
            : NexusVpnService.enrollmentLocalBlockReason();
        if (block != null) {
            new AlertDialog.Builder(this).setTitle("暂不能申请入网").setMessage(block)
                .setPositiveButton("知道了", null).show();
            return;
        }
        final NetworkProfiles.StagedEnrollment pending;
        try {
            pending = new NetworkProfiles(getFilesDir().toPath()).pendingEnrollment();
        } catch (IOException e) {
            showVpnNote("无法读取待入网档案，现有网络未改变");
            return;
        }
        if (pending != null && !pending.expectedNetworkId.equals(expected)) {
            showVpnNote("已有另一张网络的申请，请先处理它。");
            return;
        }
        LinearLayout fields = new LinearLayout(this);
        fields.setOrientation(LinearLayout.VERTICAL);
        EditText network = new EditText(this);
        styleInput(network);
        network.setSingleLine(true);
        network.setHint("给网络取一个本机显示名");
        network.setContentDescription("staged_network_label");
        network.setFilters(new android.text.InputFilter[] {new android.text.InputFilter.LengthFilter(64)});
        EditText device = new EditText(this);
        styleInput(device);
        device.setSingleLine(true);
        device.setHint("设备名（英文、数字、- 或 _）");
        device.setContentDescription("staged_device_label");
        device.setFilters(new android.text.InputFilter[] {new android.text.InputFilter.LengthFilter(64)});
        if (pending != null) {
            network.setText(pending.profile.networkName);
            device.setText(pending.profile.deviceName);
            network.setEnabled(false);
            device.setEnabled(false);
        }
        fields.addView(network);
        fields.addView(device);
        new AlertDialog.Builder(this).setTitle("确认申请加入新网络")
            .setMessage("将向 " + origin + " 发送新设备申请。\n网络公钥指纹：" + expected
                + "\n请只对你认识的网络提交；不会切换或修改旧网络。")
            .setView(fields).setNegativeButton("取消", null)
            .setPositiveButton("提交入网申请", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                    String shownName = network.getText().toString().trim();
                    String deviceName = device.getText().toString().trim();
                    if (shownName.isEmpty() || !deviceName.matches("[a-zA-Z0-9_-]{1,64}")) {
                        showVpnNote("请输入网络显示名及有效的设备名，再提交。");
                        return;
                    }
                    runStagedEnrollment(pending, raw, shownName, deviceName);
                }
            }).show();
    }

    private void runStagedEnrollment(NetworkProfiles.StagedEnrollment requested, String invite, String networkName, String deviceName) {
        if (enrollingNetwork || !enrollmentAllowed()) {
            showVpnNote("请先断开 VPN；正在切换或受管的网络不能在此申请。");
            return;
        }
        enrollingNetwork = true;
        worker.execute(new Runnable() {
            @Override
            public void run() {
                String json = null;
                try {
                    NetworkProfiles store = new NetworkProfiles(getFilesDir().toPath());
                    requireServiceEnrollmentPermission();
                    NetworkProfiles.StagedEnrollment stage = store.pendingEnrollment();
                    if (requested != null && (stage == null || !requested.profile.id.equals(stage.profile.id))) {
                        throw new IOException("待入网档案已经变化");
                    }
                    if (!invite.isEmpty()) {
                        JSONObject result = new JSONObject(NexusCore.nativePreviewNetworkInvite(invite));
                        if (!result.optBoolean("ok")) throw new IOException("邀请码无法验证");
                        String root = result.getJSONObject("data").getString("network_id");
                        if (requested == null && stage == null) {
                            stage = store.stageEnrollment(networkName, deviceName, root);
                        } else if (requested == null || stage == null || !stage.expectedNetworkId.equals(root)) {
                            throw new IOException("邀请与待入网档案不符");
                        }
                    }
                    if (stage == null) throw new IOException("没有等待核对的申请");
                    json = NexusCore.nativeStagedNetworkEnrollment(stage.dataDir.toString(), stage.expectedNetworkId,
                        stage.profile.deviceName, invite, new NexusCore.StagedNetwork(MainActivity.this));
                    JSONObject reply = new JSONObject(json == null ? "{}" : json);
                    if (reply.optBoolean("ok")) {
                        JSONObject result = reply.getJSONObject("data");
                        String joined = result.optString("verified_joined_network_id", "");
                        if (stage.expectedNetworkId.equals(joined)) {
                            requireServiceEnrollmentPermission();
                            store.commitEnrollment(stage.profile.id, joined);
                        }
                    }
                } catch (IOException | JSONException | RuntimeException e) {
                    json = null;
                }
                final String result = json;
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        enrollingNetwork = false;
                        if (!isFinishing() && !isDestroyed()) {
                            refreshSavedNetworkRows();
                            showStagedResult(result);
                        }
                    }
                });
            }
        });
    }

    private void showStagedResult(String raw) {
        String title = "还未确认入网";
        String message = "无法核对申请。可从已保存的网络继续查看；如果提交未确认，可重新验证同一网络的邀请。原网络没有改变。";
        try {
            JSONObject reply = new JSONObject(raw == null ? "{}" : raw);
            if (reply.optBoolean("ok")) {
                JSONObject data = reply.getJSONObject("data");
                if (data.optString("verified_joined_network_id", "").matches("[a-f0-9]{64}")) {
                    title = "新网络已保存";
                    message = "成员身份已验证。原网络没有切换；可在“已保存的网络”里选择新网络。";
                } else if ("pending".equals(data.optString("status"))) {
                    title = "等待管理员审批";
                    String code = data.optString("confirmation_code");
                    message = code.matches("[A-Za-z0-9]{4}-[A-Za-z0-9]{4}")
                        ? "请在可信渠道与管理员核对：" + code + "\n获批后，从已保存的网络重新检查。"
                        : "请联系管理员。获批后，从已保存的网络重新检查。";
                } else if ("expired".equals(data.optString("status"))) {
                    message = "申请已过期。可用同一网络的新邀请重新提交，原网络未改变。";
                } else if ("rejected".equals(data.optString("status"))) {
                    message = "管理员已拒绝申请。原网络未改变。";
                }
            }
        } catch (JSONException e) {
            // Do not show or log the raw JNI envelope.
        }
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle(title).setMessage(message)
            .setPositiveButton("知道了", null).create();
        android.view.Window window = dialog.getWindow();
        if (window != null) window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        dialog.show();
    }

    private void chooseDisconnectedNetwork(String expected, NetworkProfiles.Profile target) {
        if (selectingNetwork || enrollingNetwork) return;
        if (NexusVpnService.getVpnState() != NexusVpnService.STATE_DISCONNECTED) {
            showVpnNote("请先手动断开 VPN，再选择网络。");
            return;
        }
        new AlertDialog.Builder(this).setTitle("选择 " + (target.networkName.isEmpty() ? "已有网络" : target.networkName))
            .setMessage("仅改变下次启动 VPN 时使用的网络。不删除设备身份，也不会自动连接。")
            .setNegativeButton("取消", null)
            .setNeutralButton(NetworkProfiles.LEGACY.equals(target.id) ? null : "忘记此网络",
                NetworkProfiles.LEGACY.equals(target.id) ? null : new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        confirmForgetMemberProfile(expected, target);
                    }
                })
            .setPositiveButton("选择", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                    selectingNetwork = true;
                    android.os.ResultReceiver result = new android.os.ResultReceiver(main) {
                        @Override
                        protected void onReceiveResult(int code, Bundle data) {
                            if (isFinishing() || isDestroyed()) return;
                            selectingNetwork = false;
                            if (code == 0) {
                                Toast.makeText(MainActivity.this, "已选择网络，点击启动 VPN 即可连接", Toast.LENGTH_LONG).show();
                                recreate();
                            } else {
                                showVpnNote(data.getString("error", "未切换网络"));
                            }
                        }
                    };
                    Intent request = new Intent(MainActivity.this, NexusVpnService.class)
                        .setAction(NexusVpnService.ACTION_SELECT_NETWORK)
                        .putExtra(NexusVpnService.EXTRA_EXPECTED_NETWORK, expected)
                        .putExtra(NexusVpnService.EXTRA_TARGET_NETWORK, target.id)
                        .putExtra(NexusVpnService.EXTRA_SELECTION_CALLBACK, result);
                    try {
                        startService(request);
                    } catch (RuntimeException e) {
                        selectingNetwork = false;
                        showVpnNote("无法开始选择网络，原选择未改变");
                    }
                }
            }).show();
    }

    private void confirmForgetMemberProfile(String expected, NetworkProfiles.Profile target) {
        if (enrollingNetwork || !enrollmentAllowed()) {
            showVpnNote("请先断开 VPN，等待其他网络操作完成。");
            return;
        }
        new AlertDialog.Builder(this).setTitle("忘记 " + target.networkName + "？")
            .setMessage("将删除这台手机在该网络的本地身份和设置。再次连接需重新加入；此操作不会撤销管理员端的成员记录。当前网络、原始网络和可能持有根密钥的网络不在这里删除。")
            .setNegativeButton("取消", null)
            .setPositiveButton("确认忘记", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                if (enrollingNetwork || !enrollmentAllowed()) {
                    showVpnNote("状态已改变，未删除网络。");
                    return;
                }
                enrollingNetwork = true;
                worker.execute(new Runnable() {
                    @Override
                    public void run() {
                    String message;
                    try {
                        requireServiceEnrollmentPermission();
                        boolean cleaned = new NetworkProfiles(getFilesDir().toPath()).forgetMemberProfile(expected, target.id);
                        message = cleaned ? "已忘记本机保存的网络。"
                            : "网络已从列表移除，但有本机临时文件未能清理。";
                    } catch (IOException | RuntimeException error) {
                        message = "未忘记网络。请确认没有待处理申请，且该网络未持有根密钥。";
                    }
                    final String result = message;
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                        enrollingNetwork = false;
                        if (!isFinishing() && !isDestroyed()) {
                            refreshSavedNetworkRows();
                            showVpnNote(result);
                        }
                        }
                    });
                    }
                });
                }
            }).show();
    }

    private void showVpnNote(String message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    private void tick() {
        main.removeCallbacks(ticker);
        updateVpnCardUi();
        if (!NexusVpnService.isVpnRunning()) {
            return;
        }
        NexusVpnService.onForegroundTick();
        if (busy) {
            return;
        }
        busy = true;
        final String dir = networkDataDir.getAbsolutePath();
        final long screenSession = NexusVpnService.getConnectedAtMs();
        final String h = held;
        final boolean r = renew;
        renew = false;
        worker.execute(new Runnable() {
            @Override
            public void run() {
                final String json = NexusCore.nativeScreen(dir, h, r, System.currentTimeMillis());
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        busy = false;
                        updateVpnCardUi();
                        if (!NexusVpnService.isVpnRunning()) {
                            return;
                        }
                        renderNetworkState(json, screenSession);
                        if (!isFinishing() && !isDestroyed()) {
                            main.postDelayed(ticker, REFRESH_MS);
                        }
                    }
                });
            }
        });
    }

    /** R196：「当前网络」里的测量面板：延迟一行、吞吐一行（右侧「测速」）。 */
    private void buildMeasurementPanel(LinearLayout parent) {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setContentDescription("m1_measurements");
        panel.setBackground(rounded(COLOR_BG, COLOR_BORDER, 8));
        panel.setPadding(dp(12), dp(6), dp(8), dp(6));
        LinearLayout.LayoutParams panelLp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        panelLp.topMargin = dp(4);
        panelLp.bottomMargin = dp(4);
        parent.addView(panel, panelLp);

        LinearLayout latencyRow = measurementRow(panel, "延迟");
        latencyDotView = new View(this);
        GradientDrawable dot = new GradientDrawable();
        dot.setShape(GradientDrawable.OVAL);
        dot.setColor(SpeedPanel.DOT_NONE);
        latencyDotView.setBackground(dot);
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(8), dp(8));
        dotLp.rightMargin = dp(6);
        latencyRow.addView(latencyDotView, dotLp);
        LinearLayout latencyCol = measurementColumn(latencyRow);
        latencyValue = measurementValue(latencyCol, "m1_latency");
        latencyCaption = measurementCaption(latencyCol, "m1_latency_caption");

        View divider = new View(this);
        divider.setBackgroundColor(COLOR_BORDER);
        LinearLayout.LayoutParams divLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
        divLp.topMargin = dp(4);
        divLp.bottomMargin = dp(4);
        panel.addView(divider, divLp);

        LinearLayout throughputRow = measurementRow(panel, "吞吐");
        LinearLayout throughputCol = measurementColumn(throughputRow);
        throughputValue = measurementValue(throughputCol, "m1_throughput");
        throughputCaption = measurementCaption(throughputCol, "m1_throughput_caption");
        speedTestButton = new Button(this);
        speedTestButton.setText("测速");
        speedTestButton.setTextSize(12);
        speedTestButton.setAllCaps(false);
        speedTestButton.setMinHeight(0);
        speedTestButton.setMinimumHeight(0);
        speedTestButton.setMinWidth(0);
        speedTestButton.setMinimumWidth(0);
        speedTestButton.setPadding(dp(12), dp(4), dp(12), dp(4));
        speedTestButton.setContentDescription("m1_speedtest");
        styleButton(speedTestButton, COLOR_CARD, COLOR_PRIMARY);
        speedTestButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { startSpeedTest(); }
        });
        throughputRow.addView(speedTestButton, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        updateMeasurementPanel();
    }

    private LinearLayout measurementRow(LinearLayout panel, String label) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        TextView name = new TextView(this);
        name.setText(label);
        name.setTextSize(12);
        name.setTextColor(COLOR_MUTED);
        row.addView(name, new LinearLayout.LayoutParams(dp(40), ViewGroup.LayoutParams.WRAP_CONTENT));
        panel.addView(row, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return row;
    }

    private LinearLayout measurementColumn(LinearLayout row) {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        row.addView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        return col;
    }

    private TextView measurementValue(LinearLayout col, String tag) {
        TextView t = new TextView(this);
        t.setTextSize(15);
        t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setTextColor(COLOR_TEXT);
        t.setContentDescription(tag);
        col.addView(t);
        return t;
    }

    private TextView measurementCaption(LinearLayout col, String tag) {
        TextView t = new TextView(this);
        t.setTextSize(12);
        t.setTextColor(COLOR_MUTED);
        t.setContentDescription(tag);
        col.addView(t);
        return t;
    }

    /** R196：按 VPN 状态、核心给出的延迟、保存的最近一次测速结果刷新面板。 */
    private void updateMeasurementPanel() {
        if (latencyValue == null) return;
        boolean connected = NexusVpnService.getVpnState() == NexusVpnService.STATE_CONNECTED;
        String state = "disconnected";
        long ms = -1;
        String device = null;
        String path = null;
        if (connected) {
            String json = NexusVpnService.getLatencyJson();
            if (json.isEmpty()) {
                state = "pending";
            } else {
                try {
                    JSONObject latency = new JSONObject(json);
                    state = latency.optString("state", "pending");
                    ms = latency.optLong("ms", -1);
                    device = latency.optString("device", null);
                    path = latency.isNull("path") ? null : latency.optString("path", null);
                } catch (JSONException e) {
                    state = "pending";
                }
            }
        }
        String[] line = SpeedPanel.latencyLine(state, ms, device, path);
        latencyValue.setText(line[0]);
        latencyValue.setTextColor("measured".equals(state) ? COLOR_TEXT : COLOR_MUTED);
        latencyCaption.setText(line[1]);
        latencyCaption.setVisibility(line[1].isEmpty() ? View.GONE : View.VISIBLE);
        GradientDrawable dot = (GradientDrawable) latencyDotView.getBackground();
        dot.setColor(SpeedPanel.latencyDot("measured".equals(state) ? ms : -1));

        android.content.SharedPreferences prefs = getSharedPreferences(SPEED_PREFS, MODE_PRIVATE);
        boolean has = prefs.contains("at_ms");
        String[] tp = SpeedPanel.throughputLine(connected, speedStatus, speedError, has,
            Double.longBitsToDouble(prefs.getLong("down", Double.doubleToLongBits(-1))),
            Double.longBitsToDouble(prefs.getLong("up", Double.doubleToLongBits(-1))),
            prefs.getString("device", ""), prefs.getString("path", ""), prefs.getLong("at_ms", 0L),
            System.currentTimeMillis());
        throughputValue.setText(tp[0]);
        boolean failed = connected && speedStatus == SpeedPanel.FAILED;
        boolean measured = tp[0].startsWith("↓");
        throughputValue.setTextColor(failed ? COLOR_WARN : measured && connected ? COLOR_TEXT : COLOR_MUTED);
        throughputValue.setTextSize(failed ? 13 : 15);
        throughputCaption.setText(tp[1]);
        throughputCaption.setVisibility(tp[1].isEmpty() ? View.GONE : View.VISIBLE);
        speedTestButton.setText(tp[2]);
        boolean enabled = "1".equals(tp[3]);
        speedTestButton.setEnabled(enabled);
        speedTestButton.setAlpha(enabled ? 1f : 0.4f);
    }

    /** R196：在后台线程里测速（默认各 4 秒），完成后保存并刷新。 */
    private void startSpeedTest() {
        if (speedStatus == SpeedPanel.RUNNING || networkDataDir == null
            || NexusVpnService.getVpnState() != NexusVpnService.STATE_CONNECTED) {
            return;
        }
        speedStatus = SpeedPanel.RUNNING;
        speedError = "";
        updateMeasurementPanel();
        final String dir = networkDataDir.getAbsolutePath();
        new Thread(new Runnable() {
            @Override
            public void run() {
                String json;
                try {
                    json = NexusCore.nativeSpeedTest(dir, "", 4);
                } catch (RuntimeException e) {
                    json = "{\"ok\":false,\"error\":\"核心调用失败\"}";
                }
                final String result = json;
                main.post(new Runnable() {
                    @Override
                    public void run() { finishSpeedTest(result); }
                });
            }
        }, "nexus-speedtest").start();
    }

    private void finishSpeedTest(String json) {
        try {
            JSONObject r = new JSONObject(json);
            if (r.optBoolean("ok")) {
                speedStatus = SpeedPanel.IDLE;
                speedError = "";
                double down = r.isNull("down_mbps") ? -1 : r.optDouble("down_mbps", -1);
                double up = r.isNull("up_mbps") ? -1 : r.optDouble("up_mbps", -1);
                getSharedPreferences(SPEED_PREFS, MODE_PRIVATE).edit()
                    .putLong("down", Double.doubleToLongBits(down))
                    .putLong("up", Double.doubleToLongBits(up))
                    .putString("device", r.optString("device", ""))
                    .putString("path", r.isNull("path_label") ? "" : r.optString("path_label", ""))
                    .putLong("at_ms", System.currentTimeMillis())
                    .apply();
            } else {
                speedStatus = SpeedPanel.FAILED;
                speedError = r.optString("error", "");
            }
        } catch (JSONException e) {
            speedStatus = SpeedPanel.FAILED;
            speedError = "核心的回应无法理解";
        }
        if (!isFinishing() && !isDestroyed()) updateMeasurementPanel();
    }

    private void updateVpnCardUi() {
        String nativeLibDir = getApplicationInfo().nativeLibraryDir;
        if (nativeLibDir != null && !nativeLibDir.isEmpty()) {
            NexusCore.nativeSetNativeLibDir(nativeLibDir);
        }
        int vpnState = NexusVpnService.getVpnState();
        boolean running = vpnState == NexusVpnService.STATE_CONNECTED;
        boolean connecting = vpnState == NexusVpnService.STATE_CONNECTING;
        headerVpnState.setText(running ? "● VPN 已连接" : connecting ? "◐ VPN 连接中" : "○ VPN 未连接");
        headerVpnState.setTextColor(running ? COLOR_SUCCESS : connecting ? COLOR_WARN : COLOR_MUTED);
        if (vpnState == NexusVpnService.STATE_CONNECTED) {
            String uptime = formatDuration(NexusVpnService.getConnectedAtMs());
            String badge = uptime.isEmpty() ? "● 已连接（VPN 运行中）" : ("● 已连接 · " + uptime);
            vpnBadge.setText(badge);
            vpnBadge.setTextColor(COLOR_SUCCESS);
            StringBuilder sub = new StringBuilder("虚拟网段 198.18.0.0/16 · DNS 198.18.0.2");
            if (!lastJoinStateLabel.isEmpty()) {
                sub.append(" · ").append(lastJoinStateLabel);
            }
            if (!lastOnlineSummary.isEmpty()) {
                sub.append(" · ").append(lastOnlineSummary);
            }
            vpnSubtext.setText(sub.toString());
            vpnToggleButton.setText("停止 VPN（快速回退）");
            styleButton(vpnToggleButton, COLOR_DANGER, Color.WHITE);
        } else if (vpnState == NexusVpnService.STATE_CONNECTING) {
            vpnBadge.setText("◐ 连接中…");
            vpnBadge.setTextColor(COLOR_WARN);
            vpnSubtext.setText("正在建立虚拟网卡并同步节点状态，请稍候…");
            vpnToggleButton.setText("取消连接");
            styleButton(vpnToggleButton, navSelected, navInk);
        } else {
            vpnBadge.setText("○ 未连接（VPN 未启动）");
            vpnBadge.setTextColor(COLOR_MUTED);
            String changed = formatClock(NexusVpnService.getStateChangedAtMs());
            String sub = "当前直连系统原网络，未接管任何流量";
            if (!changed.isEmpty()) {
                sub = sub + " · 上次变更 " + changed;
            }
            vpnSubtext.setText(sub);
            vpnToggleButton.setText("启动 VPN");
            styleButton(vpnToggleButton, COLOR_PRIMARY, Color.WHITE);
        }
        updateProxyEngineSummaryUi();
        updateMeasurementPanel();
        if (pendingEnrollmentHome != null) {
            int pending = running && networkDataDir != null
                ? EnrollmentNotice.pendingCount(networkDataDir.getAbsolutePath()) : 0;
            pendingEnrollmentHome.setVisibility(pending > 0 ? View.VISIBLE : View.GONE);
            if (pending > 0) pendingEnrollmentHome.setText("待审入网申请 · " + pending + "（查看）");
        }
        if (pendingPolicyHome != null && networkDataDir != null) {
            pendingPolicyHome.setVisibility(running && PolicyNotifier.pendingFor(networkDataDir.getAbsolutePath())
                ? View.VISIBLE : View.GONE);
        }
        if (topologyHome != null) {
            boolean currentTopology = running && topologySession != 0
                && topologySession == NexusVpnService.getConnectedAtMs() && !topologySummary.isEmpty();
            topologyHome.setVisibility(currentTopology ? View.VISIBLE : View.GONE);
            if (currentTopology) topologyHome.setText(topologySummary);
        }
        updatePolicyBanner(running);
        updatePowerModeUi();
        updateKeepaliveUi();
    }

    /** R153：横幅文字由核心给出（PolicyNotifier 每 5 秒刷新），这里只显示。 */
    private void updatePolicyBanner(boolean running) {
        String text = PolicyNotifier.banner;
        if (!running) {
            text = "联网策略：VPN 未启动时不接收远程下发";
        } else if (text == null || text.isEmpty()) {
            text = "联网策略：正在读取…";
        }
        if (policyBannerHome != null) {
            policyBannerHome.setText(text);
        }
        if (policyBannerApps != null) {
            policyBannerApps.setText(text);
        }
    }

    private void updateProxyEngineSummaryUi() {
        if (proxyEngineStatusText == null) {
            return;
        }
        try {
            String raw = NexusCore.nativeProxyEngineSummary(networkDataDir.getAbsolutePath());
            JSONObject info = new JSONObject(raw);
            boolean enabled = info.optBoolean("enabled", false);
            String state = info.optString("state", "stopped");
            String subName = info.isNull("subscription_name") ? "" : info.optString("subscription_name", "");
            String err = info.optString("last_error", "");
            if (!enabled) {
                proxyEngineStatusText.setText("本地代理引擎：未启用（可在「分流规则 → 代理订阅」导入机场订阅）");
                proxyEngineStatusText.setTextColor(COLOR_MUTED);
            } else if ("running".equals(state)) {
                String label = subName.isEmpty() ? "运行中" : ("运行中 · " + subName);
                proxyEngineStatusText.setText("● 本地代理引擎：" + label + "（全量接管 · fail-closed）");
                proxyEngineStatusText.setTextColor(COLOR_SUCCESS);
            } else {
                String detail = err.isEmpty() ? state : (state + " · " + err);
                proxyEngineStatusText.setText("▲ 本地代理引擎：" + detail);
                proxyEngineStatusText.setTextColor(COLOR_DANGER);
            }
        } catch (JSONException | RuntimeException e) {
            proxyEngineStatusText.setText("本地代理引擎：状态读取失败");
            proxyEngineStatusText.setTextColor(COLOR_MUTED);
        }
    }

    private void updateKeepaliveUi() {
        if (batteryStatusText == null || batteryOptimizeButton == null) {
            return;
        }
        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
        boolean ignoring = pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
        boolean dismissed = getSharedPreferences("nexus_ui", MODE_PRIVATE)
            .getBoolean("battery_tip_dismissed", false);
        if (ignoring) {
            batteryStatusText.setText("● 后台保活：已豁免系统电池优化（可在系统 VPN 设置中开启始终开启 VPN 防止强杀）");
            batteryStatusText.setTextColor(COLOR_SUCCESS);
            batteryOptimizeButton.setVisibility(View.GONE);
        } else if (dismissed) {
            batteryStatusText.setText("ℹ 后台保活：部分厂商系统（如 HyperOS）不回写白名单状态；如需强杀兜底，请在系统 VPN 设置开启「始终开启的 VPN」");
            batteryStatusText.setTextColor(COLOR_MUTED);
            batteryOptimizeButton.setText("打开系统 VPN 设置（始终开启）");
            batteryOptimizeButton.setVisibility(View.VISIBLE);
        } else {
            batteryStatusText.setText("▲ 后台保活：未豁免电池优化，锁屏后系统可能终止 VPN（强杀兜底需在系统 VPN 设置开启「始终开启」）");
            batteryStatusText.setTextColor(COLOR_DANGER);
            batteryOptimizeButton.setVisibility(View.VISIBLE);
        }
        if (notifyPermStatusText != null) {
            if (Build.VERSION.SDK_INT < 33) {
                notifyPermStatusText.setText("● 通知权限：系统默认允许（用于审批与断连提醒）");
                notifyPermStatusText.setTextColor(COLOR_SUCCESS);
            } else {
                boolean granted = checkSelfPermission("android.permission.POST_NOTIFICATIONS")
                    == PackageManager.PERMISSION_GRANTED;
                if (granted) {
                    notifyPermStatusText.setText("● 通知权限：已授予（可接收审批与策略变更提醒）");
                    notifyPermStatusText.setTextColor(COLOR_SUCCESS);
                } else {
                    notifyPermStatusText.setText("ℹ 通知权限：未授予（核心组网不受影响，可在系统设置开启以接收审批提醒）");
                    notifyPermStatusText.setTextColor(COLOR_MUTED);
                }
            }
        }
    }

    private void requestBatteryExemption() {
        boolean dismissed = getSharedPreferences("nexus_ui", MODE_PRIVATE)
            .getBoolean("battery_tip_dismissed", false);
        if (dismissed) {
            // E-1：引导进入系统级「始终开启的 VPN」设置（扛住 force-stop 的唯一系统级兜底）。
            try {
                startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));
            } catch (ActivityNotFoundException ignored) {
                Toast.makeText(this, "请在系统「网络与互联网 → VPN」中将 Nexus 设为始终开启", Toast.LENGTH_LONG).show();
            }
            return;
        }
        // E-2：用户跳转一次后记录已引导，避免厂商 ROM（如 HyperOS）未写 doze 白名单导致死循环提示。
        getSharedPreferences("nexus_ui", MODE_PRIVATE)
            .edit()
            .putBoolean("battery_tip_dismissed", true)
            .apply();
        try {
            Intent intent = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
            intent.setData(Uri.parse("package:" + getPackageName()));
            startActivity(intent);
        } catch (ActivityNotFoundException | SecurityException e) {
            try {
                startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
            } catch (ActivityNotFoundException ignored) {
                Toast.makeText(this, "请在系统电池设置中将 Nexus 设为不受限制", Toast.LENGTH_LONG).show();
            }
        }
    }

    private void updatePowerModeUi() {
        String seg = MobilePowerController.uiSegmentForMode(powerMode);
        styleSegment(btnModeBalanced, "balanced".equals(seg));
        styleSegment(btnModePowerSave, "powersave".equals(seg));
        styleSegment(btnModeRealtime, "realtime".equals(seg));
        if ("realtime".equals(seg)) {
            modeHint.setText("实时多路径：在 Wi-Fi 下同时保持蜂窝在线，优先低延迟与无缝切换（耗电较高）。");
        } else if ("powersave".equals(seg)) {
            modeHint.setText("极致省电：不主动保持蜂窝，拉长后台探测间隔，最大化待机续航。");
        } else {
            modeHint.setText("平衡省电（默认）：有 Wi-Fi 时不主动拉起蜂窝电台，兼顾连通性与续航。");
        }
    }

    private void renderNetworkState(String json, long screenSession) {
        JSONObject s;
        try {
            s = new JSONObject(json == null ? "" : json);
        } catch (JSONException e) {
            s = new JSONObject();
        }
        String state = s.optString("state", "failed");
        topologySummary = "";
        topologySession = screenSession;
        hideNetworkViews();
        switch (state) {
            case "starting":
                lastJoinStateLabel = "启动中";
                show(title, "正在启动 Nexus…");
                show(message, "正在初始化本地守护进程与节点身份，通常需要数秒。");
                break;
            case "joined":
                held = "";
                JSONArray devArr = s.optJSONArray("devices");
                int totalDev = devArr == null ? 0 : devArr.length();
                int onlineDev = 0;
                for (int i = 0; i < totalDev; i++) {
                    JSONObject d = devArr.optJSONObject(i);
                    if (d != null && d.optBoolean("online")) {
                        onlineDev++;
                    }
                }
                if (devArr != null) topologySummary = formatTopology(devArr);
                rememberPeers(devArr);
                lastJoinStateLabel = "已入网";
                lastOnlineSummary = "在线 " + onlineDev + "/" + totalDev + " 台";
                updateVpnCardUi();
                if (NexusVpnService.isEvicted() && onlineDev <= 1) {
                    // R181：其他设备说本机不在名册里（被移出，或在别处用同名重新加入了）。
                    lastJoinStateLabel = "已不在网络里";
                    show(title, "这台手机已不在网络里");
                    show(message, "其他设备说它不在名册里（可能被移出，或在别处用同名重新加入了），所以所有设备都显示离线。"
                        + "\n下一步：点下方「离开这个网络并重新加入」，换一个新身份拿新的加入码。");
                    styleButton(leaveButton, COLOR_DANGER, Color.WHITE);
                } else {
                    show(title, "已加入网络");
                    show(message, "本机：" + s.optString("name") + " · 在线设备 " + onlineDev + "/" + totalDev + " 台");
                    styleButton(leaveButton, COLOR_BG, COLOR_DANGER);
                }
                show(devices, deviceList(devArr));
                leaveButton.setVisibility(View.VISIBLE);
                break;
            case "joining":
                lastJoinStateLabel = "待批准入网";
                lastOnlineSummary = "";
                held = json;
                renderJoining(s);
                break;
            default:
                lastJoinStateLabel = "状态异常";
                String errMsg = s.optString("message", "核心的回应无法理解");
                show(title, "入网或核心状态异常");
                show(message, "原因：" + errMsg + "\n下一步：请检查网络连通性后点击下方「换一个加入码」重试，或前往「诊断」页运行一键体检。");
                renewButton.setVisibility(View.VISIBLE);
        }
    }

    private void renderJoining(JSONObject s) {
        show(title, "加入个人网络");
        String shortText = s.isNull("short_code") ? null : s.optString("short_code");
        long expiresAtMs = s.optLong("expires_at_ms", 0L);
        long nowMs = System.currentTimeMillis();
        boolean expired = expiresAtMs > 0L && nowMs >= expiresAtMs;
        long left = Math.max(0, (expiresAtMs - nowMs) / 60000);
        if (shortText != null && !shortText.isEmpty()) {
            show(shortCode, shortText);
            shortCodeActionsRow.setVisibility(View.VISIBLE);
            if (expired) {
                show(message, "▲ 当前短码已过期，管理端批准会返回失败。请点击下方「换一个加入码」刷新后重新批准。");
            } else {
                show(message, "在管理设备上运行：\nnexus device approve " + shortText
                    + "\n或扫描下方二维码。约 " + (left + 1) + " 分钟内有效（到期前自动换新，也可手动刷新）。");
            }
        } else {
            shortCodeActionsRow.setVisibility(View.GONE);
            if (expired) {
                show(message, "▲ 当前长加入码已过期（未连接碰头服务），请点击下方「换一个加入码」重新生成。");
            } else {
                show(message, "离线/自建模式（未连接碰头服务）：扫描下方二维码，或复制下方长加入码后在管理设备执行 nexus device approve <加入码>。约 "
                    + (left + 1) + " 分钟内有效。");
            }
        }
        JSONObject q = s.optJSONObject("qr");
        if (q != null) {
            qr.setImageBitmap(qrBitmap(q.optJSONArray("rows")));
            qr.setVisibility(View.VISIBLE);
            qr.setContentDescription(s.optString("qr_text"));
        }
        String codeText = s.optString("code");
        show(longCode, codeText);
        if (codeText != null && !codeText.isEmpty()) {
            copyLongCodeBtn.setVisibility(View.VISIBLE);
        }
        renewButton.setVisibility(View.VISIBLE);
        if (expired) {
            styleButton(renewButton, COLOR_PRIMARY, Color.WHITE);
        } else {
            styleButton(renewButton, COLOR_BG, COLOR_TEXT);
        }
    }

    private static String formatTopology(JSONArray list) {
        int online = 0, direct = 0, relay = 0, unknown = 0, peers = 0;
        for (int i = 0; i < list.length(); i++) {
            JSONObject d = list.optJSONObject(i);
            if (d == null || d.optBoolean("is_self")) continue;
            peers++;
            if (!d.optBoolean("online")) continue;
            online++;
            switch (d.optString("path", "")) {
                case "direct": direct++; break;
                case "relay": relay++; break;
                default: unknown++;
            }
        }
        if (peers == 0) return "网络拓扑 · 暂无其他设备（查看）";
        return "网络拓扑 · 其他设备在线 " + online + "/" + peers +
            " · 直连 " + direct + " · 中继 " + relay +
            (unknown > 0 ? " · 路径未知 " + unknown : "") + "（查看）";
    }

    private static String deviceList(JSONArray list) {
        int total = list == null ? 0 : list.length();
        int online = 0;
        for (int i = 0; i < total; i++) {
            JSONObject d = list.optJSONObject(i);
            if (d != null && d.optBoolean("online")) {
                online++;
            }
        }
        StringBuilder b = new StringBuilder("网络里的设备（在线 " + online + "/" + total + " 台）：\n");
        for (int i = 0; list != null && i < list.length(); i++) {
            JSONObject d = list.optJSONObject(i);
            if (d == null) {
                continue;
            }
            b.append("\n").append(d.optBoolean("online") ? "●  " : "○  ").append(d.optString("name"));
            if (d.optBoolean("is_self")) {
                b.append("（本机）");
            }
            if (d.optBoolean("admin")) {
                b.append("（管理设备）");
            }
        }
        return b.toString();
    }

    private static Bitmap qrBitmap(JSONArray rows) {
        int n = rows == null ? 0 : rows.length();
        int margin = 4, scale = 6, px = (n + 2 * margin) * scale;
        int[] pixels = new int[px * px];
        for (int y = 0; y < px; y++) {
            for (int x = 0; x < px; x++) {
                int mx = x / scale - margin, my = y / scale - margin;
                boolean dark = mx >= 0 && my >= 0 && mx < n && my < n && rows.optString(my).charAt(mx) == '1';
                pixels[y * px + x] = dark ? Color.BLACK : Color.WHITE;
            }
        }
        return Bitmap.createBitmap(pixels, px, px, Bitmap.Config.ARGB_8888);
    }

    // ==================== 界面构建 ====================

    private void buildRootUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(COLOR_BG);

        // 顶部标题栏
        LinearLayout topBar = new LinearLayout(this);
        topBar.setBackgroundColor(COLOR_CARD);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setPadding(dp(16), dp(8), dp(16), dp(8));
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        TextView brand = new TextView(this);
        brand.setText("Nexus Next");
        brand.setTextSize(20);
        brand.setTextColor(COLOR_TEXT);
        brand.setTypeface(Typeface.DEFAULT_BOLD);
        LinearLayout brandBlock = new LinearLayout(this);
        brandBlock.setOrientation(LinearLayout.VERTICAL);
        brandBlock.addView(brand);
        pageSubtitle = makeText(brandBlock, "m1_subtitle", 12, false, COLOR_MUTED);
        topBar.addView(brandBlock, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        // 阶段 3：右上角 ⚙ 设置入口，承载低频系统配置（外观 / 后台与权限 / 通知与唤醒 / 工具 / 帮助）。
        Button settingsBtn = new Button(this);
        settingsBtn.setText("⚙ 设置");
        settingsBtn.setTextSize(13);
        settingsBtn.setAllCaps(false);
        settingsBtn.setContentDescription("settings_button");
        styleButton(settingsBtn, COLOR_BG, COLOR_TEXT);
        settingsBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View view) {
                showSettingsPage();
            }
        });
        topBar.addView(settingsBtn);

        root.addView(topBar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        FrameLayout content = new FrameLayout(this);
        tabPages[HOME] = buildHomeTab();
        tabPages[DEVICES] = new FrameLayout(this);
        tabPages[ROUTES] = buildRouteSections();
        tabPages[DIAGNOSTICS] = buildDiagnosticsSections();
        // 阶段 2：安全页只保留审批 / 收件箱 / Vault / 传感器 / 恢复分片；
        // 电池、系统 VPN、应用权限、推送唤醒、分享链接统一迁移到右上角设置页。
        LinearLayout security = new LinearLayout(this);
        security.setOrientation(LinearLayout.VERTICAL);
        View sensorPilotEntry = LocalSensorPilot.entry(this);
        if (sensorPilotEntry instanceof Button) styleButton((Button) sensorPilotEntry, COLOR_CARD, COLOR_TEXT);
        security.addView(sensorPilotEntry);
        View phoneSensorsEntry = PhoneSensors.entry(this);
        if (phoneSensorsEntry instanceof Button) styleButton((Button) phoneSensorsEntry, COLOR_CARD, COLOR_TEXT);
        security.addView(phoneSensorsEntry);
        LinearLayout agentSecurityRow = new LinearLayout(this);
        makeActionBtn(agentSecurityRow, "审批与 Vault", COLOR_CARD, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, SecurityOverviewActivity.class));
            }
        }).setContentDescription("m7_agent_vault_open");
        security.addView(agentSecurityRow);
        // R299：身份与配置备份入口只在安全设置原生卡片内，不放进 WebView。
        LinearLayout backupRow = new LinearLayout(this);
        makeActionBtn(backupRow, "身份与配置备份", COLOR_CARD, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, BackupActivity.class));
            }
        }).setContentDescription("r286_backup_entry");
        security.addView(backupRow);
        securityContent = new FrameLayout(this);
        security.addView(securityContent, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        tabPages[SECURITY] = security;
        settingsPage = buildSettingsPage();
        settingsPage.setVisibility(View.GONE);
        for (View page : tabPages) {
            content.addView(page, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }
        content.addView(settingsPage, new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        root.addView(content, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        // 阶段 3：约 64dp 浮动圆角毛玻璃风格底栏，居中留白，选中态用 accent-soft 胶囊。
        LinearLayout navHost = new LinearLayout(this);
        navHost.setOrientation(LinearLayout.HORIZONTAL);
        navHost.setGravity(Gravity.CENTER);
        navHost.setPadding(dp(12), 0, dp(12), dp(10));
        LinearLayout bottomNav = new LinearLayout(this);
        bottomNav.setOrientation(LinearLayout.HORIZONTAL);
        bottomNav.setBackground(rounded(COLOR_CARD, COLOR_BORDER, 20));
        bottomNav.setPadding(dp(6), dp(6), dp(6), dp(6));
        bottomNav.setElevation(dp(8));
        String[] marks = {"⌂", "▣", "⇄", "◇", "⌁"};
        for (int i = 0; i < TAB_LABELS.length; i++) {
            final int tabIdx = i;
            Button b = new Button(this);
            b.setText(marks[i] + "\n" + TAB_LABELS[i]);
            b.setAccessibilityDelegate(new View.AccessibilityDelegate() {
                @Override
                public void onInitializeAccessibilityNodeInfo(
                    View v, android.view.accessibility.AccessibilityNodeInfo info) {
                    super.onInitializeAccessibilityNodeInfo(v, info);
                    info.setText(TAB_LABELS[tabIdx]);
                    info.setSelected(currentTab == tabIdx);
                }
            });
            b.setTextSize(12);
            b.setMinHeight(dp(48));
            b.setAllCaps(false);
            b.setContentDescription("tab_" + i);
            b.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    switchTab(tabIdx);
                }
            });
            tabButtons[i] = b;
            LinearLayout.LayoutParams blp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
            blp.setMargins(dp(1), 0, dp(1), 0);
            bottomNav.addView(b, blp);
        }
        navHost.addView(bottomNav, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(64)));
        root.addView(navHost, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        setContentView(root);
        setRuleSection(false);
        switchTab(HOME);
    }

    /** 阶段 2 / 3：右上角设置页，承载低频系统配置，避免首页堆砌。 */
    private View buildSettingsPage() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(16), dp(12), dp(16), dp(24));

        // 外观：跟随系统 / 日间 / 夜间
        LinearLayout appearance = makeCard(col);
        makeText(appearance, "settings_appearance_heading", 15, true, COLOR_TEXT).setText("外观");
        LinearLayout themeRow = new LinearLayout(this);
        themeRow.setOrientation(LinearLayout.HORIZONTAL);
        final NexusTheme.Mode[] modes = {NexusTheme.Mode.SYSTEM, NexusTheme.Mode.LIGHT, NexusTheme.Mode.DARK};
        String[] names = {"跟随系统", "日间", "夜间"};
        NexusTheme.Mode current = NexusTheme.mode(this);
        for (int i = 0; i < modes.length; i++) {
            final NexusTheme.Mode mode = modes[i];
            Button b = makeActionBtn(themeRow, names[i],
                current == mode ? navSelected : COLOR_BG,
                current == mode ? navInk : COLOR_TEXT,
                new View.OnClickListener() {
                    @Override public void onClick(View v) { switchTheme(mode); }
                });
            b.setContentDescription("theme_" + mode.name().toLowerCase(Locale.US));
        }
        appearance.addView(themeRow);

        // 后台与权限
        LinearLayout background = makeCard(col);
        makeText(background, "settings_background_heading", 15, true, COLOR_TEXT).setText("后台与权限");
        batteryStatusText = makeText(background, "battery_keepalive_status", 12, false, COLOR_MUTED);
        batteryStatusText.setPadding(0, 8, 0, 0);
        batteryOptimizeButton = new Button(this);
        batteryOptimizeButton.setText("忽略电池优化（防后台被杀）");
        batteryOptimizeButton.setAllCaps(false);
        batteryOptimizeButton.setContentDescription("battery_exemption_button");
        styleButton(batteryOptimizeButton, COLOR_BG, night ? COLOR_WARN : COLOR_DANGER);
        batteryOptimizeButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { requestBatteryExemption(); }
        });
        background.addView(batteryOptimizeButton, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        notifyPermStatusText = makeText(background, "notify_perm_status", 12, false, COLOR_MUTED);
        notifyPermStatusText.setPadding(0, 10, 0, 0);
        LinearLayout permJumpRow = new LinearLayout(this);
        permJumpRow.setOrientation(LinearLayout.HORIZONTAL);
        makeActionBtn(permJumpRow, "系统 VPN 设置", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { openSystemVpnSettings(); }
        });
        makeActionBtn(permJumpRow, "应用权限设置", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { openAppDetailsSettings(); }
        });
        background.addView(permJumpRow);

        // 通知与唤醒 / 工具 / 帮助与关于
        LinearLayout tools = makeCard(col);
        makeText(tools, "settings_tools_heading", 15, true, COLOR_TEXT).setText("通知与唤醒 · 工具 · 关于");
        // makeActionBtn 的权重布局用于横向按钮行；竖向卡片里必须放进横向 row，否则宽度为 0 不可见。
        LinearLayout toolsRow = new LinearLayout(this);
        toolsRow.setOrientation(LinearLayout.HORIZONTAL);
        makeActionBtn(toolsRow, "推送唤醒", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, PushWakeActivity.class));
            }
        }).setContentDescription("r136_entry");
        makeActionBtn(toolsRow, "打开分享链接", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, GuestShareActivity.class));
            }
        }).setContentDescription("r166_entry");
        tools.addView(toolsRow);
        Button helpBtn = new Button(this);
        helpBtn.setText("使用说明");
        helpBtn.setAllCaps(false);
        helpBtn.setContentDescription("help_button");
        styleButton(helpBtn, COLOR_BG, COLOR_TEXT);
        helpBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showHelpDialog(); }
        });
        tools.addView(helpBtn, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        String version = "未知版本";
        try {
            String installed = getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
            if (installed != null && !installed.isEmpty()) version = installed;
        } catch (PackageManager.NameNotFoundException ignored) { }
        makeText(tools, "settings_version", 12, false, COLOR_MUTED).setText("Nexus Next · " + version);

        scroll.addView(col);
        return scroll;
    }

    private void showSettingsPage() {
        if (settingsPage == null) return;
        for (View page : tabPages) page.setVisibility(View.GONE);
        // 设置页不属于任一底栏，全部标签回到未选中样式（含背景/选中态）。
        applyTabSelection(-1);
        settingsPage.setVisibility(View.VISIBLE);
        pageSubtitle.setText("设置");
        // 刷新电池/通知权限状态文案（这些方法原本在首页更新）。
        updateKeepaliveUi();
    }

    /** 统一刷新底栏 5 个标签的选中态与胶囊底色；idx < 0 表示无选中（设置页）。 */
    private void applyTabSelection(int idx) {
        for (int i = 0; i < TAB_LABELS.length; i++) {
            Button b = tabButtons[i];
            if (b == null) continue;
            b.setSelected(i == idx);
            styleButton(b, i == idx ? navSelected : COLOR_CARD, i == idx ? navInk : COLOR_MUTED);
            b.setPadding(dp(2), dp(4), dp(2), dp(4));
        }
    }

    private void switchTab(int idx) {
        currentTab = idx;
        if (settingsPage != null) settingsPage.setVisibility(View.GONE);
        pageSubtitle.setText(idx == HOME ? "连接" : TAB_LABELS[idx]);
        for (int i = 0; i < TAB_LABELS.length; i++) {
            tabPages[i].setVisibility(i == idx ? View.VISIBLE : View.GONE);
        }
        applyTabSelection(idx);
        if (idx == ROUTES) {
            if (showingProxy) showProxySection();
            else setRuleSection(showingRules);
        }
        else if (idx == DIAGNOSTICS) {
            if (diagnosticPane != null && diagnosticManagement.getVisibility() == View.VISIBLE) diagnosticPane.activate();
            refreshFlowEvents();
            refreshDaemonLog();
        } else if (idx == DEVICES || idx == SECURITY) {
            ManagementPane pane = managementPanes[idx];
            if (pane == null) {
                managementPanes[idx] = attachManagement(idx == SECURITY ? securityContent : (FrameLayout) tabPages[idx],
                    idx == DEVICES ? "mobile-devices" : "mobile-security");
            } else {
                pane.activate();
            }
        }
    }

    private View buildRouteSections() {
        LinearLayout shell = new LinearLayout(this);
        shell.setOrientation(LinearLayout.VERTICAL);
        LinearLayout segments = new LinearLayout(this);
        segments.setPadding(dp(12), dp(4), dp(12), 0);
        appsSegment = makeActionBtn(segments, "应用分流", COLOR_CARD, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { setRuleSection(false); }
        });
        rulesSegment = makeActionBtn(segments, "本机规则", COLOR_CARD, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { setRuleSection(true); }
        });
        proxySegment = makeActionBtn(segments, "代理订阅", COLOR_CARD, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { showProxySection(); }
        });
        proxySegment.setContentDescription("route_proxy");
        appsSegment.setContentDescription("route_apps");
        rulesSegment.setContentDescription("route_rules");
        shell.addView(segments);
        FrameLayout pages = new FrameLayout(this);
        appRoutesPage = buildAppsTab();
        localRulesPage = buildRulesTab();
        pages.addView(appRoutesPage);
        pages.addView(localRulesPage);
        routeManagement = new FrameLayout(this);
        routeManagement.setVisibility(View.GONE);
        pages.addView(routeManagement);
        shell.addView(pages, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return shell;
    }

    private void showProxySection() {
        showingProxy = true;
        routeManagement.setVisibility(View.VISIBLE);
        appRoutesPage.setVisibility(View.GONE);
        localRulesPage.setVisibility(View.GONE);
        appsSegment.setSelected(false);
        rulesSegment.setSelected(false);
        proxySegment.setSelected(true);
        styleButton(appsSegment, COLOR_CARD, COLOR_MUTED);
        styleButton(rulesSegment, COLOR_CARD, COLOR_MUTED);
        styleButton(proxySegment, navSelected, navInk);
        // 代理订阅只渲染代理订阅面板（mobile-proxy 起始页为 proxy），不再复用 mobile-routes 的首页。
        if (routePane == null) routePane = attachManagement(routeManagement, "mobile-proxy");
        else routePane.activate();
    }

    private void setRuleSection(boolean rules) {
        showingRules = rules;
        showingProxy = false;
        proxySegment.setSelected(false);
        styleButton(proxySegment, COLOR_CARD, COLOR_MUTED);
        routeManagement.setVisibility(View.GONE);
        appRoutesPage.setVisibility(rules ? View.GONE : View.VISIBLE);
        localRulesPage.setVisibility(rules ? View.VISIBLE : View.GONE);
        appsSegment.setSelected(!rules);
        rulesSegment.setSelected(rules);
        styleButton(appsSegment, rules ? COLOR_CARD : navSelected, rules ? COLOR_MUTED : navInk);
        styleButton(rulesSegment, rules ? navSelected : COLOR_CARD, rules ? navInk : COLOR_MUTED);
        if (currentTab != ROUTES) return;
        if (rules) refreshRulesList();
        else if (!appsLoaded) loadInstalledApps();
        else refreshAppRoutingState();
    }

    private ManagementPane attachManagement(FrameLayout container, String section) {
        ManagementPane pane = new ManagementPane(this, networkDataDir.toString(), new Runnable() {
            @Override public void run() { MainActivity.this.recreate(); }
        });
        container.addView(pane.view(), new FrameLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        pane.open(section);
        return pane;
    }

    private View buildDiagnosticsSections() {
        LinearLayout shell = new LinearLayout(this);
        shell.setOrientation(LinearLayout.VERTICAL);
        LinearLayout segments = new LinearLayout(this);
        View local = buildDiagTab();
        diagnosticManagement = new FrameLayout(this);
        diagnosticManagement.setVisibility(View.GONE);
        makeActionBtn(segments, "体检与日志", COLOR_CARD, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) {
                local.setVisibility(View.VISIBLE);
                diagnosticManagement.setVisibility(View.GONE);
            }
        });
        makeActionBtn(segments, "连接详情", COLOR_CARD, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) {
                local.setVisibility(View.GONE);
                diagnosticManagement.setVisibility(View.VISIBLE);
                if (diagnosticPane == null) diagnosticPane = attachManagement(diagnosticManagement, "mobile-diagnostics");
                else diagnosticPane.activate();
            }
        });
        shell.addView(segments);
        FrameLayout pages = new FrameLayout(this);
        pages.addView(local);
        pages.addView(diagnosticManagement);
        shell.addView(pages, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        return shell;
    }

    private View buildHomeTab() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(16), dp(12), dp(16), dp(24));

        makeText(col, "m1_current_heading", 13, true, COLOR_MUTED).setText("当前网络");
        LinearLayout vpnCard = makeCard(col);
        String selectedLabel = selectedNetwork.networkName.isEmpty() ? "已有网络" : selectedNetwork.networkName;
        makeText(vpnCard, "selected_network", 22, true, COLOR_TEXT).setText(selectedLabel);
        if (!selectedNetwork.deviceName.isEmpty()) {
            makeText(vpnCard, "selected_network_device", 13, false, COLOR_MUTED)
                .setText("本机名称：" + selectedNetwork.deviceName);
        }
        headerVpnState = makeText(vpnCard, "m1_vpn_state", 13, true, COLOR_MUTED);
        buildMeasurementPanel(vpnCard);
        makeText(vpnCard, "m1_single_vpn", 13, false, COLOR_MUTED)
            .setText("同一时间仅可保持一个 VPN 连接");
        vpnBadge = makeText(vpnCard, "vpn_badge", 14, true, COLOR_MUTED);
        vpnSubtext = makeText(vpnCard, "vpn_subtext", 13, false, COLOR_MUTED);
        vpnToggleButton = new Button(this);
        vpnToggleButton.setAllCaps(false);
        vpnToggleButton.setContentDescription("vpn_toggle");
        vpnToggleButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (NexusVpnService.isVpnRunning()
                    || NexusVpnService.getVpnState() == NexusVpnService.STATE_CONNECTING) {
                    stopVpn();
                } else {
                    requestStartVpn(true);
                }
            }
        });
        LinearLayout.LayoutParams btnLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        btnLp.topMargin = 16;
        vpnCard.addView(vpnToggleButton, btnLp);
        makeText(vpnCard, "m1_identity_hint", 12, false, COLOR_MUTED).setText("断开 VPN 会保留本机身份");
        quickTileButton = new Button(this);
        quickTileButton.setText("添加到下拉快捷开关");
        quickTileButton.setAllCaps(false);
        quickTileButton.setContentDescription("r197_add_quick_tile");
        styleButton(quickTileButton, COLOR_BG, COLOR_TEXT);
        quickTileButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { requestAddQuickTile(); }
        });
        vpnCard.addView(quickTileButton, btnLp);
        updateQuickTileButton();

        pendingEnrollmentHome = new Button(this);
        pendingEnrollmentHome.setAllCaps(false);
        pendingEnrollmentHome.setContentDescription("m1_pending_enrollment");
        pendingEnrollmentHome.setVisibility(View.GONE);
        styleButton(pendingEnrollmentHome, navSelected, navInk);
        pendingEnrollmentHome.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                switchTab(SECURITY);
                ManagementPane pane = managementPanes[SECURITY];
                if (pane != null) pane.showEnrollment();
            }
        });
        col.addView(pendingEnrollmentHome, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        pendingPolicyHome = new Button(this);
        pendingPolicyHome.setText("有策略变更等待本机确认（查看）");
        pendingPolicyHome.setAllCaps(false);
        pendingPolicyHome.setContentDescription("m1_pending_policy");
        pendingPolicyHome.setVisibility(View.GONE);
        styleButton(pendingPolicyHome, navSelected, navInk);
        pendingPolicyHome.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, ManagementActivity.class)
                    .putExtra(ManagementActivity.EXTRA_SECTION, "confirm"));
            }
        });
        col.addView(pendingPolicyHome);

        LinearLayout downloadCard = makeCard(col);
        makeText(downloadCard, "workspace_download_heading", 17, true, COLOR_TEXT)
            .setText("Workspace 文件交付");
        makeText(downloadCard, "workspace_download_hint", 13, false, COLOR_MUTED)
            .setText("将指定提交的文件或目录下载到当前网络的应用私有存储。");
        Button workspaceDownload = new Button(this);
        workspaceDownload.setAllCaps(false);
        workspaceDownload.setText("下载 Workspace 文件或目录");
        workspaceDownload.setContentDescription("workspace_download_open");
        styleButton(workspaceDownload, COLOR_BG, COLOR_TEXT);
        workspaceDownload.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, WorkspaceDownloadActivity.class));
            }
        });
        downloadCard.addView(workspaceDownload);
        Button taskAuthority = new Button(this);
        taskAuthority.setAllCaps(false);
        taskAuthority.setText("任务（实验：Echo）");
        taskAuthority.setContentDescription("task_authority_open");
        styleButton(taskAuthority, COLOR_BG, COLOR_TEXT);
        taskAuthority.setOnClickListener(new android.view.View.OnClickListener() {
            @Override public void onClick(android.view.View v) { startActivity(new Intent(MainActivity.this, TaskAuthorityActivity.class)); }
        });
        downloadCard.addView(taskAuthority);

        makeText(col, "m1_saved_heading", 13, true, COLOR_MUTED).setText("已保存网络");
        LinearLayout savedCard = makeCard(col);
        savedNetworkRows = new LinearLayout(this);
        savedNetworkRows.setOrientation(LinearLayout.VERTICAL);
        savedCard.addView(savedNetworkRows);
        refreshSavedNetworkRows();
        makeText(savedCard, "m1_switch_hint", 12, false, COLOR_MUTED)
            .setText("断开 VPN 后可切换；切换只选择下次连接使用的网络，不会删除身份。");
        Button switchNetworkButton = new Button(this);
        switchNetworkButton.setText("已保存的网络");
        switchNetworkButton.setAllCaps(false);
        switchNetworkButton.setContentDescription("switch_network");
        styleButton(switchNetworkButton, COLOR_BG, COLOR_TEXT);
        switchNetworkButton.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showNetworkProfiles(); }
        });
        savedCard.addView(switchNetworkButton, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        makeText(col, "m1_add_heading", 13, true, COLOR_MUTED).setText("添加网络");
        LinearLayout addCard = makeCard(col);
        Button joinExisting = new Button(this);
        joinExisting.setText("验证邀请，加入已有网络");
        joinExisting.setContentDescription("m1_join_existing");
        joinExisting.setAllCaps(false);
        styleButton(joinExisting, COLOR_PRIMARY, Color.WHITE);
        joinExisting.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showNetworkInvitePreview(); }
        });
        addCard.addView(joinExisting, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        makeText(addCard, "m1_invite_hint", 12, false, COLOR_MUTED)
            .setText("先预览邀请，批准后才保存；不会自动切换。");


        // 卡片 2：电源模式与后台保活（N2 / R143）
        LinearLayout powerCard = makeCard(col);
        makeText(powerCard, "power_title", 15, true, COLOR_TEXT).setText("电源与多路径模式");
        LinearLayout modeRow = new LinearLayout(this);
        modeRow.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        rowLp.topMargin = 12;
        btnModeBalanced = makeModeButton(modeRow, "平衡省电", "balanced");
        btnModePowerSave = makeModeButton(modeRow, "极致省电", "powersave");
        btnModeRealtime = makeModeButton(modeRow, "实时多路径", "realtime");
        powerCard.addView(modeRow, rowLp);
        modeHint = makeText(powerCard, "mode_hint", 12, false, COLOR_MUTED);
        modeHint.setPadding(0, 12, 0, 0);
        // 电池保活、通知权限、系统 VPN / 应用权限设置迁移到右上角「设置 → 后台与权限」，
        // 这些字段在 buildSettingsPage() 中初始化，update*Ui() 逻辑不变。

        LinearLayout advancedCard = makeCard(col);
        makeText(advancedCard, "m1_details_heading", 15, true, COLOR_TEXT).setText("连接详情");
        topologyHome = new Button(this);
        topologyHome.setAllCaps(false);
        topologyHome.setContentDescription("m1_topology");
        topologyHome.setVisibility(View.GONE);
        styleButton(topologyHome, navSelected, navInk);
        topologyHome.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) {
                ManagementPane pane = managementPanes[DEVICES];
                if (pane == null) {
                    managementPanes[DEVICES] = attachManagement((FrameLayout) tabPages[DEVICES], "mobile-topology");
                } else {
                    pane.showTopology();
                }
                switchTab(DEVICES);
            }
        });
        advancedCard.addView(topologyHome);
        proxyEngineStatusText = makeText(advancedCard, "proxy_engine_status", 12, false, COLOR_MUTED);
        proxyEngineStatusText.setPadding(0, 8, 0, 0);
        policyBannerHome = makeText(advancedCard, "policy_banner", 12, false, COLOR_MUTED);
        policyBannerHome.setPadding(0, 8, 0, 0);
        policyNoticeSwitch = new CheckBox(this);
        policyNoticeSwitch.setText("策略到达提醒（管理设备下发的策略生效或需要你确认时发通知）");
        policyNoticeSwitch.setTextSize(12);
        policyNoticeSwitch.setContentDescription("policy_notice_switch");
        policyNoticeSwitch.setChecked(PolicyNotifier.enabled(networkDataDir));
        policyNoticeSwitch.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                PolicyNotifier.setEnabled(networkDataDir, isChecked);
            }
        });
        advancedCard.addView(policyNoticeSwitch);
        // 个人网络（保留原入网兜底和设备信息）
        LinearLayout netCard = makeCard(col);
        title = makeText(netCard, "title", 17, true, COLOR_TEXT);
        shortCode = makeText(netCard, "short_code", 32, true, COLOR_PRIMARY);
        shortCode.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        shortCode.setTextIsSelectable(true);
        shortCodeActionsRow = new LinearLayout(this);
        shortCodeActionsRow.setOrientation(LinearLayout.HORIZONTAL);
        copyShortCodeBtn = makeActionBtn(shortCodeActionsRow, "复制短码", navSelected, navInk, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyText(shortCode.getText().toString().trim(), "已复制短加入码");
            }
        });
        copyShortCodeBtn.setContentDescription("copy_short_code");
        copyApproveCmdBtn = makeActionBtn(shortCodeActionsRow, "复制批准命令", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String code = shortCode.getText().toString().trim();
                copyText("nexus device approve " + code, "已复制批准命令");
            }
        });
        copyApproveCmdBtn.setContentDescription("copy_approve_cmd");
        netCard.addView(shortCodeActionsRow);
        message = makeText(netCard, "message", 14, false, COLOR_MUTED);
        qr = new ImageView(this);
        qr.setAdjustViewBounds(true);
        qr.setPadding(0, 16, 0, 16);
        LinearLayout.LayoutParams qrLp = new LinearLayout.LayoutParams(480, 480);
        qrLp.gravity = Gravity.CENTER_HORIZONTAL;
        netCard.addView(qr, qrLp);
        longCode = makeText(netCard, "long_code", 11, false, COLOR_TEXT);
        longCode.setTypeface(Typeface.MONOSPACE);
        longCode.setTextIsSelectable(true);
        longCode.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyText(longCode.getText().toString(), "已复制长加入码");
            }
        });
        copyLongCodeBtn = new Button(this);
        copyLongCodeBtn.setText("复制长加入码");
        copyLongCodeBtn.setAllCaps(false);
        copyLongCodeBtn.setContentDescription("copy_long_code");
        styleButton(copyLongCodeBtn, COLOR_BG, COLOR_TEXT);
        copyLongCodeBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyText(longCode.getText().toString().trim(), "已复制长加入码");
            }
        });
        netCard.addView(copyLongCodeBtn, btnLp);
        renewButton = new Button(this);
        renewButton.setText("换一个加入码");
        renewButton.setAllCaps(false);
        renewButton.setContentDescription("renew");
        styleButton(renewButton, COLOR_BG, COLOR_TEXT);
        renewButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                renew = true;
                tick();
            }
        });
        netCard.addView(renewButton, btnLp);
        devices = makeText(netCard, "devices", 14, false, COLOR_TEXT);
        relayButton = new Button(this);
        relayButton.setAllCaps(false);
        relayButton.setContentDescription("r180_relay_entry");
        styleButton(relayButton, COLOR_BG, COLOR_TEXT);
        relayButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startActivity(new Intent(MainActivity.this, RelayPickerActivity.class));
            }
        });
        netCard.addView(relayButton, btnLp);
        updateRelayButton();
        leaveButton = new Button(this);
        leaveButton.setText("离开这个网络并重新加入");
        leaveButton.setAllCaps(false);
        leaveButton.setContentDescription("r181_leave");
        styleButton(leaveButton, COLOR_BG, COLOR_DANGER);
        leaveButton.setVisibility(View.GONE);
        leaveButton.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                confirmLeaveAndRejoin();
            }
        });
        netCard.addView(leaveButton, btnLp);

        hideNetworkViews();
        show(title, "个人设备网络");
        show(message, "Nexus 可将手机与电脑组成加密私密网络，直接用 .internal 域名访问内网服务，并支持按应用分流与订阅代理。\n\n下一步：点击上方「启动 VPN」获取本机加入码，或在首页点击「使用说明」查看引导。");

        scroll.addView(col);
        return scroll;
    }

    /** R251：已经加进快捷设置后不再显示「添加到下拉快捷开关」。 */
    private void updateQuickTileButton() {
        if (quickTileButton == null) return;
        boolean added = NexusVpnService.settings(this).getBoolean(NexusTileService.TILE_ADDED, false);
        quickTileButton.setVisibility(added ? View.GONE : View.VISIBLE);
    }

    /** R251：Android 13 起由系统弹框一键添加图块；更早的系统给出手动添加的三步。 */
    private void requestAddQuickTile() {
        if (Build.VERSION.SDK_INT >= 33) {
            android.app.StatusBarManager bar = getSystemService(android.app.StatusBarManager.class);
            if (bar != null) {
                try {
                    int icon = getResources().getIdentifier("ic_stat_nexus", "drawable", getPackageName());
                    bar.requestAddTileService(new ComponentName(this, NexusTileService.class), "Nexus",
                        android.graphics.drawable.Icon.createWithResource(this, icon), getMainExecutor(),
                        new java.util.function.Consumer<Integer>() {
                            @Override public void accept(Integer result) { onQuickTileResult(result == null ? -1 : result); }
                        });
                    return;
                } catch (RuntimeException e) {
                    android.util.Log.w("nexus", "请求添加快捷开关失败，改为手动添加说明", e);
                }
            }
        }
        showManualQuickTileSteps();
    }

    private void onQuickTileResult(int result) {
        ShellDiag.event(this, "quick_tile.request_result", "result", result);
        if (result == android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED
                || result == android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED) {
            NexusVpnService.settings(this).edit().putBoolean(NexusTileService.TILE_ADDED, true).apply();
            updateQuickTileButton();
            Toast.makeText(this, "已添加：下拉通知栏即可一键连接 / 断开", Toast.LENGTH_SHORT).show();
        } else if (result != android.app.StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED) {
            // 系统拒绝（例如在后台、厂商系统不支持）：退回手动添加。
            showManualQuickTileSteps();
        }
    }

    private void showManualQuickTileSteps() {
        new AlertDialog.Builder(this)
            .setTitle("手动添加快捷开关")
            .setMessage("1. 从屏幕顶部下拉两次，展开快捷设置\n2. 点铅笔图标「编辑」\n3. 把「Nexus」拖到上方已启用区域\n\n"
                + "之后点按图块即可连接 / 断开，长按打开 Nexus。")
            .setPositiveButton("知道了", null)
            .show();
    }

    private void refreshSavedNetworkRows() {
        if (savedNetworkRows == null) return;
        savedNetworkRows.removeAllViews();
        try {
            NetworkProfiles.Snapshot snapshot = new NetworkProfiles(getFilesDir().toPath()).snapshot();
            boolean hasOthers = false;
            for (NetworkProfiles.Profile profile : snapshot.profiles) {
                if (profile.id.equals(snapshot.activeId)) continue;
                hasOthers = true;
                String name = profile.networkName.isEmpty() ? "已有网络" : profile.networkName;
                LinearLayout row = new LinearLayout(this);
                row.setGravity(Gravity.CENTER_VERTICAL);
                savedNetworkRows.addView(row);
                LinearLayout labels = new LinearLayout(this);
                labels.setOrientation(LinearLayout.VERTICAL);
                row.addView(labels, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                makeText(labels, "m1_saved_profile", 16, true, COLOR_TEXT).setText(name);
                makeText(labels, "m1_saved_profile_status", 12, false, COLOR_MUTED).setText("○ 已断开");
                Button pick = new Button(this);
                pick.setText("切换");
                pick.setContentDescription("切换到 " + name);
                pick.setAllCaps(false);
                styleButton(pick, navSelected, navInk);
                pick.setOnClickListener(new View.OnClickListener() {
                    @Override public void onClick(View v) { chooseDisconnectedNetwork(snapshot.activeId, profile); }
                });
                row.addView(pick);
            }
            if (!hasOthers) {
                makeText(savedNetworkRows, "m1_saved_empty", 13, false, COLOR_MUTED)
                    .setText("暂无其他已保存网络");
            }
        } catch (IOException e) {
            makeText(savedNetworkRows, "m1_saved_error", 13, false, COLOR_MUTED)
                .setText("无法读取已保存的网络");
        }
    }

    private Button makeModeButton(LinearLayout parent, String label, final String mode) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(12);
        b.setAllCaps(false);
        b.setContentDescription("mode_" + mode);
        b.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                setPowerMode(mode);
            }
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(4, 0, 4, 0);
        parent.addView(b, lp);
        return b;
    }

    // ==================== Tab 1：应用分流（R167、R168） ====================

    private View buildAppsTab() {
        ScrollView pageScroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(24, 24, 24, 24);
        pageScroll.addView(root);

        LinearLayout card = makeCard(root);
        makeText(card, "apps_title", 16, true, COLOR_TEXT).setText("应用分流");
        makeText(card, "apps_desc", 12, false, COLOR_MUTED)
            .setText("每个应用选一种走法：按规则（默认）、直连（不经过 VPN）、某台设备出口或 SOCKS5。点应用即可修改，立即生效。");
        policyBannerApps = makeText(card, "policy_banner_apps", 12, true, COLOR_PRIMARY);

        // R167：系统只给了部分应用列表时的横幅。
        appRestrictBanner = new LinearLayout(this);
        appRestrictBanner.setOrientation(LinearLayout.VERTICAL);
        appRestrictBanner.setPadding(dp(12), dp(10), dp(12), dp(10));
        appRestrictBanner.setBackground(rounded(night ? 0xFF3A2A12 : 0xFFFFF4E5, COLOR_WARN, 12));
        appRestrictBanner.setContentDescription("apps_restricted");
        appRestrictText = makeText(appRestrictBanner, "apps_restricted_text", 13, true, COLOR_WARN);
        LinearLayout grantRow = new LinearLayout(this);
        grantRow.setOrientation(LinearLayout.HORIZONTAL);
        appGrantBtn = makeActionBtn(grantRow, "授权读取应用列表", COLOR_WARN, Color.WHITE, new View.OnClickListener() {
            @Override public void onClick(View v) { requestAppListPermission(); }
        });
        appGrantBtn.setContentDescription("apps_grant");
        Button settingsBtn = makeActionBtn(grantRow, "打开系统设置", COLOR_CARD, COLOR_WARN, new View.OnClickListener() {
            @Override public void onClick(View v) { openAppDetailsSettings(); }
        });
        settingsBtn.setContentDescription("apps_settings");
        appRestrictBanner.addView(grantRow);
        LinearLayout.LayoutParams bannerLp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bannerLp.setMargins(0, dp(6), 0, dp(6));
        card.addView(appRestrictBanner, bannerLp);
        appRestrictBanner.setVisibility(View.GONE);

        appSummaryText = makeText(card, "apps_summary", 13, true, COLOR_PRIMARY);

        // R168：SOCKS5 上游先在这里添加并测试，通过后才能给应用选用。
        LinearLayout socksCard = new LinearLayout(this);
        socksCard.setOrientation(LinearLayout.VERTICAL);
        socksCard.setPadding(dp(12), dp(8), dp(12), dp(8));
        socksCard.setBackground(rounded(COLOR_BG, COLOR_BORDER, 12));
        LinearLayout socksHead = new LinearLayout(this);
        socksHead.setOrientation(LinearLayout.HORIZONTAL);
        socksHead.setGravity(Gravity.CENTER_VERTICAL);
        socksTitle = new TextView(this);
        socksTitle.setTextSize(14);
        socksTitle.setTypeface(Typeface.DEFAULT_BOLD);
        socksTitle.setTextColor(COLOR_TEXT);
        socksTitle.setContentDescription("socks5_title");
        socksHead.addView(socksTitle, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Button addSocks = new Button(this);
        addSocks.setText("＋ 添加");
        addSocks.setAllCaps(false);
        addSocks.setTextSize(12);
        addSocks.setContentDescription("socks5_add");
        styleButton(addSocks, COLOR_PRIMARY, Color.WHITE);
        addSocks.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showAddSocks5(); }
        });
        socksHead.addView(addSocks);
        socksCard.addView(socksHead);
        socksListContainer = new LinearLayout(this);
        socksListContainer.setOrientation(LinearLayout.VERTICAL);
        socksCard.addView(socksListContainer);
        makeText(socksCard, "socks5_note", 11, false, COLOR_MUTED).setText("先添加并测试通过，才能给应用选用。");
        LinearLayout.LayoutParams socksLp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        socksLp.setMargins(0, dp(6), 0, dp(6));
        card.addView(socksCard, socksLp);

        appSearchInput = new EditText(this);
        styleInput(appSearchInput);
        appSearchInput.setHint("搜索应用名或包名");
        appSearchInput.setSingleLine(true);
        appSearchInput.setContentDescription("apps_search");
        appSearchInput.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) { renderAppList(); }
            @Override public void afterTextChanged(Editable s) {}
        });
        card.addView(appSearchInput);

        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        String[] chipTags = {"apps_filter_configured", "apps_filter_all", "apps_filter_system"};
        for (int i = 0; i < 3; i++) {
            final int filter = i;
            appFilterChips[i] = makeActionBtn(chips, "", COLOR_CARD, COLOR_MUTED, new View.OnClickListener() {
                @Override public void onClick(View v) {
                    appFilter = filter;
                    renderAppList();
                }
            });
            appFilterChips[i].setContentDescription(chipTags[i]);
        }
        card.addView(chips);

        appListContainer = new LinearLayout(this);
        appListContainer.setOrientation(LinearLayout.VERTICAL);
        card.addView(appListContainer);

        makeText(card, "apps_note", 11, false, COLOR_MUTED).setText(
            "设了设备出口或 SOCKS5 后，VPN 接管未直连应用的 IPv4/IPv6 并按应用分流；认不出归属的连接会关闭。出口和 SOCKS5 需要 Android 10 或更高。Nexus 自身始终不走 VPN（防环路）。");
        return pageScroll;
    }

    private static Set<String> parseBypass(String raw) {
        Set<String> out = new HashSet<>();
        for (String line : raw.split("\n")) {
            String t = line.trim();
            if (!t.isEmpty() && !t.startsWith("#")) {
                out.add(t);
            }
        }
        return out;
    }

    private String labelForPackage(String pkg) {
        for (AppRouting.App app : allApps) {
            if (pkg.equals(app.pkg)) {
                return app.label;
            }
        }
        try {
            PackageManager pm = getPackageManager();
            CharSequence cs = pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0));
            if (cs != null && cs.length() > 0) {
                return cs.toString();
            }
        } catch (PackageManager.NameNotFoundException ignored) {
            // 已卸载或被系统隐藏：退回包名。
        }
        return pkg;
    }

    private void refreshAppRoutingState() {
        selectedBypass.clear();
        selectedBypass.addAll(parseBypass(NexusVpnService.readSmallFile(new File(networkDataDir, NexusVpnService.BYPASS_FILE))));
        configuredAppRoutes.clear();
        configuredAppRoutes.putAll(NexusVpnService.readAppRoutes(this));
        renderAppList();
    }

    /** 系统是否定义了厂商的「读取应用列表」权限（小米/HyperOS、OPPO、vivo 等）。 */
    private boolean vendorListPermissionDefined() {
        try {
            getPackageManager().getPermissionInfo(AppRouting.VENDOR_LIST_PERMISSION, 0);
            return true;
        } catch (PackageManager.NameNotFoundException e) {
            return false;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private void loadInstalledApps() {
        refreshAppRoutingState();
        if (!appsLoaded) appSummaryText.setText("正在读取已安装应用列表…");
        final String self = getPackageName();
        // 独立线程：不排在可能卡住 15 秒的核心调用后面。
        appLoader.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    PackageManager pm = getPackageManager();
                    Set<String> launchable = new HashSet<>();
                    try {
                        Intent launcher = new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER);
                        for (ResolveInfo ri : pm.queryIntentActivities(launcher, 0)) {
                            if (ri.activityInfo != null) launchable.add(ri.activityInfo.packageName);
                        }
                    } catch (RuntimeException e) {
                        android.util.Log.w("NexusMain", "launcher query failed", e);
                    }
                    List<ApplicationInfo> installed = pm.getInstalledApplications(0);
                    final List<AppRouting.App> entries = new ArrayList<>();
                    Set<String> seen = new HashSet<>();
                    if (installed != null) {
                        for (ApplicationInfo ai : installed) {
                            if (ai == null || ai.packageName == null || self.equals(ai.packageName)) continue;
                            String label = ai.packageName;
                            try {
                                CharSequence cs = pm.getApplicationLabel(ai);
                                if (cs != null && cs.length() > 0) label = cs.toString();
                            } catch (RuntimeException ignored) {
                                // 个别厂商应用读不到名字：用包名。
                            }
                            boolean isSys = (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
                            entries.add(new AppRouting.App(label, ai.packageName, isSys, launchable.contains(ai.packageName)));
                            seen.add(ai.packageName);
                        }
                    }
                    // 列表被裁剪时，桌面查询有时还能多给几个。
                    for (String pkg : launchable) {
                        if (self.equals(pkg) || seen.contains(pkg)) continue;
                        String label = pkg;
                        try {
                            CharSequence cs = pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0));
                            if (cs != null && cs.length() > 0) label = cs.toString();
                        } catch (Exception ignored) {
                            // 用包名。
                        }
                        entries.add(new AppRouting.App(label, pkg, false, true));
                    }
                    final boolean defined = vendorListPermissionDefined();
                    final boolean granted = defined
                        && checkSelfPermission(AppRouting.VENDOR_LIST_PERMISSION) == PackageManager.PERMISSION_GRANTED;
                    final boolean restricted = AppRouting.listRestricted(entries, defined, granted);
                    android.util.Log.i("NexusMain", "apps loaded: " + entries.size() + " launchable=" + launchable.size()
                        + " vendorPerm=" + defined + "/" + granted + " restricted=" + restricted);
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                            appsLoaded = true;
                            appListRestricted = restricted;
                            vendorPermissionDefined = defined;
                            allApps.clear();
                            allApps.addAll(entries);
                            refreshAppRoutingState();
                        }
                    });
                } catch (final Throwable t) {
                    android.util.Log.e("NexusMain", "loadInstalledApps failed", t);
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                            appSummaryText.setText("读取已安装应用失败：" + t.getMessage());
                        }
                    });
                }
            }
        });
    }

    private void requestAppListPermission() {
        if (vendorPermissionDefined && Build.VERSION.SDK_INT >= 23) {
            requestPermissions(new String[] {AppRouting.VENDOR_LIST_PERMISSION}, REQUEST_APP_LIST);
        } else {
            openAppDetailsSettings();
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQUEST_APP_LIST) {
            loadInstalledApps();
        }
    }

    /** 已设置但不在读到的列表里（被隐藏或已卸载）的应用也要能看到、能改回。 */
    private List<AppRouting.App> appsWithConfigured() {
        List<AppRouting.App> out = new ArrayList<>(allApps);
        Set<String> have = new HashSet<>();
        for (AppRouting.App a : allApps) have.add(a.pkg);
        Set<String> conf = new HashSet<>(selectedBypass);
        conf.addAll(configuredAppRoutes.keySet());
        for (String pkg : conf) {
            if (!have.contains(pkg)) out.add(new AppRouting.App(labelForPackage(pkg), pkg, false, false));
        }
        return out;
    }

    private void renderAppList() {
        if (appListContainer == null) return;
        appListContainer.removeAllViews();
        int configured = AppRouting.configuredCount(selectedBypass, configuredAppRoutes);
        int filter = appFilter >= 0 ? appFilter : (configured > 0 ? AppRouting.FILTER_CONFIGURED : AppRouting.FILTER_ALL);
        String[] chipLabels = {"已设置(" + configured + ")", "全部应用", "含系统应用"};
        for (int i = 0; i < 3; i++) {
            appFilterChips[i].setText(chipLabels[i]);
            appFilterChips[i].setSelected(i == filter);
            styleButton(appFilterChips[i], i == filter ? navSelected : COLOR_CARD, i == filter ? navInk : COLOR_MUTED);
        }
        if (appsLoaded) {
            appSummaryText.setText(AppRouting.summary(selectedBypass, configuredAppRoutes));
        }
        renderSocksCard();
        appRestrictBanner.setVisibility(appsLoaded && appListRestricted ? View.VISIBLE : View.GONE);
        appRestrictText.setText(vendorPermissionDefined
            ? "系统只给了 Nexus 部分应用列表。小米 / OPPO / vivo 等需要单独允许「读取应用列表」。"
            : "系统没有把已安装应用列表给 Nexus（只看到系统应用）。请在系统设置的权限里允许读取应用列表。");
        appGrantBtn.setVisibility(vendorPermissionDefined ? View.VISIBLE : View.GONE);
        if (!appsLoaded) return;

        String query = appSearchInput.getText().toString();
        // 在「已设置」里搜索时也要能找到还没设置的应用。
        int listFilter = filter == AppRouting.FILTER_CONFIGURED && !query.trim().isEmpty() ? AppRouting.FILTER_ALL : filter;
        List<AppRouting.App> shown = AppRouting.visible(appsWithConfigured(), listFilter,
            query, selectedBypass, configuredAppRoutes);
        int count = 0;
        for (final AppRouting.App app : shown) {
            appListContainer.addView(appRow(app));
            if (++count >= 150) {
                makeText(appListContainer, "apps_truncated", 12, false, COLOR_MUTED)
                    .setText("只显示前 150 个，请用上面的搜索框筛选。");
                break;
            }
        }
        if (count == 0) {
            String empty;
            if (filter == AppRouting.FILTER_CONFIGURED && appSearchInput.getText().length() == 0) {
                empty = "还没有为单独应用设置走法。点「全部应用」挑一个。";
            } else if (appListRestricted) {
                empty = "看不到应用：系统没有把应用列表给 Nexus。请点上面的「授权读取应用列表」或「打开系统设置」。";
            } else {
                empty = "没有匹配的应用。找不到时试试「含系统应用」。";
            }
            makeText(appListContainer, "apps_empty", 13, false, COLOR_MUTED).setText(empty);
        }
    }

    private int modeColor(String mode) {
        if (AppRouting.DIRECT.equals(mode)) return COLOR_WARN;
        if (mode.startsWith(AppRouting.EXIT)) return COLOR_SUCCESS;
        if (mode.startsWith(AppRouting.SOCKS5)) return COLOR_PRIMARY;
        return COLOR_MUTED;
    }

    private View appRow(final AppRouting.App app) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(10), dp(8), dp(10), dp(8));
        row.setBackground(rounded(COLOR_CARD, COLOR_BORDER, 12));
        row.setContentDescription("app_row_" + app.pkg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(4), 0, dp(4));
        row.setLayoutParams(lp);

        TextView avatar = new TextView(this);
        avatar.setText(app.label.isEmpty() ? "?" : app.label.substring(0, app.label.offsetByCodePoints(0, 1)).toUpperCase());
        avatar.setGravity(Gravity.CENTER);
        avatar.setTextColor(COLOR_PRIMARY);
        avatar.setTypeface(Typeface.DEFAULT_BOLD);
        GradientDrawable circle = new GradientDrawable();
        circle.setShape(GradientDrawable.OVAL);
        circle.setColor(night ? 0xFF233047 : 0xFFE3ECFF);
        avatar.setBackground(circle);
        LinearLayout.LayoutParams alp = new LinearLayout.LayoutParams(dp(36), dp(36));
        alp.setMargins(0, 0, dp(10), 0);
        row.addView(avatar, alp);

        LinearLayout info = new LinearLayout(this);
        info.setOrientation(LinearLayout.VERTICAL);
        TextView name = new TextView(this);
        name.setText(app.label);
        name.setTextSize(14);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        name.setTextColor(COLOR_TEXT);
        info.addView(name);
        TextView pkg = new TextView(this);
        pkg.setText(app.pkg);
        pkg.setTextSize(11);
        pkg.setTextColor(COLOR_MUTED);
        info.addView(pkg);
        row.addView(info, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        String mode = AppRouting.modeOf(app.pkg, selectedBypass, configuredAppRoutes);
        int color = modeColor(mode);
        TextView chip = new TextView(this);
        chip.setText(AppRouting.label(mode));
        chip.setTextSize(12);
        chip.setTypeface(Typeface.DEFAULT_BOLD);
        chip.setTextColor(color);
        chip.setPadding(dp(10), dp(4), dp(10), dp(4));
        chip.setMaxWidth(dp(150));
        chip.setBackground(rounded(COLOR_CARD, color, 999));
        chip.setContentDescription("app_mode_" + app.pkg);
        row.addView(chip);

        row.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { showAppModeSheet(app); }
        });
        return row;
    }

    /** 记下最近一次看到的设备，供出口候选使用；也存一份名字，VPN 没开时仍能点选。 */
    private void rememberPeers(JSONArray devArr) {
        if (devArr == null) return;
        List<AppRouting.Peer> peers = new ArrayList<>();
        StringBuilder names = new StringBuilder();
        for (int i = 0; i < devArr.length(); i++) {
            JSONObject d = devArr.optJSONObject(i);
            if (d == null) continue;
            String n = d.optString("name");
            if (n.isEmpty()) continue;
            boolean self = d.optBoolean("is_self");
            peers.add(new AppRouting.Peer(n, d.optBoolean("online"), self));
            if (!self) names.append(n).append('\n');
        }
        lastPeers.clear();
        lastPeers.addAll(peers);
        NexusVpnService.settings(this).edit().putString(PEER_NAMES_PREF, names.toString()).apply();
    }

    private List<AppRouting.Peer> knownPeers() {
        if (!lastPeers.isEmpty()) return lastPeers;
        List<AppRouting.Peer> out = new ArrayList<>();
        String saved = NexusVpnService.settings(this).getString(PEER_NAMES_PREF, "");
        for (String n : saved.split("\n")) {
            if (!n.trim().isEmpty()) out.add(new AppRouting.Peer(n.trim(), false, false));
        }
        return out;
    }

    private TextView sheetOption(LinearLayout list, String tag, String titleText, String sub, boolean selected,
                                 boolean enabled, View.OnClickListener l) {
        TextView t = new TextView(this);
        t.setText((selected ? "◉  " : "○  ") + titleText + (sub == null || sub.isEmpty() ? "" : "\n     " + sub));
        t.setTextSize(15);
        t.setTextColor(enabled ? (selected ? COLOR_PRIMARY : COLOR_TEXT) : COLOR_BORDER);
        if (selected) t.setTypeface(Typeface.DEFAULT_BOLD);
        t.setPadding(dp(12), dp(12), dp(12), dp(12));
        t.setContentDescription(tag);
        t.setEnabled(enabled);
        if (selected) t.setBackground(rounded(night ? 0xFF1E2B40 : 0xFFEFF5FF, COLOR_PRIMARY, 12));
        if (enabled) t.setOnClickListener(l);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, dp(2), 0, dp(2));
        list.addView(t, lp);
        return t;
    }

    private interface SpinnerPick {
        void pick(int position);
    }

    private Spinner sheetSpinner(LinearLayout list, String tag, List<String> items, int selected, boolean enabled,
                                 final SpinnerPick pick) {
        Spinner spinner = new Spinner(this, Spinner.MODE_DROPDOWN);
        android.widget.ArrayAdapter<String> adapter = new android.widget.ArrayAdapter<>(
            this, android.R.layout.simple_spinner_item, items);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        spinner.setAdapter(adapter);
        spinner.setSelection(selected, false);
        spinner.setEnabled(enabled);
        spinner.setContentDescription(tag);
        spinner.setBackground(rounded(COLOR_BG, COLOR_BORDER, 10));
        spinner.setPadding(dp(10), dp(6), dp(10), dp(6));
        final int[] last = {selected};
        spinner.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
            @Override
            public void onItemSelected(android.widget.AdapterView<?> parent, View view, int position, long id) {
                if (position == last[0]) return;
                last[0] = position;
                pick.pick(position);
            }

            @Override
            public void onNothingSelected(android.widget.AdapterView<?> parent) {}
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(dp(28), 0, 0, dp(6));
        list.addView(spinner, lp);
        return spinner;
    }

    private void showAppModeSheet(final AppRouting.App app) {
        final String current = AppRouting.modeOf(app.pkg, selectedBypass, configuredAppRoutes);
        final boolean exitsSupported = Build.VERSION.SDK_INT >= 29;
        final android.app.Dialog sheet = new android.app.Dialog(this);
        sheet.requestWindowFeature(android.view.Window.FEATURE_NO_TITLE);

        ScrollView scroll = new ScrollView(this);
        LinearLayout list = new LinearLayout(this);
        list.setOrientation(LinearLayout.VERTICAL);
        list.setPadding(dp(16), dp(16), dp(16), dp(16));
        list.setBackground(rounded(COLOR_CARD, COLOR_BORDER, 20));
        scroll.addView(list);

        makeText(list, "app_sheet_title", 18, true, COLOR_TEXT).setText(app.label + " 走哪里？");
        makeText(list, "app_sheet_pkg", 11, false, COLOR_MUTED).setText(app.pkg);

        sheetOption(list, "app_mode_rules", "按规则（默认）", "按域名规则分流", AppRouting.RULES.equals(current), true,
            new View.OnClickListener() {
                @Override public void onClick(View v) { sheet.dismiss(); setAppMode(app.pkg, AppRouting.RULES); }
            });
        sheetOption(list, "app_mode_direct", "直连", "不经过 Nexus VPN（也没有 .internal 解析）",
            AppRouting.DIRECT.equals(current), true,
            new View.OnClickListener() {
                @Override public void onClick(View v) { sheet.dismiss(); setAppMode(app.pkg, AppRouting.DIRECT); }
            });

        // 设备出口：一个下拉菜单。
        final List<AppRouting.Peer> candidates = AppRouting.exitCandidates(knownPeers(), configuredAppRoutes);
        final List<String> exitItems = new ArrayList<>();
        boolean isExit = current.startsWith(AppRouting.EXIT);
        int exitSelected = -1;
        for (int i = 0; i < candidates.size(); i++) {
            AppRouting.Peer p = candidates.get(i);
            exitItems.add(p.name + (p.online ? " · 在线" : " · 离线或未知"));
            if (isExit && (AppRouting.EXIT + p.name).equals(current)) exitSelected = i;
        }
        exitItems.add("其他设备名…");
        final int exitOffset = exitSelected < 0 ? 1 : 0;
        if (exitSelected < 0) exitItems.add(0, candidates.isEmpty() ? "还没看到其他设备，可手填" : "选择设备…");
        final Spinner[] exitSpinner = new Spinner[1];
        sheetOption(list, "app_mode_exit", "设备出口", exitsSupported ? "" : "需要 Android 10 或更高", isExit,
            exitsSupported, new View.OnClickListener() {
                @Override public void onClick(View v) { if (exitSpinner[0] != null) exitSpinner[0].performClick(); }
            });
        exitSpinner[0] = sheetSpinner(list, "app_exit_spinner", exitItems, exitSelected < 0 ? 0 : exitSelected,
            exitsSupported, new SpinnerPick() {
                @Override
                public void pick(int position) {
                    int index = position - exitOffset;
                    if (index < 0) return;
                    sheet.dismiss();
                    if (index >= candidates.size()) {
                        promptExitName(app, current);
                    } else {
                        setAppMode(app.pkg, AppRouting.EXIT + candidates.get(index).name);
                    }
                }
            });

        // SOCKS5：只能从已添加并测试通过的上游里选。
        final List<String> verified = AppRouting.verifiedAddresses(loadUpstreams());
        boolean isSocks = current.startsWith(AppRouting.SOCKS5);
        String currentSocks = isSocks ? current.substring(AppRouting.SOCKS5.length()) : "";
        final List<String> socksItems = new ArrayList<>(verified);
        int socksSelected = isSocks ? verified.indexOf(currentSocks) : -1;
        final int socksOffset = socksSelected < 0 ? 1 : 0;
        if (socksSelected < 0) {
            socksItems.add(0, isSocks ? "当前：" + currentSocks + "（未通过测试）" : "选择 SOCKS5…");
        }
        boolean socksUsable = exitsSupported && !verified.isEmpty();
        final Spinner[] socksSpinner = new Spinner[1];
        sheetOption(list, "app_mode_socks5", "SOCKS5",
            !exitsSupported ? "需要 Android 10 或更高"
                : verified.isEmpty() ? "还没有可用的 SOCKS5，先添加并测试" : "只列出测试通过的上游",
            isSocks, socksUsable, new View.OnClickListener() {
                @Override public void onClick(View v) { if (socksSpinner[0] != null) socksSpinner[0].performClick(); }
            });
        socksSpinner[0] = sheetSpinner(list, "app_socks5_spinner", socksItems, socksSelected < 0 ? 0 : socksSelected,
            socksUsable, new SpinnerPick() {
                @Override
                public void pick(int position) {
                    int index = position - socksOffset;
                    if (index < 0 || index >= verified.size()) return;
                    sheet.dismiss();
                    setAppMode(app.pkg, AppRouting.SOCKS5 + verified.get(index));
                }
            });
        if (exitsSupported) {
            TextView addSocks = makeText(list, "app_sheet_add_socks5", 13, true, COLOR_PRIMARY);
            addSocks.setText("＋ 添加 SOCKS5 上游…");
            addSocks.setPadding(dp(28), dp(4), 0, dp(8));
            addSocks.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { sheet.dismiss(); showAddSocks5(); }
            });
        }

        makeText(list, "app_sheet_note", 11, false, COLOR_MUTED).setText(
            "选中即保存；VPN 运行中会立刻按新设置重建。设了出口后认不出归属的连接会关闭。");
        Button close = new Button(this);
        close.setText("关闭");
        close.setAllCaps(false);
        close.setContentDescription("app_sheet_close");
        styleButton(close, COLOR_BG, COLOR_TEXT);
        close.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { sheet.dismiss(); }
        });
        list.addView(close);

        sheet.setContentView(scroll);
        android.view.Window w = sheet.getWindow();
        if (w != null) {
            w.setBackgroundDrawable(new android.graphics.drawable.ColorDrawable(Color.TRANSPARENT));
            w.setGravity(Gravity.BOTTOM);
            w.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        }
        sheet.show();
    }

    private void promptExitName(final AppRouting.App app, String current) {
        final EditText input = new EditText(this);
        styleInput(input);
        input.setSingleLine(true);
        input.setHint("设备名，例如 home-linux");
        input.setContentDescription("app_exit_input");
        if (current.startsWith(AppRouting.EXIT)) input.setText(current.substring(AppRouting.EXIT.length()));
        new AlertDialog.Builder(this)
            .setTitle(app.label + " · 设备出口")
            .setView(input)
            .setNegativeButton("取消", null)
            .setPositiveButton("保存", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                    String value = input.getText().toString().trim();
                    if (value.isEmpty()) {
                        Toast.makeText(MainActivity.this, "请填写设备名", Toast.LENGTH_LONG).show();
                        return;
                    }
                    setAppMode(app.pkg, AppRouting.EXIT + value);
                }
            }).show();
    }

    // ---------- SOCKS5 上游：先添加并测试，再给应用选用（R168） ----------

    private List<AppRouting.Upstream> loadUpstreams() {
        return AppRouting.withRouteUpstreams(
            AppRouting.parseUpstreams(NexusVpnService.settings(this).getString(SOCKS5_UPSTREAMS_PREF, "")),
            configuredAppRoutes);
    }

    private void saveUpstreams(List<AppRouting.Upstream> list) {
        NexusVpnService.settings(this).edit().putString(SOCKS5_UPSTREAMS_PREF, AppRouting.formatUpstreams(list)).apply();
    }

    private static final int SOCKS5_PROBE_TIMEOUT_MS = 6000;

    private void renderSocksCard() {
        if (socksListContainer == null) return;
        socksListContainer.removeAllViews();
        List<AppRouting.Upstream> ups = loadUpstreams();
        socksTitle.setText("SOCKS5 上游（" + ups.size() + "）");
        SimpleDateFormat fmt = new SimpleDateFormat("MM-dd HH:mm", Locale.getDefault());
        for (final AppRouting.Upstream u : ups) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setContentDescription("socks5_row_" + u.address);
            LinearLayout info = new LinearLayout(this);
            info.setOrientation(LinearLayout.VERTICAL);
            TextView addr = new TextView(this);
            addr.setText(u.address);
            addr.setTextSize(13);
            addr.setTypeface(Typeface.MONOSPACE);
            addr.setTextColor(COLOR_TEXT);
            info.addView(addr);
            TextView st = new TextView(this);
            st.setTextSize(11);
            st.setContentDescription("socks5_status_" + u.address);
            if (u.ok) {
                st.setText("已验证 " + fmt.format(new Date(u.checkedAtMs)));
                st.setTextColor(COLOR_SUCCESS);
            } else if (u.checkedAtMs == 0) {
                st.setText("未测试（不能选用）");
                st.setTextColor(COLOR_MUTED);
            } else {
                st.setText("测试失败：" + u.error);
                st.setTextColor(COLOR_DANGER);
            }
            info.addView(st);
            row.addView(info, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
            Button test = new Button(this);
            test.setText("测试");
            test.setAllCaps(false);
            test.setTextSize(12);
            test.setContentDescription("socks5_test_" + u.address);
            styleButton(test, COLOR_CARD, COLOR_PRIMARY);
            test.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { testSocks5(u.address, null, null); }
            });
            row.addView(test);
            Button del = new Button(this);
            del.setText("删除");
            del.setAllCaps(false);
            del.setTextSize(12);
            del.setContentDescription("socks5_delete_" + u.address);
            styleButton(del, COLOR_CARD, COLOR_DANGER);
            del.setOnClickListener(new View.OnClickListener() {
                @Override public void onClick(View v) { deleteSocks5(u.address); }
            });
            row.addView(del);
            socksListContainer.addView(row);
        }
        if (ups.isEmpty()) {
            makeText(socksListContainer, "socks5_empty", 12, false, COLOR_MUTED).setText("还没有添加 SOCKS5 上游。");
        }
    }

    /** 后台测试；结果写回名单。onDone 在主线程收到失败原因（成功为 null）。 */
    private void testSocks5(final String address, final TextView status, final SpinnerPick onDone) {
        if (status != null) status.setText("正在测试：握手 → 经它连接 " + AppRouting.PROBE_HOST + ":" + AppRouting.PROBE_PORT + "…");
        else Toast.makeText(this, "正在测试 " + address + "…", Toast.LENGTH_SHORT).show();
        appLoader.execute(new Runnable() {
            @Override
            public void run() {
                final String err = AppRouting.probeSocks5(address, AppRouting.PROBE_HOST, AppRouting.PROBE_PORT,
                    SOCKS5_PROBE_TIMEOUT_MS);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        boolean known = false;
                        for (AppRouting.Upstream u : loadUpstreams()) known |= u.address.equals(address);
                        // 添加时没通过的不进名单；已有的记下最新结果。
                        if (err == null || known) {
                            saveUpstreams(AppRouting.upsert(loadUpstreams(),
                                new AppRouting.Upstream(address, err == null, System.currentTimeMillis(), err)));
                        }
                        renderSocksCard();
                        if (status != null) status.setText(err == null ? "测试通过" : "测试失败：" + err);
                        else Toast.makeText(MainActivity.this, address + (err == null ? " 测试通过" : " 测试失败：" + err),
                            Toast.LENGTH_LONG).show();
                        if (onDone != null) onDone.pick(err == null ? 0 : 1);
                    }
                });
            }
        });
    }

    private void showAddSocks5() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(8), dp(20), 0);
        final EditText input = new EditText(this);
        styleInput(input);
        input.setSingleLine(true);
        input.setHint("主机:端口，例如 127.0.0.1:7890");
        input.setContentDescription("socks5_input");
        box.addView(input);
        final TextView status = makeText(box, "socks5_add_status", 12, false, COLOR_MUTED);
        status.setText("会先做 SOCKS5 握手，再经它连接 " + AppRouting.PROBE_HOST + ":" + AppRouting.PROBE_PORT
            + "；通过后才加入，才能给应用选用。暂不支持用户名密码。");
        final AlertDialog dialog = new AlertDialog.Builder(this)
            .setTitle("添加 SOCKS5 上游")
            .setView(box)
            .setNegativeButton("取消", null)
            .setPositiveButton("测试并添加", null)
            .create();
        dialog.setOnShowListener(new DialogInterface.OnShowListener() {
            @Override
            public void onShow(DialogInterface d) {
                final Button ok = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
                ok.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        final String value = input.getText().toString().trim();
                        if (!AppRouting.validSocks5(value)) {
                            status.setText("地址要写成 主机:端口（端口 1–65535）");
                            status.setTextColor(COLOR_DANGER);
                            return;
                        }
                        ok.setEnabled(false);
                        status.setTextColor(COLOR_MUTED);
                        testSocks5(value, status, new SpinnerPick() {
                            @Override
                            public void pick(int failed) {
                                ok.setEnabled(true);
                                if (failed == 0) {
                                    dialog.dismiss();
                                    Toast.makeText(MainActivity.this, "已添加 " + value + "，现在可以给应用选用",
                                        Toast.LENGTH_LONG).show();
                                } else {
                                    status.setTextColor(COLOR_DANGER);
                                }
                            }
                        });
                    }
                });
            }
        });
        dialog.show();
    }

    private void deleteSocks5(final String address) {
        final List<String> users = AppRouting.appsUsing(address, configuredAppRoutes);
        if (users.isEmpty()) {
            saveUpstreams(AppRouting.remove(loadUpstreams(), address));
            renderSocksCard();
            return;
        }
        StringBuilder names = new StringBuilder();
        for (String pkg : users) {
            if (names.length() > 0) names.append("、");
            names.append(labelForPackage(pkg));
        }
        new AlertDialog.Builder(this)
            .setTitle("删除 " + address + "？")
            .setMessage(users.size() + " 个应用正在用它（" + names + "）。删除后这些应用改回按规则。")
            .setNegativeButton("取消", null)
            .setPositiveButton("删除", new DialogInterface.OnClickListener() {
                @Override
                public void onClick(DialogInterface dialog, int which) {
                    for (String pkg : users) {
                        AppRouting.apply(pkg, AppRouting.RULES, selectedBypass, configuredAppRoutes);
                    }
                    persistAppRouting(users);
                    saveUpstreams(AppRouting.remove(loadUpstreams(), address));
                    renderAppList();
                    rebuildAfterRoutingChange(users.size() + " 个应用已改回按规则");
                }
            }).show();
    }

    /** R168：选一种走法即保存，另一边的设置被清掉；VPN 运行中热重建。 */
    private void setAppMode(String pkg, String mode) {
        if (appFilter < 0) {
            // 用户开始设置后固定当前筛选，免得列表在连续设置几个应用时突然收缩。
            appFilter = AppRouting.configuredCount(selectedBypass, configuredAppRoutes) > 0
                ? AppRouting.FILTER_CONFIGURED : AppRouting.FILTER_ALL;
        }
        AppRouting.apply(pkg, mode, selectedBypass, configuredAppRoutes);
        persistAppRouting(Collections.singletonList(pkg));
        renderAppList();
        rebuildAfterRoutingChange(labelForPackage(pkg) + "：" + AppRouting.label(mode));
    }

    private void persistAppRouting(List<String> pkgs) {
        List<String> sorted = new ArrayList<>(selectedBypass);
        Collections.sort(sorted);
        StringBuilder sb = new StringBuilder();
        for (String p : sorted) sb.append(p).append("\n");
        NexusVpnService.writeSmallFile(new File(networkDataDir, NexusVpnService.BYPASS_FILE), sb.toString());
        android.content.SharedPreferences.Editor edit = NexusVpnService.settings(this).edit();
        for (String pkg : pkgs) {
            String route = configuredAppRoutes.get(pkg);
            if (route == null) edit.remove(NexusVpnService.APP_ROUTE_PREFIX + pkg);
            else edit.putString(NexusVpnService.APP_ROUTE_PREFIX + pkg, route);
        }
        edit.apply();
    }

    private void rebuildAfterRoutingChange(String what) {
        if (NexusVpnService.isVpnRunning()) {
            startService(new Intent(this, NexusVpnService.class).setAction(NexusVpnService.ACTION_REBUILD));
            Toast.makeText(this, what + "，VPN 正在按新设置重建", Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this, what + "，下次启动 VPN 时生效", Toast.LENGTH_SHORT).show();
        }
    }

    // ==================== Tab 2：规则导入与回滚 ====================

    private View buildRulesTab() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(24, 24, 24, 32);

        // 导入 Clash 规则卡
        LinearLayout impCard = makeCard(col);
        makeText(impCard, "imp_title", 16, true, COLOR_TEXT).setText("导入 Clash / Mihomo 规则子集");
        makeText(impCard, "imp_desc", 12, false, COLOR_MUTED)
            .setText("支持 DOMAIN、DOMAIN-SUFFIX、IP-CIDR、IP-CIDR6；自动拦截并报告 SCRIPT/MITM 等不支持项，导入前自动保存 LKG 快照。");

        importViaInput = new EditText(this);
        styleInput(importViaInput);
        importViaInput.setHint("代理组默认出口设备名（例如 home，留空则用下方 SOCKS5）");
        importViaInput.setText("home");
        importViaInput.setSingleLine(true);
        impCard.addView(importViaInput);

        importSocks5Input = new EditText(this);
        styleInput(importSocks5Input);
        importSocks5Input.setHint("或上游 SOCKS5 地址（例如 127.0.0.1:7890）");
        importSocks5Input.setSingleLine(true);
        impCard.addView(importSocks5Input);

        importYamlInput = new EditText(this);
        styleInput(importYamlInput);
        importYamlInput.setHint("在此粘贴 Clash YAML rules: 片段…");
        importYamlInput.setMinLines(4);
        importYamlInput.setTypeface(Typeface.MONOSPACE);
        importYamlInput.setTextSize(12);
        impCard.addView(importYamlInput);

        LinearLayout btnRow1 = new LinearLayout(this);
        btnRow1.setOrientation(LinearLayout.HORIZONTAL);
        Button sampleBtn = makeActionBtn(btnRow1, "填入示例", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                importYamlInput.setText(
                    "rules:\n"
                    + "  - DOMAIN,claude.ai,PROXY\n"
                    + "  - DOMAIN-SUFFIX,ads.example.com,REJECT\n"
                    + "  - DOMAIN-SUFFIX,cn,DIRECT\n"
                    + "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve\n"
                    + "  - SCRIPT,demo,PROXY\n"
                );
            }
        });
        Button dryBtn = makeActionBtn(btnRow1, "预检审计", navSelected, navInk, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runRuleImport(true);
            }
        });
        impCard.addView(btnRow1);

        LinearLayout btnRow2 = new LinearLayout(this);
        btnRow2.setOrientation(LinearLayout.HORIZONTAL);
        makeActionBtn(btnRow2, "确认导入（替换）", COLOR_PRIMARY, Color.WHITE, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runRuleImport(false);
            }
        });
        makeActionBtn(btnRow2, "一键回滚 (LKG)", 0xFFFCE8E6, COLOR_DANGER, new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                runRuleRollback();
            }
        });
        impCard.addView(btnRow2);

        importReportText = makeText(impCard, "import_report", 12, false, COLOR_TEXT);
        importReportText.setTypeface(Typeface.MONOSPACE);

        // 当前生效规则列表卡
        LinearLayout listCard = makeCard(col);
        LinearLayout listHead = new LinearLayout(this);
        listHead.setOrientation(LinearLayout.HORIZONTAL);
        listHead.setGravity(Gravity.CENTER_VERTICAL);
        rulesCountText = makeText(listHead, "rules_count", 15, true, COLOR_TEXT);
        rulesCountText.setText("当前生效规则");
        ((LinearLayout.LayoutParams) rulesCountText.getLayoutParams()).weight = 1f;
        Button refreshRulesBtn = new Button(this);
        refreshRulesBtn.setText("刷新");
        refreshRulesBtn.setAllCaps(false);
        styleButton(refreshRulesBtn, COLOR_BG, COLOR_TEXT);
        refreshRulesBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                refreshRulesList();
            }
        });
        listHead.addView(refreshRulesBtn);
        listCard.addView(listHead);

        rulesListContainer = new LinearLayout(this);
        rulesListContainer.setOrientation(LinearLayout.VERTICAL);
        listCard.addView(rulesListContainer);

        scroll.addView(col);
        return scroll;
    }

    private void runRuleImport(final boolean dryRun) {
        final String yaml = importYamlInput.getText().toString();
        final String via = importViaInput.getText().toString().trim();
        final String socks5 = importSocks5Input.getText().toString().trim();
        final String dir = networkDataDir.getAbsolutePath();
        importReportText.setText(dryRun ? "正在预检审计…" : "正在原子导入并保存 LKG 快照…");
        worker.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    final String raw = NexusCore.nativeRouteImport(dir, yaml, via, socks5, true, dryRun);
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                            renderImportReport(raw, dryRun);
                            if (!dryRun) {
                                refreshRulesList();
                            }
                        }
                    });
                } catch (final Throwable t) {
                    android.util.Log.e("NexusMain", "F-8/I-2 runRuleImport failed", t);
                    main.post(new Runnable() {
                        @Override
                        public void run() {
                            importReportText.setText("预检/导入执行异常：" + t.getMessage());
                        }
                    });
                }
            }
        });
    }

    private void renderImportReport(String raw, boolean dryRun) {
        if (raw == null || raw.trim().isEmpty()) {
            importReportText.setText("预检/导入未返回有效结果（核心返回空响应）");
            return;
        }
        try {
            JSONObject obj = new JSONObject(raw);
            if (!obj.optBoolean("ok")) {
                importReportText.setText("失败：" + obj.optString("error"));
                return;
            }
            StringBuilder sb = new StringBuilder();
            if (dryRun) {
                sb.append("【预检结果】可导入 ").append(obj.optInt("imported_count")).append(" 条");
            } else {
                sb.append("【导入成功】当前生效共 ").append(obj.optInt("total")).append(" 条（旧规则已保存为 LKG 快照）");
            }
            JSONArray skipped = obj.optJSONArray("skipped");
            if (skipped != null && skipped.length() > 0) {
                sb.append("\n跳过 ").append(skipped.length()).append(" 条不支持/未映射规则：");
                for (int i = 0; i < skipped.length(); i++) {
                    JSONObject s = skipped.optJSONObject(i);
                    sb.append("\n  - 第").append(s.optInt("line")).append("行 ").append(s.optString("raw"))
                      .append("：").append(s.optString("reason"));
                }
            }
            JSONArray notes = obj.optJSONArray("notes");
            if (notes != null && notes.length() > 0) {
                for (int i = 0; i < notes.length(); i++) {
                    sb.append("\n提示：").append(notes.optString(i));
                }
            }
            JSONObject audit = obj.optJSONObject("audit");
            JSONArray issues = audit == null ? null : audit.optJSONArray("issues");
            if (issues != null && issues.length() > 0) {
                sb.append("\n审计告警 ").append(issues.length()).append(" 项：");
                for (int i = 0; i < issues.length(); i++) {
                    sb.append("\n  ! ").append(issues.optJSONObject(i).optString("message"));
                }
            }
            importReportText.setText(sb.toString());
        } catch (JSONException e) {
            importReportText.setText("解析报告失败：" + raw);
        }
    }

    private void runRuleRollback() {
        final String dir = networkDataDir.getAbsolutePath();
        worker.execute(new Runnable() {
            @Override
            public void run() {
                final String raw = NexusCore.nativeRouteRollback(dir);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            JSONObject obj = new JSONObject(raw);
                            if (obj.optBoolean("ok")) {
                                importReportText.setText("【已回滚】规则表已恢复至上一份 LKG 快照。");
                                refreshRulesList();
                            } else {
                                importReportText.setText("回滚失败：" + obj.optString("error"));
                            }
                        } catch (JSONException e) {
                            importReportText.setText("回滚失败：" + raw);
                        }
                    }
                });
            }
        });
    }

    private void refreshRulesList() {
        final String dir = networkDataDir.getAbsolutePath();
        worker.execute(new Runnable() {
            @Override
            public void run() {
                final String raw = NexusCore.nativeRouteList(dir);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        rulesListContainer.removeAllViews();
                        try {
                            JSONObject obj = new JSONObject(raw);
                            if (!obj.optBoolean("ok")) {
                                rulesCountText.setText("当前生效规则（未连接核心）");
                                makeText(rulesListContainer, "rules_err", 13, false, COLOR_MUTED)
                                    .setText(obj.optString("error"));
                                return;
                            }
                            JSONArray rules = obj.optJSONArray("rules");
                            int count = rules == null ? 0 : rules.length();
                            rulesCountText.setText("当前生效规则（" + count + " 条）");
                            if (count == 0) {
                                makeText(rulesListContainer, "rules_empty", 13, false, COLOR_MUTED)
                                    .setText("暂无自定义规则：.internal 走个人服务，其余默认直连。");
                                return;
                            }
                            for (int i = 0; i < count; i++) {
                                JSONObject r = rules.optJSONObject(i);
                                final int ruleIndex = r.optInt("index");
                                LinearLayout row = new LinearLayout(MainActivity.this);
                                row.setOrientation(LinearLayout.HORIZONTAL);
                                row.setGravity(Gravity.CENTER_VERTICAL);
                                row.setPadding(0, 8, 0, 8);
                                TextView tv = new TextView(MainActivity.this);
                                tv.setText(ruleIndex + ". " + r.optString("match") + "  →  " + r.optString("outbound"));
                                tv.setTextSize(13);
                                tv.setTextColor(COLOR_TEXT);
                                row.addView(tv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
                                Button del = new Button(MainActivity.this);
                                del.setText("删");
                                del.setTextSize(11);
                                del.setAllCaps(false);
                                styleButton(del, 0xFFFCE8E6, COLOR_DANGER);
                                del.setOnClickListener(new View.OnClickListener() {
                                    @Override
                                    public void onClick(View v) {
                                        deleteRule(ruleIndex);
                                    }
                                });
                                row.addView(del);
                                rulesListContainer.addView(row);
                            }
                        } catch (JSONException e) {
                            makeText(rulesListContainer, "rules_parse_err", 13, false, COLOR_DANGER).setText(raw);
                        }
                    }
                });
            }
        });
    }

    private void deleteRule(final int index) {
        final String dir = networkDataDir.getAbsolutePath();
        worker.execute(new Runnable() {
            @Override
            public void run() {
                NexusCore.nativeRouteRm(dir, index);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        refreshRulesList();
                    }
                });
            }
        });
    }

    // ==================== Tab 3：诊断与日志 ====================

    private View buildDiagTab() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(24, 24, 24, 32);

        // G-01 / G-02：一键体检与诊断报告导出卡
        LinearLayout healthCard = makeCard(col);
        makeText(healthCard, "health_check_title", 16, true, COLOR_TEXT).setText("一键体检与诊断导出");
        makeText(healthCard, "health_check_hint", 12, false, COLOR_MUTED).setText(
            "综合检查 VPN 隧道、入网状态、代理引擎、规则静态审计与权限保活，逐项给出结论与下一步建议。");
        LinearLayout healthBtnRow = new LinearLayout(this);
        healthBtnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button runHealthBtn = makeActionBtn(healthBtnRow, "一键体检", COLOR_PRIMARY, Color.WHITE, new View.OnClickListener() {
            @Override public void onClick(View v) { runHealthCheck(); }
        });
        runHealthBtn.setContentDescription("health_check_btn");
        Button copyDiagBtn = makeActionBtn(healthBtnRow, "复制诊断报告", navSelected, navInk, new View.OnClickListener() {
            @Override public void onClick(View v) { copyDiagnosticReport(); }
        });
        copyDiagBtn.setContentDescription("copy_diag_btn");
        healthCard.addView(healthBtnRow);
        healthCheckResultText = makeText(healthCard, "health_check_result", 13, false, COLOR_TEXT);
        healthCheckResultText.setText("点击「一键体检」查看当前节点健康状况。");
        healthCheckResultText.setTextIsSelectable(true);

        // R155：DNS 解析探测卡（App 解析失败时先看这里）
        LinearLayout dnsCard = makeCard(col);
        makeText(dnsCard, "dns_probe_title", 16, true, COLOR_TEXT).setText("DNS 解析探测");
        makeText(dnsCard, "dns_probe_hint", 12, false, COLOR_MUTED).setText(
            "某个 App 连不上内网名字时，在这里输入它用的地址，看 Nexus 会怎样解析、原因和下一步。");
        dnsProbeInput = new EditText(this);
        styleInput(dnsProbeInput);
        dnsProbeInput.setHint("例如 web.home.internal，可直接粘贴 App 里的地址");
        dnsProbeInput.setSingleLine(true);
        dnsProbeInput.setContentDescription("dns_probe_input");
        dnsProbeInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI
            | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        dnsProbeInput.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_GO);
        dnsProbeInput.setOnEditorActionListener(new TextView.OnEditorActionListener() {
            @Override public boolean onEditorAction(TextView v, int actionId, android.view.KeyEvent event) {
                runDnsProbe();
                return true;
            }
        });
        dnsCard.addView(dnsProbeInput);
        LinearLayout dnsRow = new LinearLayout(this);
        dnsRow.setOrientation(LinearLayout.HORIZONTAL);
        makeActionBtn(dnsRow, "web.home.internal", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { dnsProbeInput.setText("web.home.internal"); runDnsProbe(); }
        });
        makeActionBtn(dnsRow, "探测解析", COLOR_PRIMARY, Color.WHITE, new View.OnClickListener() {
            @Override public void onClick(View v) { runDnsProbe(); }
        });
        dnsCard.addView(dnsRow);
        dnsProbeResultText = makeText(dnsCard, "dns_probe_result", 13, false, COLOR_TEXT);
        dnsProbeResultText.setTextIsSelectable(true);

        // 路由去向解释卡
        LinearLayout expCard = makeCard(col);
        makeText(expCard, "exp_title", 16, true, COLOR_TEXT).setText("路由去向解释（route explain）");
        explainInput = new EditText(this);
        styleInput(explainInput);
        explainInput.setHint("输入域名或 主机:端口，例如 claude.ai:443");
        explainInput.setText("web.home.internal:80");
        explainInput.setSingleLine(true);
        expCard.addView(explainInput);

        LinearLayout quickRow = new LinearLayout(this);
        quickRow.setOrientation(LinearLayout.HORIZONTAL);
        makeActionBtn(quickRow, "web.home.internal", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { explainInput.setText("web.home.internal:80"); runExplain(); }
        });
        makeActionBtn(quickRow, "claude.ai", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { explainInput.setText("claude.ai:443"); runExplain(); }
        });
        makeActionBtn(quickRow, "查询去向", COLOR_PRIMARY, Color.WHITE, new View.OnClickListener() {
            @Override public void onClick(View v) { runExplain(); }
        });
        expCard.addView(quickRow);
        explainResultText = makeText(expCard, "explain_result", 13, false, COLOR_TEXT);

        // 规则静态审计卡
        LinearLayout audCard = makeCard(col);
        makeText(audCard, "aud_title", 16, true, COLOR_TEXT).setText("规则静态审计（冲突 / 遮蔽 / 无效上游）");
        Button audBtn = new Button(this);
        audBtn.setText("执行静态审计");
        audBtn.setAllCaps(false);
        styleButton(audBtn, navSelected, navInk);
        audBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { runRouteAudit(); }
        });
        audCard.addView(audBtn);
        auditResultText = makeText(audCard, "audit_result", 13, false, COLOR_TEXT);

        // N3 本地脱敏流事件卡
        LinearLayout flowCard = makeCard(col);
        LinearLayout flowHead = new LinearLayout(this);
        flowHead.setOrientation(LinearLayout.HORIZONTAL);
        flowHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView flowTitle = makeText(flowHead, "flow_title", 15, true, COLOR_TEXT);
        flowTitle.setText("最近流与 DNS 观测（脱敏）");
        ((LinearLayout.LayoutParams) flowTitle.getLayoutParams()).weight = 1f;
        Button refreshFlowBtn = new Button(this);
        refreshFlowBtn.setText("刷新事件");
        refreshFlowBtn.setAllCaps(false);
        styleButton(refreshFlowBtn, COLOR_BG, COLOR_TEXT);
        refreshFlowBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { refreshFlowEvents(); }
        });
        flowHead.addView(refreshFlowBtn);
        flowCard.addView(flowHead);
        flowEventsText = makeText(flowCard, "flow_events", 11, false, COLOR_TEXT);
        flowEventsText.setTypeface(Typeface.MONOSPACE);

        // 运行日志卡
        LinearLayout logCard = makeCard(col);
        LinearLayout logHead = new LinearLayout(this);
        logHead.setOrientation(LinearLayout.HORIZONTAL);
        logHead.setGravity(Gravity.CENTER_VERTICAL);
        TextView logTitle = makeText(logHead, "log_title", 15, true, COLOR_TEXT);
        logTitle.setText("核心运行日志（daemon.log）");
        ((LinearLayout.LayoutParams) logTitle.getLayoutParams()).weight = 1f;
        Button refreshLogBtn = new Button(this);
        refreshLogBtn.setText("刷新日志");
        refreshLogBtn.setAllCaps(false);
        styleButton(refreshLogBtn, COLOR_BG, COLOR_TEXT);
        refreshLogBtn.setOnClickListener(new View.OnClickListener() {
            @Override public void onClick(View v) { refreshDaemonLog(); }
        });
        logHead.addView(refreshLogBtn);
        logCard.addView(logHead);
        LinearLayout logFilterRow = new LinearLayout(this);
        logFilterRow.setOrientation(LinearLayout.HORIZONTAL);
        btnLogCore = makeActionBtn(logFilterRow, "仅核心", COLOR_PRIMARY, Color.WHITE, new View.OnClickListener() {
            @Override public void onClick(View v) { setLogFilter("core"); }
        });
        btnLogWarn = makeActionBtn(logFilterRow, "WARN+", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { setLogFilter("warn"); }
        });
        btnLogError = makeActionBtn(logFilterRow, "ERROR", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { setLogFilter("error"); }
        });
        btnLogAll = makeActionBtn(logFilterRow, "全部", COLOR_BG, COLOR_TEXT, new View.OnClickListener() {
            @Override public void onClick(View v) { setLogFilter("all"); }
        });
        logCard.addView(logFilterRow);
        daemonLogText = makeText(logCard, "daemon_log", 11, false, COLOR_MUTED);
        daemonLogText.setTextIsSelectable(true);
        daemonLogText.setTypeface(Typeface.MONOSPACE);


        // R174：连接诊断日志（连上又断开时看这里，并一键分享日志）。放在本页最后：前面的体检与 DNS 探测卡要留在首屏（AOSP 用例按无障碍节点找它们）。
        LinearLayout connLogCard = makeCard(col);
        makeText(connLogCard, "r174_card_title", 16, true, COLOR_TEXT).setText("连接诊断日志");
        makeText(connLogCard, "r174_card_hint", 12, false, COLOR_MUTED).setText(
            "连上又断开时打开这里：看最近一小时谁断了、为什么，系统是否限制了后台，并分享日志。");
        LinearLayout connLogRow = new LinearLayout(this);
        connLogRow.setOrientation(LinearLayout.HORIZONTAL);
        Button openConnLog = makeActionBtn(connLogRow, "打开诊断日志", COLOR_PRIMARY, Color.WHITE, new View.OnClickListener() {
            @Override public void onClick(View v) { startActivity(new Intent(MainActivity.this, DiagnosticsActivity.class)); }
        });
        openConnLog.setContentDescription("r174_open");
        connLogCard.addView(connLogRow);

        scroll.addView(col);
        return scroll;
    }

    private void runExplain() {
        final String dir = networkDataDir.getAbsolutePath();
        final String target = explainInput.getText().toString().trim();
        explainResultText.setText("查询中…");
        worker.execute(new Runnable() {
            @Override
            public void run() {
                final String raw = NexusCore.nativeRouteExplain(dir, target);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            JSONObject obj = new JSONObject(raw);
                            explainResultText.setText(obj.optBoolean("ok") ? obj.optString("summary") : "失败：" + obj.optString("error"));
                        } catch (JSONException e) {
                            explainResultText.setText(raw);
                        }
                    }
                });
            }
        });
    }

    /** R155：读系统私人 DNS 设置（读不到时为空），连同 VPN 状态交给核心探测，显示结论、事实与下一步。 */
    private void runDnsProbe() {
        final String dir = networkDataDir.getAbsolutePath();
        final String name = dnsProbeInput.getText().toString().trim();
        if (name.isEmpty()) {
            dnsProbeResultText.setText("请先输入要探测的地址，例如 web.home.internal");
            return;
        }
        final String facts;
        try {
            facts = new JSONObject()
                .put("vpn_running", NexusVpnService.isVpnRunning())
                .put("full_capture", NexusVpnService.isFullCapture())
                .put("private_dns_mode", readGlobalSetting("private_dns_mode"))
                .put("private_dns_specifier", readGlobalSetting("private_dns_specifier"))
                .toString();
        } catch (JSONException e) {
            dnsProbeResultText.setText("无法准备探测参数");
            return;
        }
        dnsProbeResultText.setText("正在探测 " + name + "…（最多约 10 秒）");
        worker.execute(new Runnable() {
            @Override
            public void run() {
                final String raw = NexusCore.nativeDnsProbe(dir, name, facts);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        dnsProbeResultText.setText(dnsProbeText(raw));
                    }
                });
            }
        });
    }

    private String readGlobalSetting(String key) {
        try {
            String value = Settings.Global.getString(getContentResolver(), key);
            return value == null ? "" : value;
        } catch (RuntimeException e) {
            return "";
        }
    }

    static String dnsProbeText(String raw) {
        try {
            JSONObject obj = new JSONObject(raw);
            if (!obj.optBoolean("ok")) {
                return "无法探测：" + obj.optString("error");
            }
            String level = obj.optString("level");
            String mark = "ok".equals(level) ? "✓ " : "warn".equals(level) ? "! " : "✗ ";
            StringBuilder sb = new StringBuilder(mark).append(obj.optString("title"));
            if (obj.has("input_note")) {
                sb.append("\n（").append(obj.optString("input_note")).append("）");
            }
            JSONArray details = obj.optJSONArray("details");
            if (details != null) {
                for (int i = 0; i < details.length(); i++) {
                    sb.append("\n· ").append(details.optString(i));
                }
            }
            JSONObject privateDns = obj.optJSONObject("private_dns");
            if (privateDns != null) {
                sb.append("\n· 系统私人 DNS：").append(privateDns.optString("text"));
            }
            JSONArray next = obj.optJSONArray("next_steps");
            if (next != null && next.length() > 0) {
                sb.append("\n\n下一步：");
                for (int i = 0; i < next.length(); i++) {
                    sb.append("\n").append(i + 1).append(". ").append(next.optString(i));
                }
            }
            return sb.toString();
        } catch (JSONException e) {
            return raw;
        }
    }

    private void runRouteAudit() {
        final String dir = networkDataDir.getAbsolutePath();
        auditResultText.setText("审计中…");
        worker.execute(new Runnable() {
            @Override
            public void run() {
                final String raw = NexusCore.nativeRouteAudit(dir);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            JSONObject obj = new JSONObject(raw);
                            if (!obj.optBoolean("ok")) {
                                auditResultText.setText("失败：" + obj.optString("error"));
                                return;
                            }
                            if (obj.optBoolean("clean")) {
                                auditResultText.setText("✓ 静态审计通过：无重复、无遮蔽、无无效上游。");
                            } else {
                                JSONArray issues = obj.optJSONArray("issues");
                                StringBuilder sb = new StringBuilder("发现 " + issues.length() + " 项问题：");
                                for (int i = 0; i < issues.length(); i++) {
                                    sb.append("\n  ! ").append(issues.optJSONObject(i).optString("message"));
                                }
                                auditResultText.setText(sb.toString());
                            }
                        } catch (JSONException e) {
                            auditResultText.setText(raw);
                        }
                    }
                });
            }
        });
    }

    private void refreshFlowEvents() {
        final String dir = networkDataDir.getAbsolutePath();
        flowEventsText.setText("加载中…");
        worker.execute(new Runnable() {
            @Override
            public void run() {
                final String raw = NexusCore.nativeFlowRecent(dir, 15);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            JSONObject obj = new JSONObject(raw);
                            if (!obj.optBoolean("ok")) {
                                flowEventsText.setText("未连接核心：" + obj.optString("error"));
                                return;
                            }
                            JSONArray arr = obj.optJSONArray("events");
                            if (arr == null || arr.length() == 0) {
                                flowEventsText.setText("（暂无最近流/DNS 事件）");
                                return;
                            }
                            StringBuilder sb = new StringBuilder();
                            for (int i = 0; i < arr.length(); i++) {
                                JSONObject e = arr.optJSONObject(i);
                                sb.append("#").append(e.optLong("flow_id"))
                                  .append(" [").append(e.optString("ingress")).append("] ")
                                  .append(e.optString("target")).append(" -> ")
                                  .append(e.optString("decision")).append(" (")
                                  .append(e.optString("result")).append(")\n");
                            }
                            flowEventsText.setText(sb.toString().trim());
                        } catch (JSONException e) {
                            flowEventsText.setText(raw);
                        }
                    }
                });
            }
        });
    }

    private void setLogFilter(String mode) {
        logFilterMode = mode;
        if (btnLogCore != null) {
            styleSegment(btnLogCore, "core".equals(mode));
            styleSegment(btnLogWarn, "warn".equals(mode));
            styleSegment(btnLogError, "error".equals(mode));
            styleSegment(btnLogAll, "all".equals(mode));
        }
        refreshDaemonLog();
    }

    private void refreshDaemonLog() {
        String text = NexusVpnService.readSmallFile(new File(networkDataDir, "daemon.log"));
        if (text.isEmpty()) {
            daemonLogText.setText("（暂无日志）");
            return;
        }
        String[] lines = text.split("\n");
        java.util.List<String> filtered = new java.util.ArrayList<>();
        for (String line : lines) {
            String t = line.trim();
            if (t.isEmpty()) {
                continue;
            }
            if ("all".equals(logFilterMode)) {
                filtered.add(line);
            } else if ("error".equals(logFilterMode)) {
                if (t.contains("ERROR") || t.contains(" E ") || t.contains("panic") || t.contains("失败")) {
                    filtered.add(line);
                }
            } else if ("warn".equals(logFilterMode)) {
                if (t.contains("WARN") || t.contains("ERROR") || t.contains(" W ") || t.contains(" E ")) {
                    filtered.add(line);
                }
            } else {
                // G-04 / I-4：过滤 OpenGL/GPU 等系统噪声，保留 Nexus daemon / proxy-engine 日志行。
                if (t.contains("nexus") || t.contains("Nexus") || t.contains("proxy-engine")
                    || t.startsWith("WARN") || t.startsWith("ERROR") || t.startsWith("INFO")) {
                    filtered.add(line);
                }
            }
        }
        if (filtered.isEmpty()) {
            daemonLogText.setText("（当前过滤条件「" + logFilterMode + "」下无匹配日志，可切换「全部」查看原始记录）");
            return;
        }
        int start = Math.max(0, filtered.size() - 30);
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < filtered.size(); i++) {
            sb.append(filtered.get(i)).append("\n");
        }
        daemonLogText.setText(sb.toString().trim());
    }

    private void showHelpDialog() {
        new AlertDialog.Builder(this)
            .setTitle("Nexus Next 使用说明")
            .setMessage("Nexus Next 将你的手机、电脑与服务器连成私密个人网络：\n\n"
                + "1. 启动 VPN：在首页点击「启动 VPN」并同意系统授权。\n"
                + "2. 加入网络：复制短码或扫描二维码，在管理设备执行 nexus device approve <短码>。\n"
                + "3. 使用服务：浏览器直接访问 http://<服务>.<设备>.internal，无需记 IP 或端口。\n"
                + "4. 分流与代理：可在「分流规则」下配置应用出口、本机规则和代理订阅。\n"
                + "5. 排查问题：前往「诊断」页运行「一键体检」或「DNS 解析探测」。")
            .setPositiveButton("知道了", null)
            .show();
    }

    private void openSystemVpnSettings() {
        try {
            startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));
        } catch (ActivityNotFoundException ignored) {
            Toast.makeText(this, "请在系统「网络与互联网 → VPN」中查看 Nexus 设置", Toast.LENGTH_LONG).show();
        }
    }

    private void openAppDetailsSettings() {
        try {
            Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
            intent.setData(Uri.parse("package:" + getPackageName()));
            startActivity(intent);
        } catch (ActivityNotFoundException ignored) {
            Toast.makeText(this, "请在系统「应用管理 → Nexus」中查看权限设置", Toast.LENGTH_LONG).show();
        }
    }

    private void runHealthCheck() {
        final String dir = networkDataDir.getAbsolutePath();
        healthCheckResultText.setText("正在执行一键体检…");
        worker.execute(new Runnable() {
            @Override
            public void run() {
                final String screenRaw = NexusVpnService.isVpnRunning()
                    ? NexusCore.nativeScreen(dir, held, false, System.currentTimeMillis())
                    : "";
                final String proxyRaw = NexusCore.nativeProxyEngineSummary(dir);
                final String auditRaw = NexusCore.nativeRouteAudit(dir);
                main.post(new Runnable() {
                    @Override
                    public void run() {
                        StringBuilder sb = new StringBuilder();
                        int vpnState = NexusVpnService.getVpnState();
                        if (vpnState == NexusVpnService.STATE_CONNECTED) {
                            String up = formatDuration(NexusVpnService.getConnectedAtMs());
                            sb.append("✓ [OK] VPN 隧道：已连接").append(up.isEmpty() ? "" : ("（" + up + "）")).append("\n");
                        } else if (vpnState == NexusVpnService.STATE_CONNECTING) {
                            sb.append("! [WARN] VPN 隧道：正在连接中\n  下一步：等待数秒后重新体检。\n");
                        } else {
                            sb.append("✗ [FAIL] VPN 隧道：未启动\n  下一步：返回「首页」点击「启动 VPN」。\n");
                        }

                        if (!screenRaw.isEmpty()) {
                            try {
                                JSONObject s = new JSONObject(screenRaw);
                                String st = s.optString("state", "failed");
                                if ("joined".equals(st)) {
                                    JSONArray devs = s.optJSONArray("devices");
                                    int total = devs == null ? 0 : devs.length();
                                    int online = 0;
                                    for (int i = 0; i < total; i++) {
                                        JSONObject d = devs.optJSONObject(i);
                                        if (d != null && d.optBoolean("online")) {
                                            online++;
                                        }
                                    }
                                    sb.append("✓ [OK] 个人网络：已入网（本机 ").append(s.optString("name"))
                                      .append("，在线 ").append(online).append("/").append(total).append(" 台）\n");
                                } else if ("joining".equals(st)) {
                                    sb.append("! [WARN] 个人网络：等待管理设备批准\n  下一步：返回「首页」复制短码并在管理设备执行 nexus device approve。\n");
                                } else {
                                    sb.append("✗ [FAIL] 个人网络：").append(s.optString("message", st))
                                      .append("\n  下一步：检查网络连通性或在首页刷新加入码。\n");
                                }
                            } catch (JSONException e) {
                                sb.append("! [WARN] 个人网络：状态解析异常\n");
                            }
                        } else {
                            sb.append("! [WARN] 个人网络：VPN 未启动，暂无法检查在线设备\n");
                        }

                        try {
                            JSONObject pInfo = new JSONObject(proxyRaw);
                            boolean enabled = pInfo.optBoolean("enabled", false);
                            String pState = pInfo.optString("state", "stopped");
                            String pErr = pInfo.optString("last_error", "");
                            if (!enabled) {
                                sb.append("✓ [OK] 代理引擎：未启用（直连模式）\n");
                            } else if ("running".equals(pState)) {
                                sb.append("✓ [OK] 代理引擎：运行中\n");
                            } else {
                                sb.append("✗ [FAIL] 代理引擎：").append(pState)
                                  .append(pErr.isEmpty() ? "" : (" · " + pErr))
                                  .append("\n  下一步：进入「分流规则 → 代理订阅」查看原因并重启或回滚。\n");
                            }
                        } catch (JSONException | RuntimeException e) {
                            sb.append("! [WARN] 代理引擎：状态读取失败\n");
                        }

                        try {
                            JSONObject aInfo = new JSONObject(auditRaw);
                            if (aInfo.optBoolean("ok") && aInfo.optBoolean("clean")) {
                                sb.append("✓ [OK] 规则审计：无冲突、无遮蔽、无无效上游\n");
                            } else if (aInfo.optBoolean("ok")) {
                                JSONArray issues = aInfo.optJSONArray("issues");
                                int cnt = issues == null ? 0 : issues.length();
                                sb.append("! [WARN] 规则审计：发现 ").append(cnt)
                                  .append(" 项告警\n  下一步：点击下方「执行静态审计」查看明细并修正规则。\n");
                            } else {
                                sb.append("! [WARN] 规则审计：").append(aInfo.optString("error", "暂不可用")).append("\n");
                            }
                        } catch (JSONException e) {
                            sb.append("! [WARN] 规则审计：返回解析失败\n");
                        }

                        PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
                        boolean ignoring = pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
                        if (ignoring) {
                            sb.append("✓ [OK] 后台保活：已豁免系统电池优化\n");
                        } else {
                            sb.append("! [WARN] 后台保活：未豁免电池优化\n  下一步：在「首页」点击保活引导按钮或开启系统「始终开启的 VPN」。\n");
                        }

                        healthCheckResultText.setText(sb.toString().trim());
                    }
                });
            }
        });
    }

    private void copyDiagnosticReport() {
        StringBuilder sb = new StringBuilder();
        sb.append("=== Nexus Next 诊断报告 (").append(formatClock(System.currentTimeMillis())).append(") ===\n");
        sb.append("VPN 状态：").append(vpnBadge == null ? "" : vpnBadge.getText()).append("\n");
        sb.append("详情：").append(vpnSubtext == null ? "" : vpnSubtext.getText()).append("\n\n");
        if (healthCheckResultText != null && healthCheckResultText.getText().length() > 0) {
            sb.append("[一键体检]\n").append(healthCheckResultText.getText()).append("\n\n");
        }
        if (dnsProbeResultText != null && dnsProbeResultText.getText().length() > 0) {
            sb.append("[DNS 探测]\n").append(dnsProbeResultText.getText()).append("\n\n");
        }
        if (explainResultText != null && explainResultText.getText().length() > 0) {
            sb.append("[路由解释]\n").append(explainResultText.getText()).append("\n\n");
        }
        if (flowEventsText != null && flowEventsText.getText().length() > 0) {
            sb.append("[最近流事件]\n").append(flowEventsText.getText()).append("\n\n");
        }
        if (daemonLogText != null && daemonLogText.getText().length() > 0) {
            sb.append("[核心日志 (").append(logFilterMode).append(")]\n").append(daemonLogText.getText()).append("\n");
        }
        copyText(sb.toString().trim(), "已复制完整诊断报告到剪贴板");
    }

    private static String formatDuration(long startMs) {
        if (startMs <= 0L) {
            return "";
        }
        long secs = Math.max(0L, (System.currentTimeMillis() - startMs) / 1000L);
        long h = secs / 3600L;
        long m = (secs % 3600L) / 60L;
        long s = secs % 60L;
        if (h > 0L) {
            return String.format(Locale.US, "%d:%02d:%02d", h, m, s);
        }
        return String.format(Locale.US, "%02d:%02d", m, s);
    }

    private static String formatClock(long tsMs) {
        if (tsMs <= 0L) {
            return "";
        }
        return new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date(tsMs));
    }

    // ==================== 通用 UI 辅助 ====================

    private int dp(float size) {
        return Math.round(size * getResources().getDisplayMetrics().density);
    }

    private GradientDrawable rounded(int fill, int border, int radiusDp) {
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(fill);
        bg.setCornerRadius(dp(radiusDp));
        bg.setStroke(dp(1), border);
        return bg;
    }

    private LinearLayout makeCard(LinearLayout parent) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(16), dp(16), dp(16), dp(16));
        card.setBackground(rounded(COLOR_CARD, COLOR_BORDER, 16));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(12);
        parent.addView(card, lp);
        return card;
    }

    private TextView makeText(LinearLayout parent, String tag, int sp, boolean bold, int color) {
        TextView t = new TextView(this);
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setPadding(0, 6, 0, 6);
        t.setContentDescription(tag);
        if (bold) {
            t.setTypeface(Typeface.DEFAULT_BOLD);
        }
        parent.addView(t, new LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        return t;
    }

    private Button makeActionBtn(LinearLayout row, String label, int bgColor, int textColor, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(12);
        b.setAllCaps(false);
        styleButton(b, bgColor, textColor);
        b.setOnClickListener(l);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(4, 8, 4, 4);
        row.addView(b, lp);
        return b;
    }

    /** 阶段 3：统一输入框样式（圆角、border、内边距、字号与主题色），避免默认下划线/大字号失衡。 */
    private void styleInput(EditText input) {
        input.setBackground(rounded(night ? 0xFF161E2C : 0xFFFFFFFF, COLOR_BORDER, 12));
        input.setPadding(dp(12), dp(10), dp(12), dp(10));
        input.setTextSize(14);
        input.setTextColor(COLOR_TEXT);
        input.setHintTextColor(COLOR_MUTED);
    }

    private static void styleButton(Button b, int bgColor, int textColor) {
        // 阶段 3：统一圆角、48dp 最小触控高度、RippleDrawable 按压态。
        GradientDrawable d = new GradientDrawable();
        d.setColor(bgColor);
        d.setCornerRadius(16);
        android.content.res.ColorStateList rippleTint = android.content.res.ColorStateList.valueOf(textColor);
        android.graphics.drawable.RippleDrawable ripple = new android.graphics.drawable.RippleDrawable(
            rippleTint, d, null);
        b.setBackground(ripple);
        b.setTextColor(textColor);
        b.setMinHeight(48);
        b.setPadding(16, 12, 16, 12);
    }

    private void styleSegment(Button b, boolean active) {
        if (active) {
            styleButton(b, COLOR_PRIMARY, Color.WHITE);
        } else {
            styleButton(b, COLOR_BG, COLOR_TEXT);
        }
    }

    private void hideNetworkViews() {
        if (leaveButton != null) leaveButton.setVisibility(View.GONE);
        for (View v : new View[] {title, message, shortCode, shortCodeActionsRow, qr, longCode, copyLongCodeBtn, renewButton, devices}) {
            v.setVisibility(View.GONE);
        }
    }

    private static void show(TextView v, String text) {
        v.setText(text);
        v.setVisibility(View.VISIBLE);
    }

    private void copyText(String text, String toastMsg) {
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        cm.setPrimaryClip(ClipData.newPlainText("Nexus", text));
        Toast.makeText(this, toastMsg, Toast.LENGTH_SHORT).show();
    }
}
