package link.bewith.nexus.forest

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalView
import androidx.core.content.FileProvider
import androidx.core.view.WindowCompat
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import kotlinx.coroutines.launch
import link.bewith.nexus.forest.data.ForestViewModel
import link.bewith.nexus.forest.data.ThemePreference
import link.bewith.nexus.forest.ui.components.ForestBottomBar
import link.bewith.nexus.forest.ui.screens.DiagnosticsUploadScreen
import link.bewith.nexus.forest.ui.screens.HomeScreen
import link.bewith.nexus.forest.ui.screens.InboxScreen
import link.bewith.nexus.forest.ui.screens.InvitePreviewScreen
import link.bewith.nexus.forest.ui.screens.MeScreen
import link.bewith.nexus.forest.ui.screens.NetworkScreen
import link.bewith.nexus.forest.ui.screens.PolicyConfirmSheet
import link.bewith.nexus.forest.ui.screens.RoutingScreen
import link.bewith.nexus.forest.ui.screens.TerminalScreen
import link.bewith.nexus.forest.ui.theme.ForestTheme
import link.bewith.nexus.forest.ui.theme.NexusForestTheme

/**
 * Nexus Forest 独立 Android 客户端入口（R303）。
 * - 4 个主底栏页面：U001 首页 / U002 网络 / U003 分流 / U004 我的
 * - 4 个二级页面（严格无底栏）：U005 诊断上传 / U006 终端 / U007 收件箱 / U008 入网预览
 * - 1 个底部确认抽屉：U009 策略变更本机确认
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val vm: ForestViewModel = viewModel()
            val state by vm.uiState.collectAsState()
            val systemDark = isSystemInDarkTheme()
            val useDark = when (state.themePreference) {
                ThemePreference.SYSTEM -> systemDark
                ThemePreference.LIGHT -> false
                ThemePreference.DARK -> true
            }
            val snackbarHostState = remember { SnackbarHostState() }
            val scope = rememberCoroutineScope()

            val saveDiagLauncher = rememberLauncherForActivityResult(
                contract = ActivityResultContracts.CreateDocument("text/plain"),
            ) { uri: Uri? ->
                if (uri != null) vm.writeDiagToUri(uri)
            }

            val vpnConsentLauncher = rememberLauncherForActivityResult(
                contract = ActivityResultContracts.StartActivityForResult(),
            ) { result ->
                if (result.resultCode == Activity.RESULT_OK) {
                    ContextCompat.startForegroundService(this@MainActivity, vm.startVpnIntent())
                } else {
                    vm.showMessage("已取消 VPN 授权")
                }
            }

            val toggleVpn: (Boolean) -> Unit = { enable ->
                if (!state.nativeAvailable) {
                    vm.showMessage("未打包 libnexus_android.so，无法启动 VPN")
                } else if (enable) {
                    val prepareIntent = VpnService.prepare(this@MainActivity)
                    if (prepareIntent != null) {
                        vpnConsentLauncher.launch(prepareIntent)
                    } else {
                        ContextCompat.startForegroundService(this@MainActivity, vm.startVpnIntent())
                    }
                } else {
                    startService(vm.stopVpnIntent())
                }
            }

            LaunchedEffect(state.snackbarMessage) {
                val msg = state.snackbarMessage
                if (!msg.isNullOrBlank()) {
                    snackbarHostState.showSnackbar(msg)
                    vm.consumeMessage()
                }
            }

            NexusForestTheme(darkTheme = useDark) {
                val view = LocalView.current
                val barColor = ForestTheme.colors.canvas.toArgb()
                val navBarColor = (if (useDark) ForestTheme.colors.canvas else ForestTheme.colors.card).toArgb()
                SideEffect {
                    window.statusBarColor = barColor
                    window.navigationBarColor = navBarColor
                    val controller = WindowCompat.getInsetsController(window, view)
                    controller.isAppearanceLightStatusBars = !useDark
                    controller.isAppearanceLightNavigationBars = !useDark
                }
                val navController = rememberNavController()
                val backStack by navController.currentBackStackEntryAsState()
                val currentRoute = backStack?.destination?.route ?: "u001_home"
                val showBottomBar = currentRoute in setOf(
                    "u001_home",
                    "u002_network",
                    "u003_routing",
                    "u004_me",
                )

                val openAppSettings = {
                    runCatching {
                        startActivity(
                            Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                data = Uri.fromParts("package", packageName, null)
                            },
                        )
                    }.onFailure { vm.showMessage("无法打开系统应用设置") }
                    Unit
                }

                val openBatterySettings = {
                    runCatching {
                        startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                    }.onFailure { openAppSettings() }
                    Unit
                }

                val openVpnSettings = {
                    runCatching {
                        startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
                    }.onFailure { vm.showMessage("无法打开系统 VPN 设置") }
                    Unit
                }

                Scaffold(
                    containerColor = ForestTheme.colors.canvas,
                    snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
                    bottomBar = {
                        if (showBottomBar) {
                            ForestBottomBar(
                                currentRoute = currentRoute,
                                onNavigate = { route ->
                                    navController.navigate(route) {
                                        popUpTo("u001_home") { saveState = true }
                                        launchSingleTop = true
                                        restoreState = true
                                    }
                                },
                            )
                        }
                    },
                ) { innerPadding ->
                    Box(modifier = Modifier.fillMaxSize().padding(innerPadding)) {
                        NavHost(
                            navController = navController,
                            startDestination = "u001_home",
                        ) {
                            composable("u001_home") {
                                HomeScreen(
                                    state = state,
                                    onToggleVpn = toggleVpn,
                                    onRunSpeedTest = vm::runSpeedTest,
                                    onSelectPowerMode = vm::setPowerMode,
                                    onOpenDiagnostics = { navController.navigate("u005_diag") },
                                    onOpenInbox = { navController.navigate("u007_inbox") },
                                    onOpenInvitePreview = { navController.navigate("u008_invite") },
                                    onOpenPolicyConfirm = vm::openPolicyConfirm,
                                    onGoRouting = {
                                        navController.navigate("u003_routing") {
                                            popUpTo("u001_home") { saveState = true }
                                            launchSingleTop = true
                                            restoreState = true
                                        }
                                    },
                                    onShowMessage = vm::showMessage,
                                )
                            }
                            composable("u002_network") {
                                NetworkScreen(
                                    state = state,
                                    onRefresh = vm::refreshAll,
                                    onOpenTerminal = { navController.navigate("u006_terminal") },
                                    onShowMessage = vm::showMessage,
                                )
                            }
                            composable("u003_routing") {
                                RoutingScreen(
                                    state = state,
                                    onSetAppMode = vm::setAppMode,
                                    onRunRouteExplain = vm::runRouteExplain,
                                    onRunDnsProbe = vm::runDnsProbe,
                                    onOpenAppSettings = openAppSettings,
                                    onOpenDiagnostics = { navController.navigate("u005_diag") },
                                )
                            }
                            composable("u004_me") {
                                MeScreen(
                                    state = state,
                                    effectiveDark = useDark,
                                    onCycleTheme = vm::cycleThemePreference,
                                    onOpenBatterySettings = openBatterySettings,
                                    onOpenDiagnostics = { navController.navigate("u005_diag") },
                                    onOpenInbox = { navController.navigate("u007_inbox") },
                                    onOpenInvitePreview = { navController.navigate("u008_invite") },
                                    onOpenPolicyConfirm = vm::openPolicyConfirm,
                                    onShowMessage = vm::showMessage,
                                )
                            }
                            composable("u005_diag") {
                                DiagnosticsUploadScreen(
                                    state = state,
                                    reportPreviewText = vm.buildReportText(),
                                    onRefresh = vm::refreshDiagnostics,
                                    onShareFile = {
                                        scope.launch {
                                            runCatching {
                                                val file = vm.writeShareDiagFile()
                                                val uri = FileProvider.getUriForFile(
                                                    this@MainActivity,
                                                    "$packageName.diag",
                                                    file,
                                                )
                                                val share = Intent(Intent.ACTION_SEND).apply {
                                                    type = "text/plain"
                                                    putExtra(Intent.EXTRA_STREAM, uri)
                                                    putExtra(Intent.EXTRA_SUBJECT, "Nexus Forest 诊断日志")
                                                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                                                }
                                                startActivity(Intent.createChooser(share, "分享诊断日志"))
                                            }.onFailure {
                                                vm.showMessage("分享失败：${it.message ?: "未知错误"}")
                                            }
                                        }
                                    },
                                    onSaveFile = {
                                        saveDiagLauncher.launch("nexus-forest-diag.txt")
                                    },
                                    onCopySummary = {
                                        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                        cm?.setPrimaryClip(ClipData.newPlainText("Nexus Forest 诊断摘要", vm.buildSummaryText()))
                                        vm.showMessage("已复制脱敏诊断摘要")
                                    },
                                    onOpenBatterySettings = openBatterySettings,
                                    onShowMessage = vm::showMessage,
                                    onBack = { navController.popBackStack() },
                                )
                            }
                            composable("u006_terminal") {
                                TerminalScreen(
                                    onShowMessage = vm::showMessage,
                                    onBack = { navController.popBackStack() },
                                )
                            }
                            composable("u007_inbox") {
                                InboxScreen(
                                    state = state,
                                    onDecide = vm::decideApproval,
                                    onBack = { navController.popBackStack() },
                                )
                            }
                            composable("u008_invite") {
                                InvitePreviewScreen(
                                    state = state,
                                    onInviteChanged = vm::updateInviteText,
                                    onVerifyInvite = vm::verifyInviteOffline,
                                    onSaveDeviceName = vm::saveDeviceName,
                                    onShowMessage = vm::showMessage,
                                    onBack = { navController.popBackStack() },
                                )
                            }
                        }
                    }
                }

                if (state.policyConfirm.visible) {
                    PolicyConfirmSheet(
                        state = state,
                        onOpenVpnSettings = openVpnSettings,
                        onReject = {
                            vm.dismissPolicyConfirm()
                            vm.showMessage("已拒绝策略变更，继续保持当前版本")
                        },
                        onApprove = {
                            vm.dismissPolicyConfirm()
                            vm.showMessage(
                                if (state.policyConfirm.isPreviewOnly) "当前为示例确认，接入核心后生成真实回执"
                                else "已提交批准请求",
                            )
                        },
                        onDismiss = vm::dismissPolicyConfirm,
                    )
                }
            }
        }
    }
}
