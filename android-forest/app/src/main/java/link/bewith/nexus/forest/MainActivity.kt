package link.bewith.nexus.forest

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Scaffold
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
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
            val systemDark = isSystemInDarkTheme()
            var darkOverride by remember { mutableStateOf<Boolean?>(null) }
            val useDark = darkOverride ?: systemDark
            var showPolicyConfirm by remember { mutableStateOf(false) }

            NexusForestTheme(darkTheme = useDark) {
                val navController = rememberNavController()
                val backStack by navController.currentBackStackEntryAsState()
                val currentRoute = backStack?.destination?.route ?: "u001_home"
                val showBottomBar = currentRoute in setOf(
                    "u001_home",
                    "u002_network",
                    "u003_routing",
                    "u004_me",
                )

                Scaffold(
                    containerColor = ForestTheme.colors.canvas,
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
                                    onOpenDiagnostics = { navController.navigate("u005_diag") },
                                    onOpenInbox = { navController.navigate("u007_inbox") },
                                    onOpenInvitePreview = { navController.navigate("u008_invite") },
                                    onOpenPolicyConfirm = { showPolicyConfirm = true },
                                    onGoRouting = {
                                        navController.navigate("u003_routing") {
                                            popUpTo("u001_home") { saveState = true }
                                            launchSingleTop = true
                                            restoreState = true
                                        }
                                    },
                                )
                            }
                            composable("u002_network") {
                                NetworkScreen(onOpenTerminal = { navController.navigate("u006_terminal") })
                            }
                            composable("u003_routing") {
                                RoutingScreen(onOpenDiagnostics = { navController.navigate("u005_diag") })
                            }
                            composable("u004_me") {
                                MeScreen(
                                    isDark = useDark,
                                    onToggleDark = { darkOverride = !useDark },
                                    onOpenDiagnostics = { navController.navigate("u005_diag") },
                                    onOpenInbox = { navController.navigate("u007_inbox") },
                                    onOpenInvitePreview = { navController.navigate("u008_invite") },
                                    onOpenPolicyConfirm = { showPolicyConfirm = true },
                                )
                            }
                            composable("u005_diag") {
                                DiagnosticsUploadScreen(onBack = { navController.popBackStack() })
                            }
                            composable("u006_terminal") {
                                TerminalScreen(onBack = { navController.popBackStack() })
                            }
                            composable("u007_inbox") {
                                InboxScreen(onBack = { navController.popBackStack() })
                            }
                            composable("u008_invite") {
                                InvitePreviewScreen(onBack = { navController.popBackStack() })
                            }
                        }
                    }
                }

                if (showPolicyConfirm) {
                    PolicyConfirmSheet(onDismiss = { showPolicyConfirm = false })
                }
            }
        }
    }
}
