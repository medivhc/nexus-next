package link.bewith.nexus.forest.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Bolt
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.CloudUpload
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Eco
import androidx.compose.material.icons.outlined.Extension
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.KeyboardArrowDown
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.NotificationsNone
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Sensors
import androidx.compose.material.icons.outlined.Speed
import androidx.compose.material.icons.outlined.SwapHoriz
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.WifiTethering
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import link.bewith.nexus.forest.data.ForestLogic
import link.bewith.nexus.forest.data.ForestUiState
import link.bewith.nexus.forest.data.InstalledAppItem
import link.bewith.nexus.forest.data.PowerMode
import link.bewith.nexus.forest.ui.components.ForestCard
import link.bewith.nexus.forest.ui.components.ForestDashedPill
import link.bewith.nexus.forest.ui.components.ForestHeroCard
import link.bewith.nexus.forest.ui.components.ForestPill
import link.bewith.nexus.forest.ui.components.ForestSegmentedToggle
import link.bewith.nexus.forest.ui.theme.ForestTheme

/**
 * U001 · 首页（连接）
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    state: ForestUiState,
    onRunSpeedTest: () -> Unit,
    onSelectPowerMode: (PowerMode) -> Unit,
    onOpenDiagnostics: () -> Unit,
    onOpenInbox: () -> Unit,
    onOpenInvitePreview: () -> Unit,
    onOpenPolicyConfirm: () -> Unit,
    onGoRouting: () -> Unit,
    onShowMessage: (String) -> Unit,
) {
    val c = ForestTheme.colors
    var showPowerSheet by remember { mutableStateOf(false) }

    val (latencyValue, latencyCaption) = ForestLogic.formatLatency(state.latency)
    val (throughputValue, throughputCaption, canSpeedTest) = ForestLogic.formatThroughput(
        state.throughput,
        connected = state.vpnRunning && state.nativeAvailable,
        nowMs = System.currentTimeMillis(),
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(c.canvas)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = Icons.Outlined.Eco,
                contentDescription = "Nexus Forest",
                tint = c.primary,
                modifier = Modifier.size(22.dp),
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = "Nexus",
                color = c.textPrimary,
                fontSize = 20.sp,
                fontWeight = FontWeight.Bold,
            )
            Spacer(modifier = Modifier.width(10.dp))
            Row(
                modifier = Modifier
                    .clip(RoundedCornerShape(999.dp))
                    .background(c.subtle)
                    .clickable(onClick = onOpenInvitePreview)
                    .padding(horizontal = 12.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = state.currentNetworkName,
                    color = c.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                )
                Icon(
                    imageVector = Icons.Outlined.KeyboardArrowDown,
                    contentDescription = "切换或加入网络",
                    tint = c.textSecondary,
                    modifier = Modifier.size(16.dp),
                )
            }
            Spacer(modifier = Modifier.weight(1f))
            IconButton(onClick = onOpenDiagnostics) {
                Icon(
                    imageVector = Icons.Outlined.Description,
                    contentDescription = "诊断与上传日志",
                    tint = c.textSecondary,
                )
            }
        }

        // Hero VPN card
        ForestHeroCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(9.dp)
                                .clip(CircleShape)
                                .background(if (state.vpnRunning && state.nativeAvailable) c.success else c.textSecondary),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = state.statusTitle,
                            color = c.textPrimary,
                            fontSize = 19.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = state.statusSubtitle,
                        color = c.textSecondary,
                        fontSize = 12.sp,
                    )
                }
                Switch(
                    checked = state.vpnRunning && state.nativeAvailable,
                    onCheckedChange = {
                        onShowMessage("当前外壳尚未绑定 VpnService 隧道，放入 libnexus_android.so 后启用")
                    },
                    enabled = state.nativeAvailable,
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = Color.White,
                        checkedTrackColor = c.primary,
                        uncheckedThumbColor = c.card,
                        uncheckedTrackColor = c.subtle,
                    ),
                )
            }
            Spacer(modifier = Modifier.height(14.dp))
            HorizontalDivider(color = c.border)
            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = "断开 VPN 会保留本机身份",
                    color = c.textSecondary,
                    fontSize = 12.sp,
                )
                Text(
                    text = "策略确认",
                    color = c.primary,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    modifier = Modifier.clickable(onClick = onOpenPolicyConfirm),
                )
            }
        }

        // Honest telemetry card (unmeasured NEVER displays 0)
        ForestCard(padding = 16.dp) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("延迟", color = c.textSecondary, fontSize = 12.sp)
                    Spacer(modifier = Modifier.height(6.dp))
                    if (state.latency.state == "measured" && state.latency.rttMs >= 0) {
                        Text(latencyValue, color = c.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                    } else {
                        ForestDashedPill(latencyValue)
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(latencyCaption, color = c.textSecondary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
                Box(
                    modifier = Modifier
                        .width(1.dp)
                        .height(50.dp)
                        .background(c.border),
                )
                Spacer(modifier = Modifier.width(16.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text("吞吐", color = c.textSecondary, fontSize = 12.sp)
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        if (state.throughput.hasResult && !state.throughput.running) {
                            Text(throughputValue, color = c.textPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, modifier = Modifier.weight(1f))
                        } else {
                            ForestDashedPill(throughputValue)
                            Spacer(modifier = Modifier.width(8.dp))
                        }
                        ForestPill(
                            text = if (state.throughput.failed) "重试" else "测速",
                            backgroundColor = if (canSpeedTest) c.primarySoft else c.subtle,
                            contentColor = if (canSpeedTest) c.primary else c.textSecondary,
                            modifier = Modifier.clickable(onClick = onRunSpeedTest),
                        )
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(throughputCaption, color = c.textSecondary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }

        // Dynamic pending alert strip
        val pendingCount = state.approvals.size
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(c.warnSoft)
                .border(1.dp, c.warn.copy(alpha = 0.28f), RoundedCornerShape(16.dp))
                .clickable(onClick = onOpenInbox)
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = Icons.Outlined.NotificationsNone,
                contentDescription = null,
                tint = c.warn,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = if (pendingCount > 0) "$pendingCount 条待处理审批申请" else "审批与安全收件箱",
                color = c.warn,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f),
            )
            Text("查看 ›", color = c.warn, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        }

        // 2x2 shortcut grid
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            ShortcutCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Outlined.Bolt,
                title = "电源模式",
                subtitle = state.powerMode.label,
                onClick = { showPowerSheet = true },
            )
            ShortcutCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Outlined.Tune,
                title = "应用分流",
                subtitle = if (state.apps.isNotEmpty()) "${state.apps.size} 个应用" else "按需分流",
                onClick = onGoRouting,
            )
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            ShortcutCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Outlined.CloudUpload,
                title = "诊断与上传日志",
                subtitle = "导出 / 排查",
                onClick = onOpenDiagnostics,
            )
            ShortcutCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Outlined.WifiTethering,
                title = "服务发布",
                subtitle = null,
                planned = true,
                onClick = { onShowMessage("R301 手机端发布本机服务正在规划中") },
            )
        }

        Spacer(modifier = Modifier.height(12.dp))
    }

    if (showPowerSheet) {
        ModalBottomSheet(
            onDismissRequest = { showPowerSheet = false },
            containerColor = c.canvas,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text("选择电源模式", color = c.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Text("切换后立即更新本地偏好；连接核心时同步探测与转接策略。", color = c.textSecondary, fontSize = 12.sp)
                Spacer(modifier = Modifier.height(4.dp))
                PowerMode.entries.forEach { mode ->
                    val selected = state.powerMode == mode
                    ForestCard(
                        padding = 14.dp,
                        onClick = {
                            onSelectPowerMode(mode)
                            showPowerSheet = false
                        },
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    mode.label,
                                    color = if (selected) c.primary else c.textPrimary,
                                    fontSize = 15.sp,
                                    fontWeight = FontWeight.SemiBold,
                                )
                                Text(mode.description, color = c.textSecondary, fontSize = 12.sp)
                            }
                            if (selected) {
                                Icon(Icons.Outlined.Check, contentDescription = "已选中", tint = c.primary)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ShortcutCard(
    icon: ImageVector,
    title: String,
    subtitle: String?,
    modifier: Modifier = Modifier,
    planned: Boolean = false,
    onClick: (() -> Unit)?,
) {
    val c = ForestTheme.colors
    ForestCard(
        modifier = modifier,
        padding = 14.dp,
        onClick = onClick,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = if (planned) c.textSecondary else c.primary,
                modifier = Modifier.size(20.dp),
            )
            if (planned) {
                ForestDashedPill("规划中")
            } else if (subtitle != null) {
                Text(
                    text = subtitle,
                    color = c.textSecondary,
                    fontSize = 11.sp,
                    maxLines = 1,
                )
            }
        }
        Spacer(modifier = Modifier.height(10.dp))
        Text(
            text = title,
            color = if (planned) c.textSecondary else c.textPrimary,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * U002 · 网络（设备与服务）
 */
@Composable
fun NetworkScreen(
    state: ForestUiState,
    onRefresh: () -> Unit,
    onOpenTerminal: () -> Unit,
    onShowMessage: (String) -> Unit,
) {
    val c = ForestTheme.colors
    var seg by remember { mutableIntStateOf(0) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(c.canvas)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Icons.Outlined.Eco, contentDescription = null, tint = c.primary, modifier = Modifier.size(20.dp))
            Spacer(modifier = Modifier.width(6.dp))
            Text("网络", color = c.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
            Spacer(modifier = Modifier.width(8.dp))
            ForestPill(
                text = if (state.devicesLoaded) "${state.currentNetworkName} · ${state.devices.count { it.online }} 台在线"
                else "${state.currentNetworkName} · 未同步",
                backgroundColor = c.primarySoft,
                contentColor = c.primary,
            )
            Spacer(modifier = Modifier.weight(1f))
            IconButton(onClick = onRefresh) {
                Icon(Icons.Outlined.Refresh, contentDescription = "刷新", tint = c.textSecondary)
            }
        }

        ForestSegmentedToggle(
            options = listOf("设备与服务", "常驻终端"),
            selectedIndex = seg,
            onSelect = {
                seg = it
                if (it == 1) {
                    seg = 0
                    onOpenTerminal()
                }
            },
        )

        if (!state.devicesLoaded || state.devices.isEmpty()) {
            DeviceCard(
                name = "家里-Mac（示例）",
                pathLabel = "直连 · 未测",
                pathIsRelay = false,
                services = listOf("网页管理", "SSH 终端"),
                unmeasuredBadge = true,
                onOpenService = { onShowMessage("接入核心后可本机回环打开已授权服务（R209）") },
                onOpenTerminal = onOpenTerminal,
            )
            DeviceCard(
                name = "云端工作站（示例）",
                pathLabel = "中继 · 未测",
                pathIsRelay = true,
                services = listOf("代码库", "VNC 桌面"),
                unmeasuredBadge = true,
                onOpenService = { onShowMessage("接入核心后可本机回环打开已授权服务（R209）") },
                onOpenTerminal = onOpenTerminal,
            )
            ForestCard(padding = 16.dp) {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Box(modifier = Modifier.size(8.dp).clip(CircleShape).background(c.textSecondary.copy(alpha = 0.5f)))
                    Spacer(modifier = Modifier.width(8.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text("客厅迷你主机（示例）", color = c.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text("离线 · 最后在线未知", color = c.textSecondary, fontSize = 12.sp)
                    }
                    Text("离线", color = c.textSecondary, fontSize = 12.sp)
                }
            }
        } else {
            state.devices.forEach { d ->
                DeviceCard(
                    name = d.name,
                    pathLabel = if (d.rttMs >= 0) {
                        "${if (d.pathKind == "relay") "中继" else "直连"} · ${d.rttMs} ms"
                    } else {
                        "${if (d.pathKind == "relay") "中继" else "直连"} · 未测"
                    },
                    pathIsRelay = d.pathKind == "relay",
                    services = d.services,
                    unmeasuredBadge = d.rttMs < 0,
                    onOpenService = { onShowMessage("服务打开需通过核心回环映射（R209）") },
                    onOpenTerminal = onOpenTerminal,
                )
            }
        }

        Text(
            text = "扩展功能",
            color = c.textSecondary,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(top = 4.dp),
        )
        PlannedRowCard(Icons.Outlined.WifiTethering, "发布本机服务", "R301 · 需授权边界确认") {
            onShowMessage("R301 手机端发布本机服务正在规划中")
        }
        PlannedRowCard(Icons.Outlined.SwapHoriz, "跨设备文件快传", "R302 · 接收方确认后传输") {
            onShowMessage("R302 跨设备文件快传正在规划中")
        }
        Spacer(modifier = Modifier.height(12.dp))
    }
}

@Composable
private fun DeviceCard(
    name: String,
    pathLabel: String,
    pathIsRelay: Boolean,
    services: List<String>,
    unmeasuredBadge: Boolean = false,
    onOpenService: () -> Unit,
    onOpenTerminal: () -> Unit,
) {
    val c = ForestTheme.colors
    ForestCard(padding = 16.dp) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(if (pathIsRelay) c.warn else c.success),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = name,
                color = c.textPrimary,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            ForestPill(
                text = pathLabel,
                backgroundColor = if (pathIsRelay) c.warnSoft else c.primarySoft,
                contentColor = if (pathIsRelay) c.warn else c.primary,
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            services.forEach { ForestPill(it, c.subtle, c.textSecondary) }
            if (unmeasuredBadge) ForestDashedPill("未测")
        }
        Spacer(modifier = Modifier.height(12.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(999.dp))
                    .background(c.primarySoft)
                    .clickable(onClick = onOpenService)
                    .padding(vertical = 10.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text("打开服务", color = c.primary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(999.dp))
                    .background(c.primarySoft)
                    .clickable(onClick = onOpenTerminal)
                    .padding(vertical = 10.dp),
                contentAlignment = Alignment.Center,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.Terminal, contentDescription = null, tint = c.primary, modifier = Modifier.size(15.dp))
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("进入终端", color = c.primary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
    }
}

@Composable
private fun PlannedRowCard(icon: ImageVector, title: String, subtitle: String, onClick: () -> Unit) {
    val c = ForestTheme.colors
    ForestCard(padding = 14.dp, onClick = onClick) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Icon(icon, contentDescription = null, tint = c.textSecondary, modifier = Modifier.size(20.dp))
            Spacer(modifier = Modifier.width(12.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(title, color = c.textSecondary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                Text(subtitle, color = c.textSecondary.copy(alpha = 0.8f), fontSize = 11.sp)
            }
            ForestDashedPill("规划中")
        }
    }
}

/**
 * U003 · 分流（应用与规则）
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RoutingScreen(
    state: ForestUiState,
    onSetAppMode: (String, String) -> Unit,
    onRunRouteExplain: (String) -> Unit,
    onRunDnsProbe: (String) -> Unit,
    onOpenAppSettings: () -> Unit,
    onOpenDiagnostics: () -> Unit,
) {
    val c = ForestTheme.colors
    var seg by remember { mutableIntStateOf(0) }
    var search by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf("全部") }
    var selectedApp by remember { mutableStateOf<InstalledAppItem?>(null) }
    var explainInput by remember { mutableStateOf("") }
    var dnsInput by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(c.canvas)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.Eco, contentDescription = null, tint = c.primary, modifier = Modifier.size(20.dp))
            Spacer(modifier = Modifier.width(6.dp))
            Text("分流", color = c.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
            Spacer(modifier = Modifier.weight(1f))
            IconButton(onClick = onOpenDiagnostics) {
                Icon(Icons.Outlined.Description, contentDescription = "诊断", tint = c.textSecondary)
            }
        }

        ForestSegmentedToggle(
            options = listOf("应用分流", "代理与规则"),
            selectedIndex = seg,
            onSelect = { seg = it },
        )

        if (seg == 0) {
            if (state.appsRestricted) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(16.dp))
                        .background(c.warnSoft)
                        .border(1.dp, c.warn.copy(alpha = 0.28f), RoundedCornerShape(16.dp))
                        .clickable(onClick = onOpenAppSettings)
                        .padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "读取应用列表可能受限，授予权限后显示全部应用",
                        color = c.warn,
                        fontSize = 12.sp,
                        modifier = Modifier.weight(1f),
                    )
                    Text("去设置 ›", color = c.warn, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
            }

            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                placeholder = { Text("搜索应用名称或包名", color = c.textSecondary, fontSize = 13.sp) },
                leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null, tint = c.textSecondary) },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedContainerColor = c.card,
                    unfocusedContainerColor = c.card,
                    focusedBorderColor = c.primary,
                    unfocusedBorderColor = c.border,
                ),
                modifier = Modifier.fillMaxWidth(),
            )

            Row(
                modifier = Modifier.horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                listOf("全部", "按规则", "直连", "经出口", "SOCKS5").forEach { item ->
                    val active = filter == item
                    ForestPill(
                        text = item,
                        backgroundColor = if (active) c.primarySoft else c.card,
                        contentColor = if (active) c.primary else c.textSecondary,
                        modifier = Modifier
                            .border(1.dp, if (active) c.primaryBorder else c.border, RoundedCornerShape(999.dp))
                            .clickable { filter = item },
                    )
                }
            }

            val filtered = state.apps.filter { app ->
                val mode = ForestLogic.modeOf(app.packageName, state.bypassPackages, state.appRoutes)
                ForestLogic.matchesFilter(app, mode, filter, search)
            }.take(40)

            ForestCard(padding = 6.dp) {
                if (filtered.isEmpty()) {
                    Text(
                        text = if (state.apps.isEmpty()) "正在读取应用列表…" else "没有匹配的应用",
                        color = c.textSecondary,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(14.dp),
                    )
                } else {
                    filtered.forEachIndexed { idx, app ->
                        val mode = ForestLogic.modeOf(app.packageName, state.bypassPackages, state.appRoutes)
                        val label = ForestLogic.modeLabel(mode, app.isSelf)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { selectedApp = app }
                                .padding(horizontal = 10.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(app.label, color = c.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(app.packageName, color = c.textSecondary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            }
                            Spacer(modifier = Modifier.width(8.dp))
                            val (bg, fg) = when {
                                app.isSelf -> c.subtle to c.textSecondary
                                mode == ForestLogic.MODE_DIRECT || mode == ForestLogic.MODE_RULES -> c.primarySoft to c.primary
                                mode.startsWith(ForestLogic.PREFIX_SOCKS5) -> c.warnSoft to c.warn
                                else -> c.subtle to c.textSecondary
                            }
                            ForestPill(text = label, backgroundColor = bg, contentColor = fg)
                        }
                        if (idx < filtered.lastIndex) {
                            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 10.dp))
                        }
                    }
                }
            }
        } else {
            // 代理与规则分段（实装解释与 DNS 探针入口）
            ForestCard {
                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text("本地代理引擎", color = c.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                    ForestPill(
                        text = if (state.proxyEngineEnabled) "已启用" else "未启用",
                        backgroundColor = if (state.proxyEngineEnabled) c.primarySoft else c.subtle,
                        contentColor = if (state.proxyEngineEnabled) c.primary else c.textSecondary,
                    )
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(state.proxyEngineSummary, color = c.textSecondary, fontSize = 12.sp)
            }

            ForestCard {
                Text("路由去向解释", color = c.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                Spacer(modifier = Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = explainInput,
                        onValueChange = { explainInput = it },
                        placeholder = { Text("example.com:443", fontSize = 12.sp, color = c.textSecondary) },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = { onRunRouteExplain(explainInput) },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = c.primary, contentColor = c.onPrimary),
                    ) { Text("查询") }
                }
                if (state.routeExplain.summary.isNotBlank() || state.routeExplain.error.isNotBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = state.routeExplain.summary.ifBlank { state.routeExplain.error },
                        color = if (state.routeExplain.error.isNotBlank()) c.warn else c.textSecondary,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }

            ForestCard {
                Text("DNS 解析探针（R155）", color = c.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                Spacer(modifier = Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = dnsInput,
                        onValueChange = { dnsInput = it },
                        placeholder = { Text("svc.home.internal", fontSize = 12.sp, color = c.textSecondary) },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = { onRunDnsProbe(dnsInput) },
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = c.primary, contentColor = c.onPrimary),
                    ) { Text("探测") }
                }
                if (state.dnsProbe.verdict.isNotBlank() || state.dnsProbe.error.isNotBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = state.dnsProbe.verdict.ifBlank { state.dnsProbe.error },
                        color = if (state.dnsProbe.error.isNotBlank()) c.warn else c.textPrimary,
                        fontSize = 12.sp,
                    )
                    if (state.dnsProbe.warning.isNotBlank()) {
                        Text(state.dnsProbe.warning, color = c.warn, fontSize = 11.sp)
                    }
                }
            }

            ForestCard(padding = 14.dp) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("App×域名交叉规则 · 蜂窝出口", color = c.textSecondary, fontSize = 12.sp, modifier = Modifier.weight(1f))
                    ForestDashedPill("规划中")
                }
            }
        }
        Spacer(modifier = Modifier.height(12.dp))
    }

    selectedApp?.let { app ->
        val currentMode = ForestLogic.modeOf(app.packageName, state.bypassPackages, state.appRoutes)
        ModalBottomSheet(
            onDismissRequest = { selectedApp = null },
            containerColor = c.canvas,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text("「${app.label}」走哪里？", color = c.textPrimary, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                Text(app.packageName, color = c.textSecondary, fontSize = 11.sp)
                if (app.isSelf) {
                    Text("本应用必须保持绕过以防 VPN 环路，不可更改。", color = c.warn, fontSize = 12.sp)
                } else {
                    listOf(
                        ForestLogic.MODE_RULES to "按规则" to "由统一分流规则决定去向",
                        ForestLogic.MODE_DIRECT to "直连" to "绕过 VPN 直接连接网络",
                    ).forEach { (pair, desc) ->
                        val (modeKey, modeTitle) = pair
                        val active = currentMode == modeKey
                        ForestCard(
                            padding = 14.dp,
                            onClick = {
                                onSetAppMode(app.packageName, modeKey)
                                selectedApp = null
                            },
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(modeTitle, color = if (active) c.primary else c.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                                    Text(desc, color = c.textSecondary, fontSize = 11.sp)
                                }
                                if (active) Icon(Icons.Outlined.Check, contentDescription = null, tint = c.primary)
                            }
                        }
                    }
                }
                OutlinedButton(
                    onClick = { selectedApp = null },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(999.dp),
                ) { Text("关闭", color = c.textSecondary) }
            }
        }
    }
}

/**
 * U004 · 我的（审批 · 诊断 · 设置）
 */
@Composable
fun MeScreen(
    state: ForestUiState,
    effectiveDark: Boolean,
    onCycleTheme: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onOpenInbox: () -> Unit,
    onOpenInvitePreview: () -> Unit,
    onOpenPolicyConfirm: () -> Unit,
    onShowMessage: (String) -> Unit,
) {
    val c = ForestTheme.colors
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(c.canvas)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.Eco, contentDescription = null, tint = c.primary, modifier = Modifier.size(20.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("我的", color = c.textPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                }
                Text("本机：${state.currentDeviceName} · ${state.currentNetworkName}", color = c.textSecondary, fontSize = 12.sp)
            }
            ForestPill(
                text = "${state.themePreference.label}${if (effectiveDark) "·暗" else "·浅"}",
                backgroundColor = c.primarySoft,
                contentColor = c.primary,
                modifier = Modifier.clickable(onClick = onCycleTheme),
            )
        }

        // Inbox hero card
        ForestHeroCard(modifier = Modifier.clickable(onClick = onOpenInbox)) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.VerifiedUser, contentDescription = null, tint = c.primary, modifier = Modifier.size(20.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    "安全与审批收件箱",
                    color = c.textPrimary,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                )
                ForestPill(
                    text = if (state.approvals.isNotEmpty()) "${state.approvals.size} 待处理" else "查看",
                    backgroundColor = c.warnSoft,
                    contentColor = c.warn,
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                ForestPill("入网审批", c.primarySoft, c.primary)
                ForestPill("Agent 裁决", c.primarySoft, c.primary)
                ForestPill("签名审批", c.primarySoft, c.primary)
            }
        }

        SectionLabel("诊断与支持")
        ForestCard(padding = 6.dp) {
            SettingsRow(Icons.Outlined.Description, "诊断日志与上传", "断开摘要 · 分享 / 保存 / 上传排查", onClick = onOpenDiagnostics)
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.Speed, "连接归因与体检", "查看最近事件与导出报告", onClick = onOpenDiagnostics)
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.Tune, "策略变更本机确认", "核验 Always-on VPN 等前置条件", onClick = onOpenPolicyConfirm)
        }

        SectionLabel("手机能力与提醒")
        ForestCard(padding = 6.dp) {
            SettingsRow(Icons.Outlined.Fingerprint, "签名审批登记", "硬件生物识别（接入核心后启用）", onClick = onOpenInbox)
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.NotificationsNone, "推送唤醒（UnifiedPush）", "开放标准 · 可自建 ntfy", onClick = { onShowMessage("需安装并选择 UnifiedPush 分发器（R136）") })
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.Sensors, "手机传感器按次借用", "默认关闭 · 需每次放行", onClick = { onShowMessage("传感器借用默认关闭（R141）") })
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            val batteryDesc = when (state.diagSummary.batteryOptimizedIgnored) {
                true -> "已加入电池优化白名单"
                false -> "可能受后台限制，点击前往设置"
                null -> "点击检查系统电池优化设置"
            }
            SettingsRow(Icons.Outlined.Bolt, "后台保活与电池优化", batteryDesc, onClick = onOpenBatterySettings)
        }

        SectionLabel("网络与安全")
        ForestCard(padding = 6.dp) {
            SettingsRow(Icons.Outlined.SwapHoriz, "加入新网络 / 已保存网络", "先离线预览邀请，不自动切换", onClick = onOpenInvitePreview)
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.Lock, "Vault 与恢复分片", "只读摘要 · 不显示秘密值", onClick = { onShowMessage("Vault 绝不在界面展示秘密值") })
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.Extension, "完整插件中心", "扩展能力入口", planned = true, onClick = { onShowMessage("完整插件中心正在规划中") })
        }
        Spacer(modifier = Modifier.height(12.dp))
    }
}

@Composable
private fun SectionLabel(text: String) {
    Text(
        text = text,
        color = ForestTheme.colors.textSecondary,
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium,
        modifier = Modifier.padding(start = 4.dp, top = 2.dp),
    )
}

@Composable
private fun SettingsRow(
    icon: ImageVector,
    title: String,
    subtitle: String,
    planned: Boolean = false,
    onClick: (() -> Unit)?,
) {
    val c = ForestTheme.colors
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .let { if (onClick != null) it.clickable(onClick = onClick) else it }
            .padding(horizontal = 12.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = if (planned) c.textSecondary else c.primary,
            modifier = Modifier.size(20.dp),
        )
        Spacer(modifier = Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                title,
                color = if (planned) c.textSecondary else c.textPrimary,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
            )
            Text(subtitle, color = c.textSecondary, fontSize = 11.sp)
        }
        if (planned) {
            ForestDashedPill("规划中")
        } else {
            Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = c.textSecondary, modifier = Modifier.size(18.dp))
        }
    }
}
