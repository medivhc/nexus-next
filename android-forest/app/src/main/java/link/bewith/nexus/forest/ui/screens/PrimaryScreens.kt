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
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import link.bewith.nexus.NexusCore
import link.bewith.nexus.forest.ui.components.ForestCard
import link.bewith.nexus.forest.ui.components.ForestDashedPill
import link.bewith.nexus.forest.ui.components.ForestHeroCard
import link.bewith.nexus.forest.ui.components.ForestPill
import link.bewith.nexus.forest.ui.components.ForestSegmentedToggle
import link.bewith.nexus.forest.ui.theme.ForestTheme

/**
 * U001 · 首页（连接）
 */
@Composable
fun HomeScreen(
    onOpenDiagnostics: () -> Unit,
    onOpenInbox: () -> Unit,
    onOpenInvitePreview: () -> Unit,
    onOpenPolicyConfirm: () -> Unit,
    onGoRouting: () -> Unit,
) {
    val c = ForestTheme.colors
    val nativeReady = remember { NexusCore.isNativeAvailable() }
    var vpnEnabled by remember { mutableStateOf(false) }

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
                    text = "家庭网络",
                    color = c.textPrimary,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 1,
                )
                Icon(
                    imageVector = Icons.Outlined.KeyboardArrowDown,
                    contentDescription = "切换网络",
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
                                .background(if (vpnEnabled && nativeReady) c.success else c.textSecondary),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = when {
                                !nativeReady -> "核心未加载 · 仅界面预览"
                                vpnEnabled -> "已连接 · 直连"
                                else -> "未连接"
                            },
                            color = c.textPrimary,
                            fontSize = 19.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "本机：我的手机 · 同一时间仅保持一个 VPN",
                        color = c.textSecondary,
                        fontSize = 12.sp,
                    )
                }
                Switch(
                    checked = vpnEnabled && nativeReady,
                    onCheckedChange = { if (nativeReady) vpnEnabled = it },
                    enabled = nativeReady,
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
                    text = "策略确认示例",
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
                    Spacer(modifier = Modifier.height(4.dp))
                    ForestDashedPill("未测")
                    Spacer(modifier = Modifier.height(4.dp))
                    Text("未连接核心，无采样时间", color = c.textSecondary, fontSize = 11.sp)
                }
                Box(
                    modifier = Modifier
                        .width(1.dp)
                        .height(48.dp)
                        .background(c.border),
                )
                Spacer(modifier = Modifier.width(16.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text("吞吐", color = c.textSecondary, fontSize = 12.sp)
                    Spacer(modifier = Modifier.height(4.dp))
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        ForestDashedPill("未测")
                        Spacer(modifier = Modifier.width(8.dp))
                        ForestPill(
                            text = "测速",
                            backgroundColor = c.primarySoft,
                            contentColor = c.primary,
                        )
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text("需先连接网络", color = c.textSecondary, fontSize = 11.sp)
                }
            }
        }

        // Pending alert strip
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
                text = "待处理审批与确认入口",
                color = c.warn,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f),
            )
            Text(
                text = "查看 ›",
                color = c.warn,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }

        // 2x2 shortcut grid
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            ShortcutCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Outlined.Bolt,
                title = "电源模式",
                subtitle = "平衡",
                onClick = onOpenPolicyConfirm,
            )
            ShortcutCard(
                modifier = Modifier.weight(1f),
                icon = Icons.Outlined.Tune,
                title = "应用分流",
                subtitle = "按需分流",
                onClick = onGoRouting,
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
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
                onClick = null,
            )
        }

        Spacer(modifier = Modifier.height(12.dp))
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
    onOpenTerminal: () -> Unit,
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
            ForestPill("家庭网络 · 未同步", c.primarySoft, c.primary)
            Spacer(modifier = Modifier.weight(1f))
            IconButton(onClick = {}) {
                Icon(Icons.Outlined.Refresh, contentDescription = "刷新", tint = c.textSecondary)
            }
        }

        ForestSegmentedToggle(
            options = listOf("设备与服务", "常驻终端"),
            selectedIndex = seg,
            onSelect = {
                seg = it
                if (it == 1) onOpenTerminal()
            },
        )

        DeviceCard(
            name = "家里-Mac（示例）",
            pathLabel = "直连 · 未测",
            pathIsRelay = false,
            services = listOf("网页管理", "SSH 终端"),
            onOpenTerminal = onOpenTerminal,
        )
        DeviceCard(
            name = "云端工作站（示例）",
            pathLabel = "中继 · 未测",
            pathIsRelay = true,
            services = listOf("代码库", "VNC 桌面"),
            unmeasuredBadge = true,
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

        Text(
            text = "扩展功能",
            color = c.textSecondary,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            modifier = Modifier.padding(top = 4.dp),
        )
        PlannedRowCard(Icons.Outlined.WifiTethering, "发布本机服务", "R301 · 需授权边界确认")
        PlannedRowCard(Icons.Outlined.SwapHoriz, "跨设备文件快传", "R302 · 接收方确认后传输")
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
private fun PlannedRowCard(icon: ImageVector, title: String, subtitle: String) {
    val c = ForestTheme.colors
    ForestCard(padding = 14.dp) {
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
@Composable
fun RoutingScreen(onOpenDiagnostics: () -> Unit) {
    val c = ForestTheme.colors
    var seg by remember { mutableIntStateOf(0) }
    var search by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf("全部") }

    val apps = listOf(
        Triple("微信", "com.tencent.mm", "直连"),
        Triple("浏览器", "com.android.browser", "按规则"),
        Triple("视频助手", "com.media.video", "出口 · 云端"),
        Triple("开发工具", "com.dev.tools", "SOCKS5"),
        Triple("Nexus（本应用）", "link.bewith.nexus.forest", "已绕过"),
    )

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

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(c.warnSoft)
                .border(1.dp, c.warn.copy(alpha = 0.28f), RoundedCornerShape(16.dp))
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(
                text = "需要读取应用列表权限以显示全部应用",
                color = c.warn,
                fontSize = 12.sp,
                modifier = Modifier.weight(1f),
            )
            Text("去授权 ›", color = c.warn, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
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

        ForestCard(padding = 6.dp) {
            apps.filter { it.first.contains(search, ignoreCase = true) || it.second.contains(search, ignoreCase = true) }
                .forEachIndexed { idx, (name, pkg, mode) ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(name, color = c.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                            Text(pkg, color = c.textSecondary, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        val (bg, fg) = when (mode) {
                            "直连", "按规则" -> c.primarySoft to c.primary
                            "SOCKS5" -> c.warnSoft to c.warn
                            else -> c.subtle to c.textSecondary
                        }
                        ForestPill(text = mode, backgroundColor = bg, contentColor = fg)
                    }
                    if (idx < apps.lastIndex) {
                        HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 10.dp))
                    }
                }
        }

        ForestCard(padding = 14.dp) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("高级规则与代理", color = c.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                    Text("本地代理引擎 · DNS 探针 · Clash 导入与回滚", color = c.textSecondary, fontSize = 11.sp)
                }
                Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = c.textSecondary)
            }
            Spacer(modifier = Modifier.height(8.dp))
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("App×域名交叉规则 · 蜂窝出口", color = c.textSecondary, fontSize = 11.sp)
                ForestDashedPill("规划中")
            }
        }
        Spacer(modifier = Modifier.height(12.dp))
    }
}

/**
 * U004 · 我的（审批 · 诊断 · 设置）
 */
@Composable
fun MeScreen(
    isDark: Boolean,
    onToggleDark: () -> Unit,
    onOpenDiagnostics: () -> Unit,
    onOpenInbox: () -> Unit,
    onOpenInvitePreview: () -> Unit,
    onOpenPolicyConfirm: () -> Unit,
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
                Text("本机：我的手机 · 家庭网络", color = c.textSecondary, fontSize = 12.sp)
            }
            ForestPill(
                text = if (isDark) "暗色模式" else "浅色模式",
                backgroundColor = c.primarySoft,
                contentColor = c.primary,
                modifier = Modifier.clickable(onClick = onToggleDark),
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
                ForestPill("查看", c.warnSoft, c.warn)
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
            SettingsRow(Icons.Outlined.Description, "诊断日志与上传", "断开摘要 · 分享 / 上传排查", onClick = onOpenDiagnostics)
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.Speed, "连接归因与体检", "最近连接去向与 DNS 探针", onClick = onOpenDiagnostics)
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.Tune, "选择中继并测速", "默认公共最快 · 可自建", onClick = onOpenPolicyConfirm)
        }

        SectionLabel("手机能力与提醒")
        ForestCard(padding = 6.dp) {
            SettingsRow(Icons.Outlined.Fingerprint, "签名审批登记", "硬件生物识别", onClick = onOpenInbox)
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.NotificationsNone, "推送唤醒（UnifiedPush）", "未配置分发器", onClick = {})
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.Sensors, "手机传感器按次借用", "默认关闭 · 需每次放行", onClick = {})
        }

        SectionLabel("网络与安全")
        ForestCard(padding = 6.dp) {
            SettingsRow(Icons.Outlined.SwapHoriz, "加入新网络 / 已保存网络", "先预览邀请，不自动切换", onClick = onOpenInvitePreview)
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.Lock, "Vault 与恢复分片", "只读摘要 · 不显示秘密值", onClick = {})
            HorizontalDivider(color = c.border, modifier = Modifier.padding(horizontal = 12.dp))
            SettingsRow(Icons.Outlined.Extension, "完整插件中心", "扩展能力入口", planned = true, onClick = null)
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
