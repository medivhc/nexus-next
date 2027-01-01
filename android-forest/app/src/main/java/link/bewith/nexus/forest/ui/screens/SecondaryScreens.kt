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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.CloudUpload
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.RadioButtonUnchecked
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material3.AlertDialog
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
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import link.bewith.nexus.forest.data.ApprovalCardItem
import link.bewith.nexus.forest.data.ForestUiState
import link.bewith.nexus.forest.ui.components.ForestCard
import link.bewith.nexus.forest.ui.components.ForestDashedPill
import link.bewith.nexus.forest.ui.components.ForestHeroCard
import link.bewith.nexus.forest.ui.components.ForestPill
import link.bewith.nexus.forest.ui.components.ForestSecondaryTopBar
import link.bewith.nexus.forest.ui.theme.ForestTheme

/**
 * U005 · 诊断与上传日志（二级页，严格无底栏；R300 规划中 + R174 真实导出）
 */
@Composable
fun DiagnosticsUploadScreen(
    state: ForestUiState,
    reportPreviewText: String,
    onRefresh: () -> Unit,
    onShareFile: () -> Unit,
    onSaveFile: () -> Unit,
    onCopySummary: () -> Unit,
    onOpenBatterySettings: () -> Unit,
    onShowMessage: (String) -> Unit,
    onBack: () -> Unit,
) {
    val c = ForestTheme.colors
    var showPreview by remember { mutableStateOf(false) }

    Column(modifier = Modifier.fillMaxSize().background(c.canvas)) {
        ForestSecondaryTopBar(
            title = "诊断与上传日志",
            onBack = onBack,
            trailing = {
                IconButton(onClick = onRefresh) {
                    Icon(Icons.Outlined.Refresh, contentDescription = "刷新", tint = c.primary)
                }
            },
        )
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            ForestHeroCard {
                Text("最近 1 小时连接摘要", color = c.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Spacer(modifier = Modifier.height(12.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SummaryMetric(
                        Modifier.weight(1f),
                        "断开",
                        if (state.diagSummary.disconnectsLastHour >= 0) "${state.diagSummary.disconnectsLastHour} 次" else "未测",
                    )
                    SummaryMetric(
                        Modifier.weight(1f),
                        "异常重启",
                        if (state.diagSummary.crashesLastHour >= 0) "${state.diagSummary.crashesLastHour} 次" else "未测",
                    )
                    SummaryMetric(Modifier.weight(1f), "当前状态", state.diagSummary.statusText)
                }
                Spacer(modifier = Modifier.height(10.dp))
                val batteryText = when (state.diagSummary.batteryOptimizedIgnored) {
                    true -> "电池优化：已加入白名单"
                    false -> "电池优化：可能受省电限制 · 去设置 ›"
                    null -> "电池优化：点击检查系统设置 ›"
                }
                Text(
                    batteryText,
                    color = if (state.diagSummary.batteryOptimizedIgnored == false) c.warn else c.textSecondary,
                    fontSize = 12.sp,
                    modifier = Modifier.clickable(onClick = onOpenBatterySettings),
                )
            }

            ForestCard {
                // FP-R300-02：后端接收端未上线前保持禁用 + 规划中虚线胶囊
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(999.dp))
                        .background(c.primarySoft.copy(alpha = 0.7f))
                        .clickable { onShowMessage("R300 诊断日志上传接收端尚未上线，请先使用下方「分享文件 / 保存本地」") }
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.Center,
                ) {
                    Icon(Icons.Outlined.CloudUpload, contentDescription = null, tint = c.textSecondary, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("一键上传诊断日志", color = c.textSecondary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(modifier = Modifier.width(8.dp))
                    ForestDashedPill("规划中")
                }
                Spacer(modifier = Modifier.height(12.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ExportAction(Modifier.weight(1f), Icons.Outlined.Share, "分享文件", onShareFile)
                    ExportAction(Modifier.weight(1f), Icons.Outlined.Download, "保存本地", onSaveFile)
                    ExportAction(Modifier.weight(1f), Icons.Outlined.ContentCopy, "复制摘要", onCopySummary)
                }
                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        "默认已脱敏，不含密钥、令牌或流量明文。",
                        color = c.textSecondary,
                        fontSize = 11.sp,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        "预览报告",
                        color = c.primary,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.clickable { showPreview = true },
                    )
                }
            }

            ForestCard {
                Text("最近事件", color = c.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Spacer(modifier = Modifier.height(10.dp))
                state.diagSummary.events.forEach { e ->
                    TimelineItem(e.timeLabel, e.source, e.isWarn, e.message)
                }
            }

            Text(
                text = "可将导出的日志文件发给支持人员排查。",
                color = c.textSecondary,
                fontSize = 12.sp,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
            )
        }
    }

    if (showPreview) {
        AlertDialog(
            onDismissRequest = { showPreview = false },
            containerColor = c.card,
            title = { Text("脱敏报告预览", color = c.textPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold) },
            text = {
                Text(
                    reportPreviewText,
                    color = c.textSecondary,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                )
            },
            confirmButton = {
                TextButton(onClick = { showPreview = false }) { Text("关闭", color = c.primary) }
            },
        )
    }
}

@Composable
private fun SummaryMetric(modifier: Modifier, label: String, value: String) {
    val c = ForestTheme.colors
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .background(c.card)
            .border(1.dp, c.border, RoundedCornerShape(14.dp))
            .padding(vertical = 10.dp, horizontal = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(label, color = c.textSecondary, fontSize = 11.sp)
        Spacer(modifier = Modifier.height(4.dp))
        Text(value, color = c.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
    }
}

@Composable
private fun ExportAction(modifier: Modifier, icon: ImageVector, label: String, onClick: () -> Unit) {
    val c = ForestTheme.colors
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(c.primarySoft)
            .clickable(onClick = onClick)
            .padding(vertical = 10.dp, horizontal = 6.dp),
        horizontalArrangement = Arrangement.Center,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(icon, contentDescription = null, tint = c.primary, modifier = Modifier.size(15.dp))
        Spacer(modifier = Modifier.width(4.dp))
        Text(label, color = c.primary, fontSize = 12.sp, fontWeight = FontWeight.Medium, maxLines = 1)
    }
}

@Composable
private fun TimelineItem(time: String, source: String, isWarn: Boolean, text: String) {
    val c = ForestTheme.colors
    Row(
        modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(time, color = c.textSecondary, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
        Spacer(modifier = Modifier.width(8.dp))
        ForestPill(
            text = source,
            backgroundColor = if (isWarn) c.warnSoft else c.primarySoft,
            contentColor = if (isWarn) c.warn else c.primary,
        )
        Spacer(modifier = Modifier.width(8.dp))
        Text(text, color = c.textPrimary, fontSize = 12.sp, modifier = Modifier.weight(1f))
    }
}

/**
 * U006 · 常驻终端快捷键页（二级页，严格无底栏）
 */
@Composable
fun TerminalScreen(
    onShowMessage: (String) -> Unit,
    onBack: () -> Unit,
) {
    val c = ForestTheme.colors
    val clipboard = LocalClipboardManager.current
    var session by remember { mutableStateOf("会话 1 · bash") }
    var ctrlLocked by remember { mutableStateOf(false) }
    var altLocked by remember { mutableStateOf(false) }
    var buffer by remember {
        mutableStateOf("user@home-mac ~ $ ls -la\nnexus-service running\n[INFO] uptime: 12 days\nuser@home-mac ~ $ ")
    }

    Column(modifier = Modifier.fillMaxSize().background(c.canvas)) {
        ForestSecondaryTopBar(
            title = "家里-Mac · 终端",
            subtitle = "会话预览 · 直连路径未测",
            onBack = onBack,
            trailing = {
                IconButton(onClick = { onShowMessage("接入核心后可创建远端持久终端会话（R05）") }) {
                    Icon(Icons.Outlined.Add, contentDescription = "新建会话", tint = c.primary)
                }
            },
        )
        Row(
            modifier = Modifier
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            listOf("会话 1 · bash", "会话 2 · logs", "接回说明").forEach { item ->
                val active = session == item
                ForestPill(
                    text = item,
                    backgroundColor = if (active) c.primarySoft else c.card,
                    contentColor = if (active) c.primary else c.textSecondary,
                    modifier = Modifier
                        .border(1.dp, if (active) c.primaryBorder else c.border, RoundedCornerShape(999.dp))
                        .clickable { session = item },
                )
            }
        }

        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp)
                .clip(RoundedCornerShape(20.dp))
                .background(c.terminalBg)
                .verticalScroll(rememberScrollState())
                .padding(14.dp),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(Color(0xFF2E261A))
                    .padding(horizontal = 10.dp, vertical = 7.dp),
            ) {
                Text(
                    "网络切换时远端会话继续运行，重连可自动附着同一会话",
                    color = Color(0xFFD9A05B),
                    fontSize = 11.sp,
                )
            }
            Spacer(modifier = Modifier.height(14.dp))
            Text(
                text = if (session == "接回说明") {
                    "• 结束会话或授权撤销时不会自动重建。\n• 回连前校验相同节点与会话 ID，避免串会话。\n• 终端回附不代表底层 QUIC 流无中断。"
                } else {
                    "$buffer█"
                },
                color = Color(0xFFD6E6DC),
                fontFamily = FontFamily.Monospace,
                fontSize = 13.sp,
                lineHeight = 20.sp,
            )
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                ShortcutKey(Modifier.weight(1f), "Esc") { buffer += "<Esc>" }
                ShortcutKey(Modifier.weight(1f), "Tab") { buffer += "  " }
                ShortcutKey(Modifier.weight(1f), "Ctrl", active = ctrlLocked) { ctrlLocked = !ctrlLocked }
                ShortcutKey(Modifier.weight(1f), "Alt", active = altLocked) { altLocked = !altLocked }
                ShortcutKey(Modifier.weight(1.3f), "Ctrl+C") { buffer += "^C\nuser@home-mac ~ $ " }
                ShortcutKey(Modifier.weight(1.3f), "Ctrl+D") { buffer += "^D\n" }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                ShortcutKey(Modifier.weight(1f), "↑") { onShowMessage("已发送方向键 ↑") }
                ShortcutKey(Modifier.weight(1f), "↓") { onShowMessage("已发送方向键 ↓") }
                ShortcutKey(Modifier.weight(1f), "←") { onShowMessage("已发送方向键 ←") }
                ShortcutKey(Modifier.weight(1f), "→") { onShowMessage("已发送方向键 →") }
                ShortcutKey(Modifier.weight(1.3f), "粘贴") {
                    val clip = clipboard.getText()?.text
                    if (!clip.isNullOrEmpty()) {
                        buffer += clip.take(120)
                    } else {
                        onShowMessage("剪贴板为空")
                    }
                }
                ShortcutKey(Modifier.weight(1.3f), "清空") { buffer = "user@home-mac ~ $ " }
            }
            Text(
                "结束会话或授权撤销时不会自动重建。",
                color = c.textSecondary,
                fontSize = 11.sp,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth().padding(top = 2.dp, bottom = 6.dp),
            )
        }
    }
}

@Composable
private fun ShortcutKey(
    modifier: Modifier,
    label: String,
    active: Boolean = false,
    onClick: () -> Unit = {},
) {
    val c = ForestTheme.colors
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(if (active) c.primary else c.card)
            .border(1.dp, if (active) c.primary else c.border, RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            label,
            color = if (active) c.onPrimary else c.textPrimary,
            fontSize = 12.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
        )
    }
}

/**
 * U007 · 统一审批收件箱详情（二级页，严格无底栏）
 */
@Composable
fun InboxScreen(
    state: ForestUiState,
    onDecide: (ApprovalCardItem, String) -> Unit,
    onBack: () -> Unit,
) {
    val c = ForestTheme.colors
    var filter by remember { mutableStateOf("全部") }

    val displayItems = if (state.approvalsLoaded && state.approvals.isNotEmpty()) {
        state.approvals
    } else {
        listOf(
            ApprovalCardItem(
                key = "preview-signed",
                node = "",
                id = "",
                kind = "signed",
                title = "Agent 请求读取配置（示例）",
                detail = "来源：工作站助手 · 单次只读排查",
                deadlineText = "需本人签名 · 示例",
                isPreviewOnly = true,
            ),
            ApprovalCardItem(
                key = "preview-enroll",
                node = "",
                id = "",
                kind = "enrollment",
                title = "新平板 · 请求加入家庭网络（示例）",
                detail = "仅授权审批设备可见；审批与签发身份分离",
                isPreviewOnly = true,
            ),
        )
    }

    val filtered = displayItems.filter {
        when (filter) {
            "入网" -> it.kind == "enrollment"
            "Agent" -> it.kind == "agent" || it.kind == "question"
            "签名" -> it.kind == "signed"
            else -> true
        }
    }

    Column(modifier = Modifier.fillMaxSize().background(c.canvas)) {
        ForestSecondaryTopBar(title = "安全与审批收件箱", onBack = onBack)
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("全部", "入网", "Agent", "签名").forEach { item ->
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

            if (filtered.isEmpty()) {
                ForestCard {
                    Text("当前分类暂无待处理审批", color = c.textSecondary, fontSize = 13.sp)
                }
            } else {
                filtered.forEach { item ->
                    ForestCard {
                        val isSigned = item.kind == "signed"
                        ForestPill(
                            text = item.deadlineText.ifBlank { if (isSigned) "需本人签名" else if (item.kind == "enrollment") "新设备入网申请" else "待审批" },
                            backgroundColor = if (isSigned) c.warnSoft else c.primarySoft,
                            contentColor = if (isSigned) c.warn else c.primary,
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(item.title, color = c.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(item.detail, color = c.textSecondary, fontSize = 12.sp)
                        Spacer(modifier = Modifier.height(12.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedButton(
                                onClick = { onDecide(item, "deny") },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(999.dp),
                            ) {
                                Text("拒绝", color = c.textSecondary)
                            }
                            Button(
                                onClick = { onDecide(item, "once") },
                                modifier = Modifier.weight(1.4f),
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = c.primary, contentColor = c.onPrimary),
                            ) {
                                Text(
                                    if (isSigned) "生物识别签名放行" else if (item.kind == "enrollment") "核验并批准" else "放行一次",
                                    maxLines = 1,
                                    fontSize = 12.sp,
                                )
                            }
                        }
                    }
                }
            }

            ForestCard {
                Text("最近裁决 · 接入核心后展示真实记录", color = c.textSecondary, fontSize = 12.sp)
            }
        }
    }
}

/**
 * U008 · 扫码 / 邀请入网预览页（独立向导，严格无底栏）
 */
@Composable
fun InvitePreviewScreen(
    state: ForestUiState,
    onInviteChanged: (String) -> Unit,
    onVerifyInvite: (String) -> Unit,
    onSaveDeviceName: (String) -> Unit,
    onShowMessage: (String) -> Unit,
    onBack: () -> Unit,
) {
    val c = ForestTheme.colors
    val clipboard = LocalClipboardManager.current
    var deviceName by remember(state.currentDeviceName) { mutableStateOf(state.currentDeviceName) }
    val preview = state.invitePreview

    Column(modifier = Modifier.fillMaxSize().background(c.canvas)) {
        ForestSecondaryTopBar(title = "确认加入网络", backLabel = "取消", onBack = onBack)
        Column(
            modifier = Modifier
                .weight(1f)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(if (preview.checked && !preview.valid) c.warnSoft else c.primarySoft)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(
                    Icons.Outlined.VerifiedUser,
                    contentDescription = null,
                    tint = if (preview.checked && !preview.valid) c.warn else c.primary,
                    modifier = Modifier.size(16.dp),
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    when {
                        preview.valid -> "已离线核验邀请格式 · 尚未联网或保存凭据"
                        preview.checked && !preview.valid -> preview.error
                        else -> "先离线核验邀请，批准后才保存且不自动切换"
                    },
                    color = if (preview.checked && !preview.valid) c.warn else c.primary,
                    fontSize = 12.sp,
                )
            }

            ForestCard {
                Text("粘贴邀请链接或邀请码", color = c.textSecondary, fontSize = 12.sp)
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = preview.rawInvite,
                    onValueChange = onInviteChanged,
                    placeholder = { Text("nexus://join?...", fontSize = 12.sp, color = c.textSecondary) },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    ForestPill(
                        text = "从剪贴板粘贴",
                        backgroundColor = c.subtle,
                        contentColor = c.textPrimary,
                        modifier = Modifier.clickable {
                            val clip = clipboard.getText()?.text
                            if (!clip.isNullOrBlank()) onInviteChanged(clip) else onShowMessage("剪贴板为空")
                        },
                    )
                    ForestPill(
                        text = "离线核验",
                        backgroundColor = c.primarySoft,
                        contentColor = c.primary,
                        modifier = Modifier.clickable { onVerifyInvite(preview.rawInvite) },
                    )
                }
            }

            if (preview.valid) {
                ForestHeroCard {
                    Text(preview.networkName, color = c.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                    Spacer(modifier = Modifier.height(12.dp))
                    PreviewRow("邀请来源", preview.issuer)
                    HorizontalDivider(color = c.border, modifier = Modifier.padding(vertical = 8.dp))
                    PreviewRow("默认中继", preview.relayHint)
                    HorizontalDivider(color = c.border, modifier = Modifier.padding(vertical = 8.dp))
                    PreviewRow("切换策略", "批准后保存，不自动切换")
                }
            }

            ForestCard {
                Text("加入后这台手机显示为", color = c.textSecondary, fontSize = 12.sp)
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = deviceName,
                    onValueChange = { deviceName = it },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = c.primary,
                        unfocusedBorderColor = c.border,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = {
                    onSaveDeviceName(deviceName)
                    if (preview.valid) {
                        onShowMessage("设备名称已保存；接入 VpnService 后可提交入网申请")
                        onBack()
                    } else {
                        onVerifyInvite(preview.rawInvite)
                    }
                },
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = c.primary, contentColor = c.onPrimary),
            ) {
                Text(if (preview.valid) "发送入网申请" else "离线核验邀请", fontWeight = FontWeight.SemiBold)
            }
            Text(
                "普通成员设备不会持有管理根密钥。",
                color = c.textSecondary,
                fontSize = 11.sp,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun PreviewRow(label: String, value: String) {
    val c = ForestTheme.colors
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(label, color = c.textSecondary, fontSize = 13.sp)
        Text(value, color = c.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
    }
}

/**
 * U009 · 远程策略变更 · 本机确认抽屉
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PolicyConfirmSheet(
    state: ForestUiState,
    onOpenVpnSettings: () -> Unit,
    onReject: () -> Unit,
    onApprove: () -> Unit,
    onDismiss: () -> Unit,
) {
    val c = ForestTheme.colors
    val p = state.policyConfirm
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = c.canvas,
        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 20.dp)
                .padding(bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                Text("确认策略变更", color = c.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Text("来源：${p.source} · ${p.fromRevision} → ${p.toRevision}", color = c.textSecondary, fontSize = 12.sp)
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(c.warnSoft)
                    .border(1.dp, c.warn.copy(alpha = 0.28f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
            ) {
                Text(p.summary, color = c.warn, fontSize = 12.sp)
            }

            Text("前置条件核验", color = c.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            PrereqRow("始终开启 VPN", p.alwaysOnVpn, onOpenVpnSettings)
            PrereqRow("无 VPN 时阻断连接", p.lockdownVpn, onOpenVpnSettings)

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = onReject,
                    modifier = Modifier.weight(1f).height(46.dp),
                    shape = RoundedCornerShape(999.dp),
                ) {
                    Text("拒绝并保留旧版", color = c.textSecondary, fontSize = 12.sp)
                }
                Button(
                    onClick = onApprove,
                    modifier = Modifier.weight(1.1f).height(46.dp),
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = c.primary, contentColor = c.onPrimary),
                ) {
                    Text(if (p.isPreviewOnly) "示例确认" else "批准并重建 VPN", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                }
            }
            Text(
                "操作结果将生成本机回执并同步管理端。",
                color = c.textSecondary,
                fontSize = 11.sp,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun PrereqRow(label: String, status: Boolean?, onOpenSettings: () -> Unit) {
    val c = ForestTheme.colors
    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
        Icon(
            imageVector = if (status == true) Icons.Outlined.CheckCircle else Icons.Outlined.RadioButtonUnchecked,
            contentDescription = null,
            tint = when (status) {
                true -> c.primary
                false -> c.warn
                null -> c.textSecondary
            },
            modifier = Modifier.size(18.dp),
        )
        Spacer(modifier = Modifier.width(8.dp))
        Text(label, color = c.textPrimary, fontSize = 13.sp, modifier = Modifier.weight(1f))
        when (status) {
            true -> ForestPill("已满足", c.primarySoft, c.primary)
            false -> ForestPill("去设置", c.warnSoft, c.warn, modifier = Modifier.clickable(onClick = onOpenSettings))
            null -> ForestPill("系统未公开", c.subtle, c.textSecondary, modifier = Modifier.clickable(onClick = onOpenSettings))
        }
    }
}
