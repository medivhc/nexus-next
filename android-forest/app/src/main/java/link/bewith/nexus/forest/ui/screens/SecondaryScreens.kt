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
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.CloudUpload
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.RadioButtonUnchecked
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.VerifiedUser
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import link.bewith.nexus.forest.ui.components.ForestCard
import link.bewith.nexus.forest.ui.components.ForestDashedPill
import link.bewith.nexus.forest.ui.components.ForestHeroCard
import link.bewith.nexus.forest.ui.components.ForestPill
import link.bewith.nexus.forest.ui.components.ForestSecondaryTopBar
import link.bewith.nexus.forest.ui.theme.ForestTheme

/**
 * U005 · 诊断与上传日志（二级页，无底栏；R300 规划中 + R174 导出）
 */
@Composable
fun DiagnosticsUploadScreen(onBack: () -> Unit) {
    val c = ForestTheme.colors
    Column(modifier = Modifier.fillMaxSize().background(c.canvas)) {
        ForestSecondaryTopBar(title = "诊断与上传日志", onBack = onBack)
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
                    SummaryMetric(Modifier.weight(1f), "断开", "未测")
                    SummaryMetric(Modifier.weight(1f), "异常重启", "未测")
                    SummaryMetric(Modifier.weight(1f), "当前状态", "待连接")
                }
                Spacer(modifier = Modifier.height(10.dp))
                Text("后台保活：接入核心后显示电池优化检测结果", color = c.textSecondary, fontSize = 12.sp)
            }

            ForestCard {
                // R300：后端接收端未上线前保持禁用 + 规划中虚线胶囊
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(999.dp))
                        .background(c.primarySoft.copy(alpha = 0.7f))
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
                    ExportAction(Modifier.weight(1f), Icons.Outlined.Share, "分享文件")
                    ExportAction(Modifier.weight(1f), Icons.Outlined.Download, "保存本地")
                    ExportAction(Modifier.weight(1f), Icons.Outlined.ContentCopy, "复制摘要")
                }
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    "默认已脱敏，不含密钥、令牌或流量明文；上传前可预览摘要。",
                    color = c.textSecondary,
                    fontSize = 11.sp,
                )
            }

            ForestCard {
                Text("最近事件", color = c.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Spacer(modifier = Modifier.height(10.dp))
                TimelineItem("10:24", "核心", false, "等待接入 libnexus_android.so 核心运行时")
                TimelineItem("10:12", "外壳", true, "独立 Forest 外壳已就绪（link.bewith.nexus.forest）")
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
        Text(value, color = c.textPrimary, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun ExportAction(modifier: Modifier, icon: ImageVector, label: String) {
    val c = ForestTheme.colors
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(999.dp))
            .background(c.primarySoft)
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
 * U006 · 常驻终端快捷键页（二级页，无底栏）
 */
@Composable
fun TerminalScreen(onBack: () -> Unit) {
    val c = ForestTheme.colors
    var session by remember { mutableStateOf("会话 1 · bash") }
    var ctrlLocked by remember { mutableStateOf(false) }

    Column(modifier = Modifier.fillMaxSize().background(c.canvas)) {
        ForestSecondaryTopBar(
            title = "家里-Mac · 终端",
            subtitle = "会话预览 · 直连路径未测",
            onBack = onBack,
            trailing = {
                IconButton(onClick = {}) {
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
                text = "user@home-mac ~ $ ls -la\nnexus-service running\n[INFO] uptime: 12 days\nuser@home-mac ~ $ █",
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
                ShortcutKey(Modifier.weight(1f), "Esc")
                ShortcutKey(Modifier.weight(1f), "Tab")
                ShortcutKey(Modifier.weight(1f), "Ctrl", active = ctrlLocked) { ctrlLocked = !ctrlLocked }
                ShortcutKey(Modifier.weight(1f), "Alt")
                ShortcutKey(Modifier.weight(1.3f), "Ctrl+C")
                ShortcutKey(Modifier.weight(1.3f), "Ctrl+D")
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                ShortcutKey(Modifier.weight(1f), "↑")
                ShortcutKey(Modifier.weight(1f), "↓")
                ShortcutKey(Modifier.weight(1f), "←")
                ShortcutKey(Modifier.weight(1f), "→")
                ShortcutKey(Modifier.weight(1.3f), "粘贴")
                ShortcutKey(Modifier.weight(1.3f), "收起")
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
fun InboxScreen(onBack: () -> Unit) {
    val c = ForestTheme.colors
    var filter by remember { mutableStateOf("全部") }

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

            ForestCard {
                ForestPill("需本人签名 · 示例", c.warnSoft, c.warn)
                Spacer(modifier = Modifier.height(8.dp))
                Text("Agent 请求读取配置", color = c.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Text("来源：工作站助手 · 单次只读排查", color = c.textSecondary, fontSize = 12.sp)
                Spacer(modifier = Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(onClick = {}, modifier = Modifier.weight(1f), shape = RoundedCornerShape(999.dp)) {
                        Text("拒绝", color = c.textSecondary)
                    }
                    Button(
                        onClick = {},
                        modifier = Modifier.weight(1.4f),
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = c.primary, contentColor = c.onPrimary),
                    ) {
                        Text("生物识别签名放行", maxLines = 1, fontSize = 12.sp)
                    }
                }
            }

            ForestCard {
                ForestPill("新设备入网申请", c.primarySoft, c.primary)
                Spacer(modifier = Modifier.height(8.dp))
                Text("新平板 · 请求加入家庭网络", color = c.textPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Text("仅授权审批设备可见；审批与签发身份分离", color = c.textSecondary, fontSize = 12.sp)
                Spacer(modifier = Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(onClick = {}, modifier = Modifier.weight(1f), shape = RoundedCornerShape(999.dp)) {
                        Text("拒绝", color = c.textSecondary)
                    }
                    Button(
                        onClick = {},
                        modifier = Modifier.weight(1.4f),
                        shape = RoundedCornerShape(999.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = c.primary, contentColor = c.onPrimary),
                    ) {
                        Text("核验并批准", maxLines = 1, fontSize = 12.sp)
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
 * U008 · 扫码 / 邀请入网预览页（独立向导，无底栏）
 */
@Composable
fun InvitePreviewScreen(onBack: () -> Unit) {
    val c = ForestTheme.colors
    var deviceName by remember { mutableStateOf("我的手机") }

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
                    .background(c.primarySoft)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Icon(Icons.Outlined.VerifiedUser, contentDescription = null, tint = c.primary, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("已离线核验邀请格式 · 尚未联网或保存凭据", color = c.primary, fontSize = 12.sp)
            }

            ForestHeroCard {
                Text("家庭网络（预览）", color = c.textPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Spacer(modifier = Modifier.height(12.dp))
                PreviewRow("邀请来源", "管理员手机")
                HorizontalDivider(color = c.border, modifier = Modifier.padding(vertical = 8.dp))
                PreviewRow("默认中继", "公共最快（加入后可调）")
                HorizontalDivider(color = c.border, modifier = Modifier.padding(vertical = 8.dp))
                PreviewRow("切换策略", "批准后保存，不自动切换")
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
                onClick = onBack,
                modifier = Modifier.fillMaxWidth().height(48.dp),
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = c.primary, contentColor = c.onPrimary),
            ) {
                Text("发送入网申请", fontWeight = FontWeight.SemiBold)
            }
            OutlinedButton(
                onClick = {},
                modifier = Modifier.fillMaxWidth().height(46.dp),
                shape = RoundedCornerShape(999.dp),
            ) {
                Text("重新扫码或粘贴邀请", color = c.primary)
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
    onDismiss: () -> Unit,
) {
    val c = ForestTheme.colors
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
                Text("来源：管理桌面端 · 版本 v12 → v13（示例）", color = c.textSecondary, fontSize = 12.sp)
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .background(c.warnSoft)
                    .border(1.dp, c.warn.copy(alpha = 0.28f), RoundedCornerShape(14.dp))
                    .padding(12.dp),
            ) {
                Text(
                    "本次变更将扩大 VPN 接管范围；批准前继续保持旧版本与旧连接。",
                    color = c.warn,
                    fontSize = 12.sp,
                )
            }

            ForestCard(padding = 14.dp) {
                PreviewRow("新增接管应用", "2 个（示例）")
                HorizontalDivider(color = c.border, modifier = Modifier.padding(vertical = 8.dp))
                PreviewRow("保持不变", "防环路绕过 · .internal 规则")
            }

            Text("前置条件核验", color = c.textPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Outlined.CheckCircle, contentDescription = null, tint = c.primary, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("已开启「始终开启 VPN」", color = c.textPrimary, fontSize = 13.sp, modifier = Modifier.weight(1f))
                ForestPill("已满足", c.primarySoft, c.primary)
            }
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Outlined.RadioButtonUnchecked, contentDescription = null, tint = c.warn, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("无 VPN 时阻断连接", color = c.textPrimary, fontSize = 13.sp, modifier = Modifier.weight(1f))
                ForestPill("去设置", c.subtle, c.textSecondary)
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedButton(
                    onClick = onDismiss,
                    modifier = Modifier.weight(1f).height(46.dp),
                    shape = RoundedCornerShape(999.dp),
                ) {
                    Text("拒绝（保持 v12）", color = c.textSecondary, fontSize = 12.sp)
                }
                Button(
                    onClick = onDismiss,
                    modifier = Modifier.weight(1.1f).height(46.dp),
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = c.primary, contentColor = c.onPrimary),
                ) {
                    Text("批准并重建 VPN", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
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
