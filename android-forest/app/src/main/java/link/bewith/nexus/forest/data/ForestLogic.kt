package link.bewith.nexus.forest.data

import java.util.Locale

/**
 * 纯 Kotlin 业务逻辑（无 Android 依赖，可直接用 JUnit 单测验证）。
 * 对齐 R167/R168（应用分流）、R174（诊断日志）、R196（诚实测速）、R300–R303。
 */
object ForestLogic {
    const val MODE_RULES = "rules"
    const val MODE_DIRECT = "direct"
    const val PREFIX_EXIT = "exit:"
    const val PREFIX_SOCKS5 = "socks5:"
    const val TOO_OLD_ERROR = "对方版本太旧，不支持测速"

    private const val MAX_DIAG_SECTION_CHARS = 256 * 1024

    // --- 诚实遥测（R196 / R303：未测一律返回「未测」，严禁填 0） ---

    fun formatLatency(measurement: LatencyMeasurement): Pair<String, String> {
        return if (measurement.state == "measured" && measurement.rttMs >= 0) {
            val value = "${measurement.rttMs} ms"
            val parts = buildList {
                if (measurement.targetDevice.isNotBlank()) add("到 ${measurement.targetDevice}")
                if (measurement.pathLabel.isNotBlank()) add(measurement.pathLabel)
                if (measurement.observedAtLabel.isNotBlank()) add("采样 ${measurement.observedAtLabel}")
            }
            value to parts.joinToString(" · ")
        } else {
            when (measurement.state) {
                "pending" -> "检查中…" to "正在探测可用路径"
                "no_peer" -> "未测" to "暂无在线设备"
                "not_joined" -> "未测" to "尚未加入网络"
                else -> "未测" to "未连接，无采样数据"
            }
        }
    }

    fun formatMbps(value: Double): String {
        if (value.isNaN() || value < 0.0) return "—"
        if (value < 0.05) return "<0.1"
        return String.format(Locale.ROOT, "%.1f", value)
    }

    fun formatAge(nowMs: Long, thenMs: Long): String {
        if (thenMs <= 0L) return "未知时间"
        val sec = ((nowMs - thenMs).coerceAtLeast(0L)) / 1000L
        return when {
            sec < 60 -> "刚刚"
            sec < 3600 -> "${sec / 60} 分钟前"
            sec < 86400 -> "${sec / 3600} 小时前"
            else -> "${sec / 86400} 天前"
        }
    }

    fun formatThroughput(m: ThroughputMeasurement, connected: Boolean, nowMs: Long): Triple<String, String, Boolean> {
        if (m.running) return Triple("测速中…", "请稍候", false)
        if (!connected) {
            return if (m.hasResult) {
                Triple(
                    "↓ ${formatMbps(m.downMbps)}  ↑ ${formatMbps(m.upMbps)} Mbit/s",
                    "未连接 · 上次 ${formatAge(nowMs, m.measuredAtMs)}",
                    false,
                )
            } else {
                Triple("未测", "需先连接网络", false)
            }
        }
        if (m.failed) {
            val reason = when {
                m.error.isBlank() -> "未知原因"
                m.error.contains(TOO_OLD_ERROR) -> TOO_OLD_ERROR
                else -> m.error
            }
            return Triple("测速失败", reason, true)
        }
        if (!m.hasResult) return Triple("未测", "点击测速获取实测吞吐", true)
        val caption = buildList {
            if (m.targetDevice.isNotBlank()) add("到 ${m.targetDevice}")
            if (m.pathLabel.isNotBlank()) add(m.pathLabel)
            add(formatAge(nowMs, m.measuredAtMs))
        }.joinToString(" · ")
        return Triple("↓ ${formatMbps(m.downMbps)}  ↑ ${formatMbps(m.upMbps)} Mbit/s", caption, true)
    }

    // --- 应用分流（R167 / R168） ---

    fun modeOf(pkg: String, bypass: Set<String>, routes: Map<String, String>): String {
        if (bypass.contains(pkg)) return MODE_DIRECT
        val route = routes[pkg]
        return if (route.isNullOrBlank()) MODE_RULES else route
    }

    fun applyMode(
        pkg: String,
        selfPkg: String,
        mode: String,
        bypass: Set<String>,
        routes: Map<String, String>,
    ): Pair<Set<String>, Map<String, String>> {
        val nextBypass = bypass.toMutableSet()
        val nextRoutes = routes.toMutableMap()
        if (pkg == selfPkg) {
            // 防环路红线：本应用永远保持绕过
            nextBypass.add(selfPkg)
            nextRoutes.remove(selfPkg)
            return nextBypass to nextRoutes
        }
        nextBypass.remove(pkg)
        nextRoutes.remove(pkg)
        when {
            mode == MODE_DIRECT -> nextBypass.add(pkg)
            mode.startsWith(PREFIX_EXIT) || mode.startsWith(PREFIX_SOCKS5) -> nextRoutes[pkg] = mode
        }
        nextBypass.add(selfPkg)
        return nextBypass to nextRoutes
    }

    fun modeLabel(mode: String, isSelf: Boolean = false): String {
        if (isSelf) return "已绕过"
        return when {
            mode == MODE_RULES || mode.isBlank() -> "按规则"
            mode == MODE_DIRECT -> "直连"
            mode.startsWith(PREFIX_EXIT) -> "出口 · ${mode.removePrefix(PREFIX_EXIT)}"
            mode.startsWith(PREFIX_SOCKS5) -> "SOCKS5"
            else -> mode
        }
    }

    fun matchesFilter(app: InstalledAppItem, mode: String, filter: String, query: String): Boolean {
        val q = query.trim()
        if (q.isNotEmpty() && !app.label.contains(q, ignoreCase = true) && !app.packageName.contains(q, ignoreCase = true)) {
            return false
        }
        return when (filter) {
            "按规则" -> !app.isSelf && mode == MODE_RULES
            "直连" -> app.isSelf || mode == MODE_DIRECT
            "经出口" -> !app.isSelf && mode.startsWith(PREFIX_EXIT)
            "SOCKS5" -> !app.isSelf && mode.startsWith(PREFIX_SOCKS5)
            else -> true
        }
    }

    // --- 邀请码离线预检（R122 / U008） ---

    fun sanitizeDeviceName(raw: String): String {
        val cleaned = raw.trim().replace(Regex("[\\r\\n\\t]+"), " ").take(48)
        return cleaned.ifBlank { "我的手机" }
    }

    fun precheckInvite(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return "请先粘贴或扫码输入邀请码"
        if (trimmed.length < 8) return "邀请内容过短，请检查是否完整复制"
        if (trimmed.contains('\n') || trimmed.contains('\r')) return "邀请内容不能包含换行"
        return null
    }

    // --- 诊断日志拼装（R174 / R300：默认脱敏，不包含密钥/令牌/流量明文） ---

    fun tailText(text: String, maxChars: Int = MAX_DIAG_SECTION_CHARS): String {
        if (text.length <= maxChars) return text
        val cut = text.substring(text.length - maxChars)
        val nl = cut.indexOf('\n')
        return "…（前面已省略）\n" + if (nl >= 0) cut.substring(nl + 1) else cut
    }

    fun buildRedactedDiagReport(
        generatedAt: String,
        appVersion: String,
        androidRelease: String,
        nativeAvailable: Boolean,
        networkName: String,
        powerMode: PowerMode,
        batteryOptimizedIgnored: Boolean?,
        summary: DiagSummaryState,
    ): String = buildString {
        appendLine("Nexus Forest 诊断日志（R174 · 已脱敏）")
        appendLine("生成时间：$generatedAt")
        appendLine("隐私说明：仅含设备显示名、状态摘要、事件来源与原因；不含密钥、令牌或流量明文。")
        appendLine()
        appendLine("== 应用与系统 ==")
        appendLine("版本：$appVersion（link.bewith.nexus.forest）")
        appendLine("Android：$androidRelease")
        appendLine("核心运行时：${if (nativeAvailable) "已加载 libnexus_android.so" else "未加载（仅外壳）"}")
        appendLine("当前网络：$networkName")
        appendLine("电源模式：${powerMode.label}（${powerMode.id}）")
        val batteryText = when (batteryOptimizedIgnored) {
            true -> "已加入电池优化白名单"
            false -> "未加入电池优化白名单（后台可能受限）"
            null -> "未知"
        }
        appendLine("后台保活：$batteryText")
        appendLine()
        appendLine("== 最近一小时摘要 ==")
        appendLine("断开次数：${if (summary.disconnectsLastHour >= 0) "${summary.disconnectsLastHour} 次" else "未测"}")
        appendLine("异常重启：${if (summary.crashesLastHour >= 0) "${summary.crashesLastHour} 次" else "未测"}")
        appendLine("当前状态：${summary.statusText}")
        appendLine()
        appendLine("== 最近事件（核心 + 外壳） ==")
        if (summary.events.isEmpty()) {
            appendLine("（无事件记录）")
        } else {
            summary.events.forEach { e ->
                appendLine("${e.timeLabel} [${e.source}] ${e.message}")
            }
        }
    }

    fun buildDiagSummaryText(
        nativeAvailable: Boolean,
        networkName: String,
        summary: DiagSummaryState,
    ): String {
        val disc = if (summary.disconnectsLastHour >= 0) "${summary.disconnectsLastHour} 次" else "未测"
        val crash = if (summary.crashesLastHour >= 0) "${summary.crashesLastHour} 次" else "未测"
        return "Nexus Forest 诊断摘要 | 网络=$networkName | 核心=${if (nativeAvailable) "已加载" else "未加载"} | " +
            "状态=${summary.statusText} | 近1h断开=$disc | 异常重启=$crash"
    }
}
