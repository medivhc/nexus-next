package link.bewith.nexus.forest.data

/**
 * 电源模式（对齐 nexus_net_core::power::PowerMode 与 R104 / R281）。
 */
enum class PowerMode(val id: String, val label: String, val description: String) {
    POWERSAVE("powersave", "省电", "放宽后台探测与心跳，适合待机与弱电量场景"),
    BALANCED("balanced", "平衡", "兼顾连接响应与日常耗电（推荐默认）"),
    REALTIME("realtime", "实时多路径", "高频保活与按需多路径，适合稳定远程办公"),
    ;

    companion object {
        fun fromId(raw: String?): PowerMode =
            entries.firstOrNull { it.id.equals(raw?.trim(), ignoreCase = true) } ?: BALANCED
    }
}

/**
 * 主题偏好。
 */
enum class ThemePreference(val id: String, val label: String) {
    SYSTEM("system", "跟随系统"),
    LIGHT("light", "浅色模式"),
    DARK("dark", "暗色模式"),
    ;

    companion object {
        fun fromId(raw: String?): ThemePreference =
            entries.firstOrNull { it.id == raw } ?: SYSTEM
    }
}

/**
 * 诚实延迟测量状态（R196 / R303：未测绝不填 0）。
 */
data class LatencyMeasurement(
    val state: String = "disconnected", // measured | pending | no_peer | not_joined | disconnected
    val rttMs: Long = -1L,
    val targetDevice: String = "",
    val pathLabel: String = "",
    val observedAtLabel: String = "",
)

/**
 * 诚实吞吐测量状态（R196 / R303：未测绝不填 0）。
 */
data class ThroughputMeasurement(
    val running: Boolean = false,
    val failed: Boolean = false,
    val error: String = "",
    val hasResult: Boolean = false,
    val downMbps: Double = -1.0,
    val upMbps: Double = -1.0,
    val targetDevice: String = "",
    val pathLabel: String = "",
    val measuredAtMs: Long = 0L,
)

data class NetworkProfileSummary(
    val id: String,
    val networkName: String,
    val deviceName: String,
    val active: Boolean,
)

data class DeviceSummary(
    val name: String,
    val online: Boolean,
    val pathKind: String, // direct | relay | unknown
    val rttMs: Long = -1L,
    val lastSeenLabel: String = "",
    val services: List<String> = emptyList(),
)

data class InstalledAppItem(
    val label: String,
    val packageName: String,
    val isSystem: Boolean,
    val launchable: Boolean,
    val isSelf: Boolean = false,
)

data class ApprovalCardItem(
    val key: String,
    val node: String,
    val id: String,
    val kind: String, // enrollment | agent | signed | question
    val title: String,
    val detail: String,
    val deadlineText: String = "",
    val isPreviewOnly: Boolean = false,
)

data class DiagEventItem(
    val timestampMs: Long,
    val timeLabel: String,
    val source: String, // 核心 | 外壳
    val isWarn: Boolean,
    val message: String,
)

data class DiagSummaryState(
    val loaded: Boolean = false,
    val disconnectsLastHour: Int = -1,
    val crashesLastHour: Int = -1,
    val statusText: String = "待连接",
    val batteryOptimizedIgnored: Boolean? = null,
    val events: List<DiagEventItem> = emptyList(),
)

data class InvitePreviewState(
    val rawInvite: String = "",
    val checked: Boolean = false,
    val valid: Boolean = false,
    val networkName: String = "",
    val issuer: String = "",
    val relayHint: String = "",
    val expiresText: String = "",
    val error: String = "",
)

data class PolicyConfirmState(
    val visible: Boolean = false,
    val source: String = "管理桌面端",
    val fromRevision: String = "当前版本",
    val toRevision: String = "待确认版本",
    val summary: String = "示例：变更将影响 VPN 接管范围，批准前保持旧版本。",
    val alwaysOnVpn: Boolean? = null, // null = 未知（系统未公开）
    val lockdownVpn: Boolean? = null,
    val isPreviewOnly: Boolean = true,
)

data class RouteExplainResult(
    val query: String = "",
    val loading: Boolean = false,
    val summary: String = "",
    val error: String = "",
)

data class DnsProbeResult(
    val query: String = "",
    val loading: Boolean = false,
    val verdict: String = "",
    val warning: String = "",
    val error: String = "",
)

data class ForestUiState(
    val nativeAvailable: Boolean = false,
    val vpnRunning: Boolean = false,
    val vpnConnecting: Boolean = false,
    val statusTitle: String = "核心未加载",
    val statusSubtitle: String = "当前为独立外壳界面模式，放入 libnexus_android.so 后自动启用核心",
    val currentNetworkName: String = "家庭网络",
    val currentDeviceName: String = "我的手机",
    val savedNetworks: List<NetworkProfileSummary> = listOf(
        NetworkProfileSummary("default", "家庭网络", "我的手机", true),
    ),
    val powerMode: PowerMode = PowerMode.BALANCED,
    val themePreference: ThemePreference = ThemePreference.SYSTEM,
    val latency: LatencyMeasurement = LatencyMeasurement(),
    val throughput: ThroughputMeasurement = ThroughputMeasurement(),
    val devices: List<DeviceSummary> = emptyList(),
    val devicesLoaded: Boolean = false,
    val apps: List<InstalledAppItem> = emptyList(),
    val appsRestricted: Boolean = false,
    val bypassPackages: Set<String> = emptySet(),
    val appRoutes: Map<String, String> = emptyMap(),
    val proxyEngineEnabled: Boolean = false,
    val proxyEngineSummary: String = "未连接核心",
    val routeExplain: RouteExplainResult = RouteExplainResult(),
    val dnsProbe: DnsProbeResult = DnsProbeResult(),
    val approvals: List<ApprovalCardItem> = emptyList(),
    val approvalsLoaded: Boolean = false,
    val pendingPolicyNotice: Boolean = false,
    val diagSummary: DiagSummaryState = DiagSummaryState(),
    val invitePreview: InvitePreviewState = InvitePreviewState(),
    val policyConfirm: PolicyConfirmState = PolicyConfirmState(),
    val snackbarMessage: String? = null,
)
