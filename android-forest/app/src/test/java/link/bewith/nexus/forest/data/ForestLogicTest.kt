package link.bewith.nexus.forest.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ForestLogicTest {

    @Test
    fun unmeasuredLatencyNeverShowsZero() {
        val (value, caption) = ForestLogic.formatLatency(LatencyMeasurement(state = "disconnected"))
        assertEquals("未测", value)
        assertFalse(value.contains("0"))
        assertTrue(caption.contains("未连接"))
    }

    @Test
    fun measuredLatencyIncludesDevicePathAndTime() {
        val (value, caption) = ForestLogic.formatLatency(
            LatencyMeasurement(
                state = "measured",
                rttMs = 24L,
                targetDevice = "家里-Mac",
                pathLabel = "直连",
                observedAtLabel = "10:24",
            ),
        )
        assertEquals("24 ms", value)
        assertEquals("到 家里-Mac · 直连 · 采样 10:24", caption)
    }

    @Test
    fun throughputFormattingIsHonest() {
        val (idleValue, _, idleEnabled) = ForestLogic.formatThroughput(
            ThroughputMeasurement(),
            connected = false,
            nowMs = 10_000L,
        )
        assertEquals("未测", idleValue)
        assertFalse(idleEnabled)

        val (runningValue, _, runningEnabled) = ForestLogic.formatThroughput(
            ThroughputMeasurement(running = true),
            connected = true,
            nowMs = 10_000L,
        )
        assertEquals("测速中…", runningValue)
        assertFalse(runningEnabled)

        val (failedValue, failedReason, retryEnabled) = ForestLogic.formatThroughput(
            ThroughputMeasurement(failed = true, error = "xx " + ForestLogic.TOO_OLD_ERROR),
            connected = true,
            nowMs = 10_000L,
        )
        assertEquals("测速失败", failedValue)
        assertEquals(ForestLogic.TOO_OLD_ERROR, failedReason)
        assertTrue(retryEnabled)

        assertEquals("<0.1", ForestLogic.formatMbps(0.01))
        assertEquals("—", ForestLogic.formatMbps(-1.0))
        assertEquals("12.3", ForestLogic.formatMbps(12.34))
    }

    @Test
    fun selfPackageAlwaysRemainsBypassed() {
        val selfPkg = "link.bewith.nexus.forest"
        val (bypass, routes) = ForestLogic.applyMode(
            pkg = selfPkg,
            selfPkg = selfPkg,
            mode = ForestLogic.MODE_RULES,
            bypass = emptySet(),
            routes = mapOf(selfPkg to "exit:mac"),
        )
        assertTrue(bypass.contains(selfPkg))
        assertFalse(routes.containsKey(selfPkg))
        assertEquals("已绕过", ForestLogic.modeLabel(ForestLogic.MODE_DIRECT, isSelf = true))
    }

    @Test
    fun switchingAppModeClearsOppositeSetting() {
        val selfPkg = "link.bewith.nexus.forest"
        val (b1, r1) = ForestLogic.applyMode("com.example.a", selfPkg, ForestLogic.MODE_DIRECT, emptySet(), emptyMap())
        assertTrue(b1.contains("com.example.a"))
        assertFalse(r1.containsKey("com.example.a"))

        val (b2, r2) = ForestLogic.applyMode("com.example.a", selfPkg, "socks5:127.0.0.1:1080", b1, r1)
        assertFalse(b2.contains("com.example.a"))
        assertEquals("socks5:127.0.0.1:1080", r2["com.example.a"])
        assertTrue(b2.contains(selfPkg))
    }

    @Test
    fun appFilterMatchesLabelPackageAndMode() {
        val app = InstalledAppItem("浏览器", "com.android.browser", isSystem = true, launchable = true)
        assertTrue(ForestLogic.matchesFilter(app, ForestLogic.MODE_RULES, "全部", "browser"))
        assertTrue(ForestLogic.matchesFilter(app, ForestLogic.MODE_RULES, "按规则", "浏览"))
        assertFalse(ForestLogic.matchesFilter(app, ForestLogic.MODE_RULES, "直连", ""))
    }

    @Test
    fun invitePrecheckAndDeviceNameSanitization() {
        assertNotNull(ForestLogic.precheckInvite(""))
        assertNotNull(ForestLogic.precheckInvite("abc"))
        assertNotNull(ForestLogic.precheckInvite("nexus://join\nbad"))
        assertNull(ForestLogic.precheckInvite("nexus://join?code=12345678"))
        assertEquals("我的手机", ForestLogic.sanitizeDeviceName("   \n\t  "))
        assertEquals("Pixel 9", ForestLogic.sanitizeDeviceName("  Pixel\n9  "))
    }

    @Test
    fun redactedDiagReportIncludesHonestUnmeasuredAndPrivacyNotice() {
        val summary = DiagSummaryState(
            loaded = false,
            disconnectsLastHour = -1,
            crashesLastHour = -1,
            statusText = "核心未加载",
            batteryOptimizedIgnored = false,
            events = listOf(DiagEventItem(1000L, "10:24", "外壳", false, "独立外壳就绪")),
        )
        val report = ForestLogic.buildRedactedDiagReport(
            generatedAt = "2026-12-25 10:24:00",
            appVersion = "0.1.0-forest",
            androidRelease = "15 (API 35)",
            nativeAvailable = false,
            networkName = "家庭网络",
            powerMode = PowerMode.BALANCED,
            batteryOptimizedIgnored = false,
            summary = summary,
        )
        assertTrue(report.contains("不含密钥、令牌或流量明文"))
        assertTrue(report.contains("断开次数：未测"))
        assertTrue(report.contains("异常重启：未测"))
        assertTrue(report.contains("独立外壳就绪"))

        val shortSummary = ForestLogic.buildDiagSummaryText(false, "家庭网络", summary)
        assertTrue(shortSummary.contains("近1h断开=未测"))
    }
}
