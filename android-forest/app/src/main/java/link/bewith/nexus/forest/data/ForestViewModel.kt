package link.bewith.nexus.forest.data

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import link.bewith.nexus.NexusCore
import link.bewith.nexus.NexusVpnService
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class ForestViewModel(application: Application) : AndroidViewModel(application) {
    private val appContext = application.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val dataDir = File(appContext.filesDir, "nexus").apply { mkdirs() }.absolutePath

    private val _uiState = MutableStateFlow(loadInitialState())
    val uiState: StateFlow<ForestUiState> = _uiState.asStateFlow()

    private val vpnStateListener = NexusVpnService.StateListener { state, error ->
        val running = state == NexusVpnService.STATE_CONNECTED
        val connecting = state == NexusVpnService.STATE_CONNECTING
        val title = when {
            !NexusCore.isNativeAvailable() -> "核心未加载"
            running -> "已连接 · VPN"
            connecting -> "正在连接…"
            else -> "未连接"
        }
        val subtitle = when {
            error.isNotBlank() -> error
            running -> "本机：${_uiState.value.currentDeviceName} · 流量受保护"
            connecting -> "正在建立隧道并连接中继…"
            else -> "本机：${_uiState.value.currentDeviceName} · 同一时间仅保持一个 VPN"
        }
        _uiState.update {
            it.copy(
                vpnRunning = running,
                vpnConnecting = connecting,
                statusTitle = title,
                statusSubtitle = subtitle,
                snackbarMessage = if (error.isNotBlank()) error else it.snackbarMessage,
            )
        }
        if (running) refreshAll()
    }

    init {
        if (NexusCore.isNativeAvailable()) {
            try {
                NexusCore.nativeSetNativeLibDir(appContext.applicationInfo.nativeLibraryDir ?: "")
            } catch (_: Throwable) {
                // Keep UI usable even if optional native lib path registration fails.
            }
        }
        NexusVpnService.addStateListener(vpnStateListener)
        vpnStateListener.onVpnStateChanged(NexusVpnService.getVpnState(), NexusVpnService.getLastError())
        refreshAll()
    }

    override fun onCleared() {
        NexusVpnService.removeStateListener(vpnStateListener)
        super.onCleared()
    }

    fun startVpnIntent(): Intent = Intent(appContext, NexusVpnService::class.java).apply {
        action = NexusVpnService.ACTION_START
        putExtra(NexusVpnService.EXTRA_DEVICE_NAME, _uiState.value.currentDeviceName)
        putExtra(NexusVpnService.EXTRA_POWER_MODE, _uiState.value.powerMode.id)
        putExtra(NexusVpnService.EXTRA_DATA_DIR, dataDir)
    }

    fun stopVpnIntent(): Intent = Intent(appContext, NexusVpnService::class.java).apply {
        action = NexusVpnService.ACTION_STOP
    }

    private fun loadInitialState(): ForestUiState {
        val native = NexusCore.isNativeAvailable()
        val theme = ThemePreference.fromId(prefs.getString(KEY_THEME, null))
        val power = PowerMode.fromId(prefs.getString(KEY_POWER_MODE, null))
        val deviceName = ForestLogic.sanitizeDeviceName(prefs.getString(KEY_DEVICE_NAME, "我的手机") ?: "我的手机")
        val bypass = loadBypassSet()
        val routes = loadAppRoutes()
        return ForestUiState(
            nativeAvailable = native,
            statusTitle = if (native) "未连接" else "核心未加载",
            statusSubtitle = if (native) "本机：$deviceName · 同一时间仅保持一个 VPN"
            else "独立外壳模式，放入 libnexus_android.so 后自动启用核心",
            currentDeviceName = deviceName,
            powerMode = power,
            themePreference = theme,
            bypassPackages = bypass,
            appRoutes = routes,
            proxyEngineSummary = if (native) "待检查" else "核心未加载",
            diagSummary = DiagSummaryState(
                loaded = false,
                statusText = if (native) "未连接" else "核心未加载",
                batteryOptimizedIgnored = readBatteryOptimizationIgnored(),
                events = defaultShellEvents(native),
            ),
            policyConfirm = PolicyConfirmState(
                alwaysOnVpn = readAlwaysOnVpn(),
                lockdownVpn = readLockdownVpn(),
                isPreviewOnly = !native,
            ),
        )
    }

    fun refreshAll() {
        loadInstalledApps()
        refreshBatteryAndPolicyChecks()
        if (NexusCore.isNativeAvailable()) {
            refreshCoreStatus()
            refreshDiagnostics()
            refreshApprovals()
            refreshProxyEngineSummary()
        }
    }

    fun setThemePreference(pref: ThemePreference) {
        prefs.edit().putString(KEY_THEME, pref.id).apply()
        _uiState.update { it.copy(themePreference = pref) }
    }

    fun cycleThemePreference() {
        val next = when (_uiState.value.themePreference) {
            ThemePreference.SYSTEM -> ThemePreference.LIGHT
            ThemePreference.LIGHT -> ThemePreference.DARK
            ThemePreference.DARK -> ThemePreference.SYSTEM
        }
        setThemePreference(next)
    }

    fun setPowerMode(mode: PowerMode) {
        prefs.edit().putString(KEY_POWER_MODE, mode.id).apply()
        _uiState.update { it.copy(powerMode = mode, snackbarMessage = "电源模式已切换为「${mode.label}」") }
        if (NexusCore.isNativeAvailable()) {
            viewModelScope.launch(Dispatchers.IO) {
                runCatching { NexusCore.nativeSetPowerMode(dataDir, mode.id) }
            }
        }
    }

    fun setAppMode(packageName: String, mode: String) {
        val selfPkg = appContext.packageName
        val current = _uiState.value
        val (nextBypass, nextRoutes) = ForestLogic.applyMode(
            pkg = packageName,
            selfPkg = selfPkg,
            mode = mode,
            bypass = current.bypassPackages,
            routes = current.appRoutes,
        )
        saveBypassSet(nextBypass)
        saveAppRoutes(nextRoutes)
        val label = ForestLogic.modeLabel(mode, packageName == selfPkg)
        _uiState.update {
            it.copy(
                bypassPackages = nextBypass,
                appRoutes = nextRoutes,
                snackbarMessage = if (packageName == selfPkg) "本应用已锁定绕过以防止环路" else "已设为「$label」",
            )
        }
    }

    fun runSpeedTest() {
        val current = _uiState.value
        if (!current.nativeAvailable || !current.vpnRunning) {
            _uiState.update { it.copy(snackbarMessage = "需先加载核心并连接 VPN 才能测速") }
            return
        }
        if (current.throughput.running) return
        _uiState.update { it.copy(throughput = it.throughput.copy(running = true, failed = false, error = "")) }
        viewModelScope.launch(Dispatchers.IO) {
            val raw = runCatching { NexusCore.nativeSpeedTest(dataDir, "", 5) }.getOrElse {
                JSONObject().put("ok", false).put("error", it.message ?: "测速异常").toString()
            }
            val parsed = runCatching { JSONObject(raw) }.getOrNull()
            if (parsed != null && parsed.optBoolean("ok")) {
                _uiState.update {
                    it.copy(
                        throughput = ThroughputMeasurement(
                            running = false,
                            failed = false,
                            hasResult = true,
                            downMbps = parsed.optDouble("down_mbps", -1.0),
                            upMbps = parsed.optDouble("up_mbps", -1.0),
                            targetDevice = parsed.optString("device", ""),
                            pathLabel = parsed.optString("path_label", parsed.optString("path", "")),
                            measuredAtMs = System.currentTimeMillis(),
                        ),
                    )
                }
            } else {
                val err = parsed?.optString("error", "测速失败") ?: "测速返回格式无效"
                _uiState.update {
                    it.copy(throughput = it.throughput.copy(running = false, failed = true, error = err))
                }
            }
        }
    }

    fun runRouteExplain(target: String) {
        val clean = target.trim()
        if (clean.isEmpty()) {
            _uiState.update { it.copy(routeExplain = RouteExplainResult(error = "请输入域名或 主机:端口")) }
            return
        }
        if (!NexusCore.isNativeAvailable()) {
            _uiState.update {
                it.copy(routeExplain = RouteExplainResult(query = clean, error = "核心未加载，暂时无法执行路由解释"))
            }
            return
        }
        _uiState.update { it.copy(routeExplain = RouteExplainResult(query = clean, loading = true)) }
        viewModelScope.launch(Dispatchers.IO) {
            val raw = runCatching { NexusCore.nativeRouteExplain(dataDir, clean) }.getOrElse {
                return@launch _uiState.update { state ->
                    state.copy(routeExplain = RouteExplainResult(query = clean, error = it.message ?: "查询失败"))
                }
            }
            _uiState.update {
                it.copy(routeExplain = RouteExplainResult(query = clean, summary = raw.take(360)))
            }
        }
    }

    fun runDnsProbe(domain: String) {
        val clean = domain.trim()
        if (clean.isEmpty()) {
            _uiState.update { it.copy(dnsProbe = DnsProbeResult(error = "请输入要探测的域名")) }
            return
        }
        if (!NexusCore.isNativeAvailable()) {
            _uiState.update {
                it.copy(dnsProbe = DnsProbeResult(query = clean, error = "核心未加载，暂时无法执行 DNS 探测"))
            }
            return
        }
        _uiState.update { it.copy(dnsProbe = DnsProbeResult(query = clean, loading = true)) }
        viewModelScope.launch(Dispatchers.IO) {
            val facts = JSONObject()
                .put("vpn_running", _uiState.value.vpnRunning)
                .put("full_capture", _uiState.value.proxyEngineEnabled)
                .put("private_dns_mode", readPrivateDnsMode())
                .put("private_dns_specifier", "")
                .toString()
            val raw = runCatching { NexusCore.nativeDnsProbe(dataDir, clean, facts) }.getOrNull()
            val json = raw?.let { runCatching { JSONObject(it) }.getOrNull() }
            if (json != null && json.optBoolean("ok")) {
                val pDns = json.optJSONObject("private_dns")
                _uiState.update {
                    it.copy(
                        dnsProbe = DnsProbeResult(
                            query = clean,
                            verdict = json.optString("title", json.optString("verdict", "已完成")),
                            warning = pDns?.optString("warning", "") ?: "",
                        ),
                    )
                }
            } else {
                val err = json?.optString("error", "探测失败") ?: "未返回有效结果"
                _uiState.update { it.copy(dnsProbe = DnsProbeResult(query = clean, error = err)) }
            }
        }
    }

    fun updateInviteText(raw: String) {
        _uiState.update { it.copy(invitePreview = it.invitePreview.copy(rawInvite = raw, error = "")) }
    }

    fun verifyInviteOffline(raw: String) {
        val preErr = ForestLogic.precheckInvite(raw)
        if (preErr != null) {
            _uiState.update {
                it.copy(
                    invitePreview = InvitePreviewState(
                        rawInvite = raw,
                        checked = true,
                        valid = false,
                        error = preErr,
                    ),
                )
            }
            return
        }
        if (!NexusCore.isNativeAvailable()) {
            _uiState.update {
                it.copy(
                    invitePreview = InvitePreviewState(
                        rawInvite = raw,
                        checked = true,
                        valid = false,
                        error = "当前未加载核心库，无法执行加密邀请核验；放入 libnexus_android.so 后自动启用。",
                    ),
                )
            }
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val res = runCatching { JSONObject(NexusCore.nativePreviewNetworkInvite(raw.trim())) }.getOrNull()
            if (res != null && res.optBoolean("ok")) {
                _uiState.update {
                    it.copy(
                        invitePreview = InvitePreviewState(
                            rawInvite = raw,
                            checked = true,
                            valid = true,
                            networkName = res.optString("network_name", "待加入网络"),
                            issuer = res.optString("issuer", "已验证管理员"),
                            relayHint = res.optString("relay_hint", "公共最快（加入后可调）"),
                            expiresText = res.optString("expires_text", "见邀请内容"),
                        ),
                    )
                }
            } else {
                _uiState.update {
                    it.copy(
                        invitePreview = InvitePreviewState(
                            rawInvite = raw,
                            checked = true,
                            valid = false,
                            error = res?.optString("error", "邀请码无效或已过期") ?: "核验失败",
                        ),
                    )
                }
            }
        }
    }

    fun decideApproval(item: ApprovalCardItem, kind: String) {
        if (item.isPreviewOnly || !NexusCore.isNativeAvailable()) {
            _uiState.update { it.copy(snackbarMessage = "当前为示例卡片，接入核心后可提交真实裁决") }
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val raw = runCatching {
                NexusCore.nativeApprovalDecide(dataDir, item.node, item.id, kind, if (kind == "ttl") 600_000L else 0L, "")
            }.getOrNull()
            val ok = raw?.let { runCatching { JSONObject(it).optBoolean("ok") }.getOrDefault(false) } ?: false
            _uiState.update {
                it.copy(snackbarMessage = if (ok) "裁决已提交" else "裁决提交失败，请稍后重试")
            }
            if (ok) refreshApprovals()
        }
    }

    fun saveDeviceName(raw: String) {
        val clean = ForestLogic.sanitizeDeviceName(raw)
        prefs.edit().putString(KEY_DEVICE_NAME, clean).apply()
        _uiState.update { it.copy(currentDeviceName = clean) }
    }

    fun openPolicyConfirm() {
        refreshBatteryAndPolicyChecks()
        _uiState.update { it.copy(policyConfirm = it.policyConfirm.copy(visible = true)) }
    }

    fun dismissPolicyConfirm() {
        _uiState.update { it.copy(policyConfirm = it.policyConfirm.copy(visible = false)) }
    }

    fun showMessage(message: String) {
        _uiState.update { it.copy(snackbarMessage = message) }
    }

    fun consumeMessage() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    fun refreshDiagnostics() {
        val batteryIgnored = readBatteryOptimizationIgnored()
        if (!NexusCore.isNativeAvailable()) {
            _uiState.update {
                it.copy(
                    diagSummary = it.diagSummary.copy(
                        batteryOptimizedIgnored = batteryIgnored,
                        events = defaultShellEvents(false),
                    ),
                )
            }
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val raw = runCatching { NexusCore.nativeDiagSummary(dataDir, System.currentTimeMillis(), 20) }.getOrNull()
            val json = raw?.let { runCatching { JSONObject(it) }.getOrNull() }
            if (json != null && json.optBoolean("ok")) {
                val events = parseDiagEvents(json.optJSONArray("events"))
                _uiState.update {
                    it.copy(
                        diagSummary = DiagSummaryState(
                            loaded = true,
                            disconnectsLastHour = json.optInt("disconnects_1h", -1),
                            crashesLastHour = json.optInt("crashes_1h", -1),
                            statusText = if (it.vpnRunning) "正常" else "未连接",
                            batteryOptimizedIgnored = batteryIgnored,
                            events = events.ifEmpty { defaultShellEvents(true) },
                        ),
                    )
                }
            }
        }
    }

    fun buildReportText(): String {
        val s = _uiState.value
        val now = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.ROOT).format(Date())
        val version = runCatching {
            appContext.packageManager.getPackageInfo(appContext.packageName, 0).versionName ?: "0.1.0-forest"
        }.getOrDefault("0.1.0-forest")
        return ForestLogic.buildRedactedDiagReport(
            generatedAt = now,
            appVersion = version,
            androidRelease = "${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT})",
            nativeAvailable = s.nativeAvailable,
            networkName = s.currentNetworkName,
            powerMode = s.powerMode,
            batteryOptimizedIgnored = s.diagSummary.batteryOptimizedIgnored,
            summary = s.diagSummary,
        )
    }

    fun buildSummaryText(): String {
        val s = _uiState.value
        return ForestLogic.buildDiagSummaryText(s.nativeAvailable, s.currentNetworkName, s.diagSummary)
    }

    suspend fun writeShareDiagFile(): File = withContext(Dispatchers.IO) {
        val dir = File(appContext.cacheDir, "diag").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.ROOT).format(Date())
        val file = File(dir, "nexus-forest-diag-$stamp.txt")
        file.writeText(buildReportText(), Charsets.UTF_8)
        file
    }

    fun writeDiagToUri(uri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            val ok = runCatching {
                appContext.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(buildReportText().toByteArray(Charsets.UTF_8))
                } ?: error("无法打开目标文件")
            }.isSuccess
            _uiState.update {
                it.copy(snackbarMessage = if (ok) "诊断日志已保存到本地" else "保存失败，请重试")
            }
        }
    }

    private fun refreshCoreStatus() {
        viewModelScope.launch(Dispatchers.IO) {
            val facts = JSONObject()
                .put("user_enabled", _uiState.value.vpnRunning)
                .put("service_active", _uiState.value.vpnRunning)
                .put("has_network", true)
                .put("proxy_engine", _uiState.value.proxyEngineEnabled)
                .put("managed_activating", false)
                .put("attempt", 0)
                .put("prev_state", "disconnected")
                .put("trigger", "user")
                .put("power_mode", _uiState.value.powerMode.id)
                .toString()
            val raw = runCatching { NexusCore.nativeVpnStatus(dataDir, facts) }.getOrNull()
            val json = raw?.let { runCatching { JSONObject(it) }.getOrNull() } ?: return@launch
            if (json.optBoolean("ok")) {
                _uiState.update {
                    it.copy(
                        statusTitle = json.optString("title", it.statusTitle),
                        statusSubtitle = json.optString("text", it.statusSubtitle),
                    )
                }
            }
        }
    }

    private fun refreshApprovals() {
        viewModelScope.launch(Dispatchers.IO) {
            val raw = runCatching { NexusCore.nativeApprovalList(dataDir) }.getOrNull()
            val json = raw?.let { runCatching { JSONObject(it) }.getOrNull() } ?: return@launch
            if (json.optBoolean("ok")) {
                val arr = json.optJSONArray("approvals") ?: JSONArray()
                val items = buildList {
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        add(
                            ApprovalCardItem(
                                key = o.optString("key", "$i"),
                                node = o.optString("node", ""),
                                id = o.optString("id", ""),
                                kind = "agent",
                                title = o.optString("title", "待审批请求"),
                                detail = o.optString("text", ""),
                            ),
                        )
                    }
                }
                _uiState.update { it.copy(approvals = items, approvalsLoaded = true) }
            }
        }
    }

    private fun refreshProxyEngineSummary() {
        viewModelScope.launch(Dispatchers.IO) {
            val enabled = runCatching { NexusCore.nativeProxyEngineEnabled(dataDir) }.getOrDefault(false)
            val raw = runCatching { NexusCore.nativeProxyEngineSummary(dataDir) }.getOrNull()
            val summary = if (raw.isNullOrBlank()) {
                if (enabled) "本地代理引擎已启用" else "本地代理引擎未开启"
            } else {
                runCatching { JSONObject(raw).optString("summary", raw.take(100)) }.getOrDefault(raw.take(100))
            }
            _uiState.update { it.copy(proxyEngineEnabled = enabled, proxyEngineSummary = summary) }
        }
    }

    private fun loadInstalledApps() {
        viewModelScope.launch(Dispatchers.IO) {
            val pm = appContext.packageManager
            val selfPkg = appContext.packageName
            val launchIntent = Intent(Intent.ACTION_MAIN, null).addCategory(Intent.CATEGORY_LAUNCHER)
            val launchable = pm.queryIntentActivities(launchIntent, 0)
                .mapNotNull { it.activityInfo?.packageName }
                .toSet()
            val apps = pm.getInstalledApplications(0)
                .map { info ->
                    val isSystem = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    val label = runCatching { pm.getApplicationLabel(info).toString() }.getOrDefault(info.packageName)
                    InstalledAppItem(
                        label = label,
                        packageName = info.packageName,
                        isSystem = isSystem,
                        launchable = launchable.contains(info.packageName),
                        isSelf = info.packageName == selfPkg,
                    )
                }
                .sortedWith(compareByDescending<InstalledAppItem> { it.isSelf }.thenBy { it.label.lowercase(Locale.ROOT) })

            val vendorPerm = "com.android.permission.GET_INSTALLED_APPS"
            val vendorDefined = runCatching { pm.getPermissionInfo(vendorPerm, 0); true }.getOrDefault(false)
            val vendorGranted = !vendorDefined ||
                ContextCompat.checkSelfPermission(appContext, vendorPerm) == PackageManager.PERMISSION_GRANTED
            val restricted = (vendorDefined && !vendorGranted) || apps.none { !it.isSystem && it.launchable }

            _uiState.update { state ->
                val ensuredBypass = state.bypassPackages + selfPkg
                state.copy(
                    apps = apps,
                    appsRestricted = restricted,
                    bypassPackages = ensuredBypass,
                )
            }
        }
    }

    private fun refreshBatteryAndPolicyChecks() {
        val battery = readBatteryOptimizationIgnored()
        val alwaysOn = readAlwaysOnVpn()
        val lockdown = readLockdownVpn()
        _uiState.update {
            it.copy(
                diagSummary = it.diagSummary.copy(batteryOptimizedIgnored = battery),
                policyConfirm = it.policyConfirm.copy(alwaysOnVpn = alwaysOn, lockdownVpn = lockdown),
            )
        }
    }

    private fun readBatteryOptimizationIgnored(): Boolean? {
        return runCatching {
            val pm = appContext.getSystemService(Context.POWER_SERVICE) as? PowerManager
            pm?.isIgnoringBatteryOptimizations(appContext.packageName)
        }.getOrNull()
    }

    private fun readAlwaysOnVpn(): Boolean? {
        return runCatching {
            val pkg = Settings.Secure.getString(appContext.contentResolver, "always_on_vpn_app")
            if (pkg == null) null else pkg == appContext.packageName
        }.getOrNull()
    }

    private fun readLockdownVpn(): Boolean? {
        return runCatching {
            val v = Settings.Secure.getInt(appContext.contentResolver, "always_on_vpn_lockdown", -1)
            if (v < 0) null else v == 1
        }.getOrNull()
    }

    private fun readPrivateDnsMode(): String {
        return runCatching {
            Settings.Global.getString(appContext.contentResolver, "private_dns_mode") ?: "unknown"
        }.getOrDefault("unknown")
    }

    private fun parseDiagEvents(arr: JSONArray?): List<DiagEventItem> {
        if (arr == null) return emptyList()
        val fmt = SimpleDateFormat("HH:mm", Locale.ROOT)
        return buildList {
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val t = o.optLong("t", 0L)
                val msg = o.optString("msg", o.optString("kind", "event"))
                val src = if (o.optString("source", "core") == "shell") "外壳" else "核心"
                add(
                    DiagEventItem(
                        timestampMs = t,
                        timeLabel = if (t > 0) fmt.format(Date(t)) else "--:--",
                        source = src,
                        isWarn = o.optString("level", "info") == "warn" || src == "外壳",
                        message = msg,
                    ),
                )
            }
        }
    }

    private fun defaultShellEvents(nativeLoaded: Boolean): List<DiagEventItem> {
        val now = System.currentTimeMillis()
        val time = SimpleDateFormat("HH:mm", Locale.ROOT).format(Date(now))
        return listOf(
            DiagEventItem(
                timestampMs = now,
                timeLabel = time,
                source = "核心",
                isWarn = !nativeLoaded,
                message = if (nativeLoaded) "已加载 libnexus_android.so 核心库" else "核心库未打包，当前为独立外壳模式",
            ),
            DiagEventItem(
                timestampMs = now - 60_000L,
                timeLabel = SimpleDateFormat("HH:mm", Locale.ROOT).format(Date(now - 60_000L)),
                source = "外壳",
                isWarn = false,
                message = "Nexus Forest 独立外壳就绪（link.bewith.nexus.forest）",
            ),
        )
    }

    private fun loadBypassSet(): Set<String> {
        val f = File(appContext.filesDir, "app_bypass.txt")
        val saved = if (f.exists()) {
            f.readLines().map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        } else {
            emptySet()
        }
        return saved + appContext.packageName
    }

    private fun saveBypassSet(bypass: Set<String>) {
        val f = File(appContext.filesDir, "app_bypass.txt")
        f.writeText((bypass + appContext.packageName).sorted().joinToString("\n"), Charsets.UTF_8)
    }

    private fun loadAppRoutes(): Map<String, String> {
        val result = mutableMapOf<String, String>()
        prefs.all.forEach { (k, v) ->
            if (k.startsWith(KEY_APP_ROUTE_PREFIX) && v is String && v.isNotBlank()) {
                result[k.removePrefix(KEY_APP_ROUTE_PREFIX)] = v
            }
        }
        return result
    }

    private fun saveAppRoutes(routes: Map<String, String>) {
        val editor = prefs.edit()
        prefs.all.keys.filter { it.startsWith(KEY_APP_ROUTE_PREFIX) }.forEach { editor.remove(it) }
        routes.forEach { (pkg, mode) -> editor.putString(KEY_APP_ROUTE_PREFIX + pkg, mode) }
        editor.apply()
    }

    companion object {
        private const val PREFS_NAME = "nexus_forest_prefs"
        private const val KEY_THEME = "theme_preference"
        private const val KEY_POWER_MODE = "power_mode"
        private const val KEY_DEVICE_NAME = "device_name"
        private const val KEY_APP_ROUTE_PREFIX = "app_route:"
    }
}
