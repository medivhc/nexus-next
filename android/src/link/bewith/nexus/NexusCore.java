package link.bewith.nexus;

/** 界面和核心之间（M11.2 / N1 / N2）：经控制套接字或纯逻辑 JNI 与 Rust 核心交互。 */
final class NexusCore {
    static {
        System.loadLibrary("nexus_android");
    }

    private NexusCore() {}

    /**
     * 刷新一次。held 是上次返回的 JSON（没有时为空串），renew 要求换一个加入码，nowMs 是现在的时间。
     * 返回 {"state": "starting"|"joined"|"joining"|"failed", ...}，字段见 nexus_cli::app::Screen。
     */
    /** 固定提交的 Workspace 只读下载；调用者使用后台线程、当前应用私有 dataDir 及独立任务号。 */
    static native int nativeOpenDriveSourceProfile(String selectedProfileDir);
    static native String nativeDriveSource(int profileFd, String action, String id, String path,
        String commit, String https, String cert, boolean approve);
    static native String nativeDriveDownload(String dataDir, String job, String path, String commit);
    // Trusted local bridge, deliberately not wired to the job runner or UI.
    static native String nativeDriveDownloadRegistered(RegisteredWorkspaceHttps transfer, int profileFd,
            String job, String path, String commit, String source, long revision, long timeoutMs);
    static native String nativeScreen(String dataDir, String held, boolean renew, long nowMs);
    /** 离线核验 R122 原始邀请码；不入网、不联网、不保存凭据。 */
    static native String nativePreviewNetworkInvite(String invite);
    static native String nativeStagedNetworkEnrollment(String dataDir, String expectedNetworkId,
        String deviceName, String inviteOrEmptyForStatus, StagedNetwork network);

    /** One disconnected enrollment operation; never installs a Service or process-wide network. */
    static final class StagedNetwork {
        private final android.net.ConnectivityManager manager;
        private final android.net.Network network;

        StagedNetwork(android.content.Context context) throws java.io.IOException {
            // Second-profile staging is already restricted to Android 10+ by the VPN service.
            if (android.os.Build.VERSION.SDK_INT < 29)
                throw new java.io.IOException("此 Android 版本不支持在这里申请第二个网络。");
            manager = (android.net.ConnectivityManager) context.getApplicationContext()
                .getSystemService(android.content.Context.CONNECTIVITY_SERVICE);
            network = manager == null ? null : manager.getActiveNetwork();
            if (!eligible()) throw new java.io.IOException("没有可用的非 VPN 网络");
        }

        private boolean eligible() {
            if (network == null || manager == null || NexusVpnService.enrollmentLocalBlockReason() != null)
                return false;
            try {
                android.net.NetworkCapabilities caps = manager.getNetworkCapabilities(network);
                return network.equals(manager.getActiveNetwork()) && caps != null
                    && caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && caps.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    && !caps.hasTransport(android.net.NetworkCapabilities.TRANSPORT_VPN);
            } catch (RuntimeException e) { return false; }
        }

        // Duplicate only the descriptor. Closing it does not close the Rust socket.
        public long bind(int fd) {
            if (!eligible()) return 0;
            try (android.os.ParcelFileDescriptor pfd = android.os.ParcelFileDescriptor.fromFd(fd)) {
                network.bindSocket(pfd.getFileDescriptor());
                return eligible() ? network.getNetworkHandle() : 0;
            } catch (java.io.IOException | RuntimeException e) { return 0; }
        }

        public String resolve(String hostname) {
            if (android.os.Build.VERSION.SDK_INT < 29 || !eligible()) return null;
            String answer = Api29Dns.resolve(network, hostname);
            return eligible() ? answer : null;
        }
    }

    // Keep Android 10 API references out of StagedNetwork's class body so older
    // devices can load the ordinary app without resolving DnsResolver classes.
    private static final class Api29Dns {
        static String resolve(android.net.Network network, String hostname) {
            try {
                android.os.CancellationSignal cancellation = new android.os.CancellationSignal();
                java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(1);
                java.util.concurrent.atomic.AtomicReference<java.util.List<java.net.InetAddress>> answer =
                    new java.util.concurrent.atomic.AtomicReference<>();
                try {
                    android.net.DnsResolver.getInstance().query(network, hostname, 0,
                        new java.util.concurrent.Executor() {
                            @Override public void execute(Runnable command) { command.run(); }
                        },
                        cancellation, new android.net.DnsResolver.Callback<java.util.List<java.net.InetAddress>>() {
                            @Override public void onAnswer(java.util.List<java.net.InetAddress> addresses, int rcode) {
                                if (rcode == 0) answer.set(addresses);
                                done.countDown();
                            }
                            @Override public void onError(android.net.DnsResolver.DnsException error) {
                                done.countDown();
                            }
                        });
                    if (!done.await(5, java.util.concurrent.TimeUnit.SECONDS)) return null;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return null;
                } finally {
                    cancellation.cancel();
                }
                java.util.List<java.net.InetAddress> addresses = answer.get();
                if (addresses == null) return null;
                StringBuilder list = new StringBuilder();
                for (java.net.InetAddress address : addresses) {
                    if (list.length() > 0) list.append(',');
                    list.append(address.getHostAddress());
                }
                return list.toString();
            } catch (RuntimeException e) { return null; }
        }
    }
    /** 管理界面只接收封闭的结构化请求。 */
    static native String nativeManagement(String dataDir, String requestJson);
    /** 根据已授权的服务说明构造系统应用的访问地址：http 服务映射到本机回环端口（R209）。 */
    static native String nativeManagementService(String dataDir, String device, String service);
    /** R209：现在开着的本机回环服务映射（端口、剩余时间、最近一次被拒原因）。 */
    static native String nativeLocalForwardState(String dataDir);
    /** R209：停掉本机回环服务映射；device / service 为空串表示不限。 */
    static native String nativeLocalForwardStop(String dataDir, String device, String service);
    /** N2：判断给定电源模式（balanced / powersave / realtime）是否需要在有 Wi-Fi 时保持蜂窝在线。 */
    static native boolean nativeShouldKeepCellular(String powerMode);
    /** R281：把电源模式切换通知运行中的核心（探测退避/转接 tick 即时生效；心跳下次启动生效）。 */
    static native boolean nativeSetPowerMode(String dataDir, String powerMode);

    /** N1：将用户配置的绕过应用文本归一化为换行分隔包名，并强制包含自身包名防 VPN 环路。 */
    static native String nativeEffectiveBypass(String selfPackage, String rawLines);

    /** N1：获取当前生效的路由规则列表（JSON）。 */
    static native String nativeRouteList(String dataDir);

    /** N1：解析并（在非 dryRun 时）导入 Clash/Mihomo 规则子集，返回审计报告 JSON。 */
    static native String nativeRouteImport(
        String dataDir, String yaml, String viaExit, String socks5, boolean replace, boolean dryRun
    );

    /** N1：一键回滚路由规则到上一份 LKG 快照（JSON）。 */
    static native String nativeRouteRollback(String dataDir);

    /** N1：删除指定 1-based 序号的路由规则（JSON）。 */
    static native String nativeRouteRm(String dataDir, int index);

    /** N1：查询任意主机:端口的路由去向解释（JSON）。 */
    static native String nativeRouteExplain(String dataDir, String target);

    /** N1：对当前路由规则执行静态冲突/遮蔽/无效上游审计（JSON）。 */
    static native String nativeRouteAudit(String dataDir);

    /** N3：解释域名在 DNS 改写与过滤管线中的命中结果（JSON）。 */
    static native String nativeDnsExplain(String dataDir, String domain);

    /**
     * R155：DNS 解析探测。factsJson 是外壳事实（vpn_running、full_capture、private_dns_mode、private_dns_specifier）；
     * 返回 {ok, verdict, level, title, details[], next_steps[], private_dns{mode,text,warning}} 或 {ok:false, error}。只读。
     */
    static native String nativeDnsProbe(String dataDir, String name, String factsJson);

    /** N3：查询本地脱敏流事件环形缓冲摘要（JSON）。 */
    static native String nativeFlowRecent(String dataDir, int limit);

    /**
     * M12.3：问遍各设备的待审批单。返回 {"ok": true, "approvals": [{key, node, id, title, text, deadline_ms}], "unreachable": [...]}
     * 或 {"ok": false, "error": "..."}。
     */
    static native String nativeApprovalList(String dataDir);

    /** M12.3：裁决一张审批单。kind 是 once、ttl（ttlMs 毫秒）或 deny（note 为说明，可为空）。返回 {"ok", "outcome"|"error"}。 */
    static native String nativeApprovalDecide(String dataDir, String node, String id, String kind, long ttlMs, String note);

    /** R137：把本机登记为签名审批设备。spkiHex 是 Keystore 公钥的 X.509 SubjectPublicKeyInfo（十六进制）。 */
    static native String nativeSignerEnroll(String dataDir, String spkiHex, boolean strongbox, String label);

    /** R137：取消本机在各设备上的签名审批登记。 */
    static native String nativeSignerUnenroll(String dataDir);

    /** R137：按审批单生成要签名的字节（message_hex）和有效期。 */
    static native String nativeSignedPrepare(String dataDir, String node, String id, String kind, long ttlMs, String note);

    /** R137：提交签好的裁决（DER 编码的 SHA256withECDSA 签名，十六进制）。 */
    static native String nativeSignedSubmit(String dataDir, String node, String id, String kind, long ttlMs, String note,
                                            long signedAt, long notAfter, String signatureHex);

    /**
     * R141：手机传感器的采集方报到。available 是逗号分隔的 photo、audio、location（现在能采集的项）。
     * 返回 {"ok": true, "jobs": [{id, kind, maxMs, agent, via, taken}]}（已放行、交给本 App 采集的任务）或 {"ok": false, "error"}。
     */
    static native String nativeSensorHostPoll(String dataDir, String available);

    /**
     * R141：交回一次采集。resultJson 是 {"error": 原因}、{"kind": "photo"|"audio", "mime", "file", "duration_ms"}
     * 或 {"kind": "location", "lat", "lon", "accuracy_m", "timestamp_ms"}；file 由核心读完即删。返回 {"ok"} 或 {"ok": false, "error"}。
     */
    static native String nativeSensorHostFulfil(String dataDir, String id, String resultJson);

    /**
     * R136：推送唤醒的状态。返回 {"ok", "enabled", "endpoint_host", "nodes": [{node, registered, error}], "targets",
     * "approvers_without_push", "official_relay_deployed", "official_relay_text"} 或 {"ok": false, "error"}。
     */
    static native String nativePushStatus(String dataDir);

    /** R136：打开（UnifiedPush 推送地址）或关闭（空串）推送唤醒。返回同 nativePushStatus。 */
    static native String nativePushSet(String dataDir, String endpoint);

    /** R136：推送到达，核对唤醒句柄。返回 {"ok", "known", "node"} 或 {"ok": false, "error"}。 */
    static native String nativePushWake(String dataDir, String message);

    /** R142：登记本应用 nativeLibraryDir，供查找打包的 libclashrs.so。 */
    static native void nativeSetNativeLibDir(String nativeLibDir);

    /** R142：查询本地代理引擎是否已启用（启用时 VPN 自动开启全量接管）。 */
    static native boolean nativeProxyEngineEnabled(String dataDir);

    /** R142 / R143：返回脱敏后的本地代理引擎状态 JSON（供首页与通知栏展示）。 */
    static native String nativeProxyEngineSummary(String dataDir);

    /**
     * R147：只读的 VPN 状态查询。factsJson 是外壳知道的事实（user_enabled、service_active、has_network、proxy_engine、
     * managed_activating、attempt、prev_state、trigger、power_mode）；返回 {ok, state, level, title, text, alert, alert_text,
     * action: {kind: none|wait_network|restart, delay_ms}, next_poll_ms, runtime, others, online, direct, relay}。
     * 只发只读的 List，不生成加入码。
     */
    static native String nativeVpnStatus(String dataDir, String factsJson);
    /** R174：诊断日志页的核心部分（最近一小时断开摘要、崩溃次数、最近 limit 条核心事件）。 */
    static native String nativeDiagSummary(String dataDir, long nowMs, int limit);

    /**
     * R196：对 device（空串为自动选在线、往返最小的设备）各测下载、上传 seconds 秒（会阻塞 2×seconds+10 秒以内，放后台线程）。
     * 返回 {ok, device, path, path_label, rtt_ms, down_mbps, up_mbps, down_bytes, down_ms, up_bytes, up_ms} 或 {ok:false, error}。
     */
    static native String nativeSpeedTest(String dataDir, String device, int seconds);

    /**
     * R251：下拉快捷开关的样子与点按动作。factsJson：{service: disconnected|connecting|connected, last_state, others, online,
     * vpn_permission, locked}；返回 {state: active|inactive, label, subtitle, description, click: start|stop|consent, unlock_first}。
     */
    static native String nativeQuickTile(String factsJson);

    /** R147：是否自动启动 VPN。trigger 是 user / always_on / sticky / boot / upgrade；pref 是 VPN_ENABLED（没写过为 -1）。 */
    static native boolean nativeShouldAutoStart(String trigger, int pref);

    /** R153：策略到达提示与生效版本横幅。memory 是上次返回的 plan.memory（第一次为空串）。 */
    static native String nativePolicyNotice(String dataDir, String memory, boolean enabled);

    /** R299：把内存 payload 口令加密写单文件；口令/payload 用 byte[]，不在 JVM 堆外/磁盘留明文。 */
    static native void nativeBackupSeal(String outputPath, byte[] passwordUtf8, byte[] payloadJson)
        throws BackupException;

    /** R299：读取、解密并校验备份，按新 byte[] 返回 payload JSON；失败抛 BackupException，不返回明文。 */
    static native byte[] nativeBackupOpen(String inputPath, byte[] passwordUtf8)
        throws BackupException;

    /** R409：根据设备环境与自动切档规则解析四档 MobilePowerPolicy JSON。 */
    static native String nativeResolvePowerPolicy(String requestJson);

    /** R409：向去重有界 PushHub 收件箱投递一条推送事件 JSON。 */
    static native String nativeOnPushEvent(String eventJson);

    /** R409：排空 PushHub 待消费事件 JSON。 */
    static native String nativeDrainPushEvents();

    /** R410：查询有界真 LRU UID→Package 缓存（单调毫秒时间戳）；未命中或过期返回 null。 */
    static native String nativeUidCacheGet(int uid, long nowMs);

    /** R410：写入已验证的同资料单包 UID→Package 缓存项；非法输入 fail-closed 返回 false。 */
    static native boolean nativeUidCacheInsert(int uid, String packageName, long nowMs);

    /** R410：包变更广播到达时立即失效对应 UID 缓存项。 */
    static native void nativeUidCacheInvalidate(int uid);

    /** R410：清空全部 UID→Package 缓存项。 */
    static native void nativeUidCacheClear();

    /** R410：返回 UID 缓存统计 JSON {ok, len, cap, hits, misses, estimated_bytes}。 */
    static native String nativeUidCacheStats();

    /** R410：返回 25 MiB 移动端内存预算评估 JSON（含 /proc/self/status VmRSS/RssAnon）。 */
    static native String nativeMemoryBudgetStatus();

    /** R410：响应 onTrimMemory/onLowMemory 裁剪缓存并返回最新预算 JSON。 */
    static native String nativeOnTrimMemory(int level, long nowMs);
}
