package link.bewith.nexus;

/**
 * 复用既有 libnexus_android.so 的 JNI 桥接层（R303 独立客户端）。
 *
 * crates/nexus-android 导出的 JNI 符号绑定在 link.bewith.nexus.NexusCore 上；
 * 新 App 包名为 link.bewith.nexus.forest，可与旧版 link.bewith.nexus 并存安装。
 * 未打包 .so 时安全降级，isNativeAvailable() 返回 false，UI 诚实显示未连接核心。
 */
public final class NexusCore {
    private static final boolean AVAILABLE;

    static {
        boolean loaded = false;
        try {
            System.loadLibrary("nexus_android");
            loaded = true;
        } catch (UnsatisfiedLinkError ignored) {
            loaded = false;
        }
        AVAILABLE = loaded;
    }

    private NexusCore() {}

    public static boolean isNativeAvailable() {
        return AVAILABLE;
    }

    public static native String nativeScreen(String dataDir, String held, boolean renew, long nowMs);
    public static native String nativeVpnStatus(String dataDir, String factsJson);
    public static native String nativeDiagSummary(String dataDir, long nowMs, int limit);
    public static native String nativeSpeedTest(String dataDir, String device, int seconds);
    public static native String nativeManagement(String dataDir, String requestJson);
    public static native String nativeRouteList(String dataDir);
    public static native String nativeRouteExplain(String dataDir, String target);
    public static native String nativeDnsProbe(String dataDir, String name, String factsJson);
    public static native String nativePreviewNetworkInvite(String invite);
    public static native String nativeApprovalList(String dataDir);
    public static native String nativePolicyNotice(String dataDir, String memory, boolean enabled);
    public static native boolean nativeSetPowerMode(String dataDir, String powerMode);
}
