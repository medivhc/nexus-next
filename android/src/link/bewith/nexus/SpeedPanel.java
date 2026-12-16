package link.bewith.nexus;

import java.util.Locale;

/**
 * 首页「当前网络」测量面板（R196）的纯逻辑：延迟与吞吐两行显示什么、圆点颜色、Mbit/s 与多久前。
 * 不依赖 Android，可以用普通 JDK 测试（SpeedPanelTest）。没测过的一律是「未测」，不编造数字。
 */
public final class SpeedPanel {
    /** 圆点颜色（与 R180 中继测速同一分级）：&lt;150 ms 绿、&lt;400 ms 黄、其余橙；没有数字时灰。 */
    public static final int DOT_GOOD = 0xFF1E9E5A;
    public static final int DOT_OK = 0xFFE0A100;
    public static final int DOT_SLOW = 0xFFE8710A;
    public static final int DOT_NONE = 0xFF9AA0A6;

    /** 失败原因：对端不认识测速请求（核心给的原文里含这句）。 */
    public static final String TOO_OLD = "对方版本太旧，不支持测速";

    private SpeedPanel() {}

    public static int latencyDot(long ms) {
        if (ms < 0) return DOT_NONE;
        if (ms < 150) return DOT_GOOD;
        if (ms < 400) return DOT_OK;
        return DOT_SLOW;
    }

    /** 延迟行：{数值, 说明}。state 是核心给的 measured / pending / no_peer / not_joined / disconnected。 */
    public static String[] latencyLine(String state, long ms, String device, String path) {
        if ("measured".equals(state) && ms >= 0) {
            String caption = "到 " + (device == null ? "" : device);
            if (path != null && !path.isEmpty()) caption += " · " + path;
            return new String[] {ms + " ms", caption};
        }
        if ("pending".equals(state)) return new String[] {"检查中…", ""};
        if ("no_peer".equals(state)) return new String[] {"没有在线设备", ""};
        if ("not_joined".equals(state)) return new String[] {"未入网", ""};
        return new String[] {"未连接", ""};
    }

    /** Mbit/s 一位小数；小于 0.1 写「&lt;0.1」；不知道（负数、NaN）写「—」。 */
    public static String mbps(double v) {
        if (Double.isNaN(v) || v < 0) return "—";
        if (v < 0.05) return "<0.1";
        return String.format(Locale.ROOT, "%.1f", v);
    }

    /** 多久前：刚刚 / N 分钟前 / N 小时前 / N 天前。 */
    public static String age(long nowMs, long thenMs) {
        long s = Math.max(0, nowMs - thenMs) / 1000;
        if (s < 60) return "刚刚";
        if (s < 3600) return (s / 60) + " 分钟前";
        if (s < 86400) return (s / 3600) + " 小时前";
        return (s / 86400) + " 天前";
    }

    /** 吞吐的状态。 */
    public static final int IDLE = 0;
    public static final int RUNNING = 1;
    public static final int FAILED = 2;

    /**
     * 吞吐行：{数值, 说明, 按钮文字, 按钮可点（"1"/"0"）}。
     * connected：VPN 已连上；status：IDLE / RUNNING / FAILED；error：失败原因；
     * hasResult 与 down/up/device/path/atMs 是保存的最近一次结果。
     */
    public static String[] throughputLine(boolean connected, int status, String error, boolean hasResult,
                                          double down, double up, String device, String path, long atMs, long nowMs) {
        if (status == RUNNING) return new String[] {"测速中…", "", "测速", "0"};
        if (!connected) {
            return hasResult
                ? new String[] {rates(down, up), "未连接 · 上次 " + caption(device, path, atMs, nowMs), "测速", "0"}
                : new String[] {"未连接", "", "测速", "0"};
        }
        if (status == FAILED) {
            String why = error == null || error.isEmpty() ? "未知原因" : error;
            if (why.contains(TOO_OLD)) why = TOO_OLD;
            return new String[] {"测速失败：" + why, "", "重试", "1"};
        }
        if (!hasResult) return new String[] {"未测", "", "测速", "1"};
        return new String[] {rates(down, up), caption(device, path, atMs, nowMs), "测速", "1"};
    }

    private static String rates(double down, double up) {
        return "↓ " + mbps(down) + " Mbit/s  ↑ " + mbps(up) + " Mbit/s";
    }

    private static String caption(String device, String path, long atMs, long nowMs) {
        StringBuilder b = new StringBuilder("到 ").append(device == null ? "" : device);
        if (path != null && !path.isEmpty()) b.append(" · ").append(path);
        return b.append(" · ").append(age(nowMs, atMs)).toString();
    }
}
