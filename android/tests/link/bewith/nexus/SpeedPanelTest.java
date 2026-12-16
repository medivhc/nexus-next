package link.bewith.nexus;

import java.util.Arrays;

public final class SpeedPanelTest {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static void eq(String[] got, String[] want, String message) {
        check(Arrays.equals(got, want), message + "：" + Arrays.toString(got));
    }

    public static void main(String[] args) {
        // covers: R195 — FP-R195-09 格式化
        check(SpeedPanel.mbps(42.06).equals("42.1"), "one decimal");
        check(SpeedPanel.mbps(0.06).equals("0.1"), "round up small");
        check(SpeedPanel.mbps(0.01).equals("<0.1"), "below 0.1");
        check(SpeedPanel.mbps(-1).equals("—"), "unknown");
        check(SpeedPanel.mbps(Double.NaN).equals("—"), "nan");
        long now = 10_000_000L;
        check(SpeedPanel.age(now, now - 5_000).equals("刚刚"), "just now");
        check(SpeedPanel.age(now, now - 3 * 60_000).equals("3 分钟前"), "minutes");
        check(SpeedPanel.age(now, now - 2 * 3_600_000).equals("2 小时前"), "hours");
        check(SpeedPanel.age(now, now - 86_400_000).equals("1 天前"), "days");
        check(SpeedPanel.age(now, now + 60_000).equals("刚刚"), "clock skew");
        check(SpeedPanel.latencyDot(38) == SpeedPanel.DOT_GOOD, "green");
        check(SpeedPanel.latencyDot(150) == SpeedPanel.DOT_OK, "yellow");
        check(SpeedPanel.latencyDot(400) == SpeedPanel.DOT_SLOW, "orange");
        check(SpeedPanel.latencyDot(-1) == SpeedPanel.DOT_NONE, "none");

        // covers: R195 — 延迟行的几种状态，不编造数字
        eq(SpeedPanel.latencyLine("measured", 38, "laptop", "直连"), new String[] {"38 ms", "到 laptop · 直连"}, "measured");
        eq(SpeedPanel.latencyLine("measured", 38, "laptop", null), new String[] {"38 ms", "到 laptop"}, "no path");
        eq(SpeedPanel.latencyLine("pending", -1, null, null), new String[] {"检查中…", ""}, "pending");
        eq(SpeedPanel.latencyLine("no_peer", -1, null, null), new String[] {"没有在线设备", ""}, "no peer");
        eq(SpeedPanel.latencyLine("not_joined", -1, null, null), new String[] {"未入网", ""}, "not joined");
        eq(SpeedPanel.latencyLine("disconnected", -1, null, null), new String[] {"未连接", ""}, "disconnected");
        eq(SpeedPanel.latencyLine("", -1, null, null), new String[] {"未连接", ""}, "unknown state");

        // covers: R195 — 吞吐行的几种状态
        long at = now - 2 * 60_000;
        eq(SpeedPanel.throughputLine(true, SpeedPanel.IDLE, null, false, 0, 0, null, null, 0, now),
            new String[] {"未测", "", "测速", "1"}, "never measured");
        eq(SpeedPanel.throughputLine(true, SpeedPanel.IDLE, null, true, 42.1, 18.3, "laptop", "直连", at, now),
            new String[] {"↓ 42.1 Mbit/s  ↑ 18.3 Mbit/s", "到 laptop · 直连 · 2 分钟前", "测速", "1"}, "result");
        eq(SpeedPanel.throughputLine(true, SpeedPanel.RUNNING, null, true, 42.1, 18.3, "laptop", "直连", at, now),
            new String[] {"测速中…", "", "测速", "0"}, "running");
        eq(SpeedPanel.throughputLine(false, SpeedPanel.IDLE, null, false, 0, 0, null, null, 0, now),
            new String[] {"未连接", "", "测速", "0"}, "disconnected");
        eq(SpeedPanel.throughputLine(false, SpeedPanel.IDLE, null, true, 42.1, 18.3, "laptop", "直连", at, now),
            new String[] {"↓ 42.1 Mbit/s  ↑ 18.3 Mbit/s", "未连接 · 上次 到 laptop · 直连 · 2 分钟前", "测速", "0"}, "disconnected with last");
        eq(SpeedPanel.throughputLine(true, SpeedPanel.FAILED, "连不上 laptop：超时", true, 1, 1, "laptop", "直连", at, now),
            new String[] {"测速失败：连不上 laptop：超时", "", "重试", "1"}, "failed");
        eq(SpeedPanel.throughputLine(true, SpeedPanel.FAILED, "对方版本太旧，不支持测速", false, 0, 0, null, null, 0, now),
            new String[] {"测速失败：对方版本太旧，不支持测速", "", "重试", "1"}, "too old");
        System.out.println("SpeedPanelTest OK");
    }
}
