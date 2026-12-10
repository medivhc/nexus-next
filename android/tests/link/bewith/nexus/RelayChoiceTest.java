package link.bewith.nexus;

import java.util.Arrays;
import java.util.List;

public final class RelayChoiceTest {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    private static String rejected(String input) {
        try {
            RelayChoice.normalize(input);
            return null;
        } catch (IllegalArgumentException e) {
            return e.getMessage();
        }
    }

    public static void main(String[] args) {
        // covers: R180 — relay address normalization and validation
        check(RelayChoice.normalize(" HTTP://Relay.Example.COM:3343/ ").equals("http://relay.example.com:3343"), "normalize case/slash");
        check(RelayChoice.normalize("https://relay.example.com/ping").equals("https://relay.example.com"), "strip /ping");
        check(RelayChoice.normalize("https://example.com/relay/").equals("https://example.com/relay"), "keep path");
        check(RelayChoice.normalize("http://[::1]:3340").equals("http://[::1]:3340"), "ipv6");
        check(rejected("relay.example.com").contains("http://"), "needs scheme");
        check(rejected("ftp://x").contains("http://"), "only http/https");
        check(rejected("http://:3343").contains("主机"), "needs host");
        check(rejected("http://x:abc").contains("端口"), "port digits");
        check(rejected("http://x:70000").contains("端口"), "port range");
        check(rejected("http://user@x").contains("主机"), "no userinfo");
        check(rejected("  ").contains("请输入"), "empty");

        // covers: R180 — saved list and selection
        List<String> list = RelayChoice.decodeList("http://a:1\nbad\nHTTP://A:1/\nhttps://b\n");
        check(list.equals(Arrays.asList("http://a:1", "https://b")), "decode dedups and skips bad: " + list);
        check(RelayChoice.decodeList(RelayChoice.encodeList(list)).equals(list), "roundtrip");
        check(RelayChoice.decodeList(null).isEmpty(), "null list");
        check(RelayChoice.effective("https://b", list).equals("https://b"), "kept");
        check(RelayChoice.effective("https://gone", list).equals(RelayChoice.DEFAULT), "removed falls back");
        check(RelayChoice.effective(null, list).equals(RelayChoice.DEFAULT), "null falls back");
        check(RelayChoice.displayName("http://124.221.50.187:3343").equals("124.221.50.187:3343"), "display host:port");
        check(RelayChoice.displayName(RelayChoice.DEFAULT).startsWith("默认"), "display default");
        check(RelayChoice.pingUrl("https://b").equals("https://b/ping"), "ping url");

        // covers: R180 — latency display
        check(RelayChoice.level(38).equals("good") && RelayChoice.level(312).equals("ok") && RelayChoice.level(420).equals("slow"), "levels");
        check(RelayChoice.level(RelayChoice.DOWN).equals("down") && RelayChoice.level(RelayChoice.PENDING).equals("pending"), "down/pending");
        check(RelayChoice.latencyText(38).equals("38 ms") && RelayChoice.latencyText(-1).equals("不通")
            && RelayChoice.latencyText(RelayChoice.PENDING).equals("测速中…"), "texts");
        check(RelayChoice.median(Arrays.asList(300L, 40L, -1L, 50L)) == 50, "median of successes");
        check(RelayChoice.median(Arrays.asList(-1L, -1L)) == RelayChoice.DOWN, "all failed");
        check(RelayChoice.fastest(new long[] {-1, 400, 312, 500}) == 2, "fastest");
        check(RelayChoice.publicSummary(new long[] {-1, 400, 312, 500}).equals("自动选最近的：欧洲 · 312 ms"), "summary");
        check(RelayChoice.publicSummary(new long[] {-1, -1, -1, -1}).equals("自动选最近的：都不通"), "summary down");
        check(RelayChoice.publicSummary(new long[] {RelayChoice.PENDING, 1, 2, 3}).contains("测速中"), "summary pending");
        System.out.println("RelayChoiceTest OK");
    }
}
