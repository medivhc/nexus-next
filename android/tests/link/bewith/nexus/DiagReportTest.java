package link.bewith.nexus;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public final class DiagReportTest {
    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }

    public static void main(String[] args) {
        // covers: R174 — core and shell events merge by time; the report carries every section, bounded.
        check(DiagReport.timeOf("{\"t\":1796828652345,\"kind\":\"x\"}") == 1796828652345L, "time");
        check(DiagReport.timeOf("{\"kind\":\"x\", \"t\" : 7}") == 7, "time with spaces, not first");
        check(DiagReport.timeOf("not json") == -1, "no time");

        List<String> core = DiagReport.lines("{\"t\":10,\"kind\":\"conn.open\"}\n\n{\"t\":30,\"kind\":\"conn.close\"}\n");
        List<String> shell = DiagReport.lines("{\"t\":20,\"src\":\"shell\",\"kind\":\"vpn.established\"}\ngarbage\n{\"t\":30,\"src\":\"shell\",\"kind\":\"network\"}");
        check(core.size() == 2 && shell.size() == 3, "lines skip blanks: " + core + shell);
        List<String> merged = DiagReport.merge(core, shell, 100);
        check(merged.size() == 4, "garbage dropped: " + merged);
        check(merged.get(0).contains("conn.open") && merged.get(1).contains("vpn.established")
            && merged.get(2).contains("conn.close") && merged.get(3).contains("network"), "ordered, core first on ties: " + merged);
        List<String> newest = DiagReport.merge(core, shell, 2);
        check(newest.size() == 2 && newest.get(1).contains("network"), "keeps newest: " + newest);

        String long_ = "line1\nline2\nline3\n";
        String t = DiagReport.tail(long_, 8);
        check(t.startsWith("…（前面已省略）\n") && t.endsWith("line3\n") && !t.contains("line1"), "tail cuts at a line: " + t);
        check(DiagReport.tail("short", 100).equals("short"), "short kept");

        check(DiagReport.ago(5_000).equals("5 秒前") && DiagReport.ago(120_000).equals("2 分钟前")
            && DiagReport.ago(7_200_000).equals("2 小时前"), "ago");

        String report = DiagReport.build("2026-12-09 23:04:12", Arrays.asList("型号：Xiaomi 23127PN0CC", "电池优化：未豁免"),
            Collections.<String>emptyList(), merged, "nexus: 已停止\n", "I/nexus: 通知：已连接\n");
        check(report.contains("== 设备与系统 ==\n型号：Xiaomi 23127PN0CC\n电池优化：未豁免\n"), "header: " + report);
        check(report.contains("== 最近一小时摘要 ==\n（无）\n"), "empty summary");
        check(report.contains("{\"t\":20,\"src\":\"shell\",\"kind\":\"vpn.established\"}\n"), "events");
        check(report.contains("nexus: 已停止") && report.contains("通知：已连接"), "daemon.log and logcat");
        check(report.contains("不含流量内容、密钥和加入码"), "privacy note");
        StringBuilder huge = new StringBuilder();
        for (int i = 0; i < 100_000; i++) huge.append("0123456789\n");
        String bounded = DiagReport.build("x", Collections.<String>emptyList(), Collections.<String>emptyList(),
            Collections.<String>emptyList(), huge.toString(), huge.toString());
        check(bounded.length() < 3 * DiagReport.SECTION_MAX, "bounded: " + bounded.length());
        System.out.println("DiagReportTest OK");
    }
}
