package link.bewith.nexus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 诊断日志的拼装（R174）：纯逻辑，不依赖 Android（tests/ 里用普通 JDK 测）。
 * 核心（diag.jsonl）与外壳（diag-shell.jsonl）的事件按时间合并，加上设备信息、摘要、daemon.log 尾部与本应用的 logcat。
 */
final class DiagReport {
    private static final Pattern TIME = Pattern.compile("\"t\"\\s*:\\s*(\\d+)");
    /** 报告里每一段的上限（字符）。 */
    static final int SECTION_MAX = 256 * 1024;

    private DiagReport() {}

    /** 一行 JSON 事件的时间（毫秒），读不出时为 -1。 */
    static long timeOf(String line) {
        Matcher m = TIME.matcher(line);
        return m.find() ? Long.parseLong(m.group(1)) : -1;
    }

    /** JSONL 文本的非空行。 */
    static List<String> lines(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) {
            return out;
        }
        for (String l : text.split("\n")) {
            String t = l.trim();
            if (!t.isEmpty()) {
                out.add(t);
            }
        }
        return out;
    }

    /** 两份事件按时间合并（同一时间保持原顺序，核心在前）；读不出时间的行丢掉；只留最新的 max 条。 */
    static List<String> merge(List<String> core, List<String> shell, int max) {
        List<String> all = new ArrayList<>();
        for (String l : core) {
            if (timeOf(l) >= 0) all.add(l);
        }
        for (String l : shell) {
            if (timeOf(l) >= 0) all.add(l);
        }
        Collections.sort(all, new Comparator<String>() {
            @Override
            public int compare(String a, String b) {
                return Long.compare(timeOf(a), timeOf(b));
            }
        });
        return all.size() > max ? new ArrayList<>(all.subList(all.size() - max, all.size())) : all;
    }

    /** 只留文本末尾的 max 个字符（从下一个整行开始）。 */
    static String tail(String text, int max) {
        if (text == null) {
            return "";
        }
        if (text.length() <= max) {
            return text;
        }
        String cut = text.substring(text.length() - max);
        int nl = cut.indexOf('\n');
        return "…（前面已省略）\n" + (nl >= 0 ? cut.substring(nl + 1) : cut);
    }

    /** 多久以前，给人看。 */
    static String ago(long ms) {
        if (ms < 0) ms = 0;
        long s = ms / 1000;
        if (s < 60) return s + " 秒前";
        if (s < 3600) return (s / 60) + " 分钟前";
        if (s < 86400) return (s / 3600) + " 小时前";
        return (s / 86400) + " 天前";
    }

    /**
     * 整份报告。header 是设备与系统状态（每项一行），summary 是摘要行，
     * events 是合并后的事件行，daemonLog 与logcat 是原文（各自截到 SECTION_MAX）。
     */
    static String build(String generatedAt, List<String> header, List<String> summary, List<String> events,
                        String daemonLog, String logcat) {
        StringBuilder sb = new StringBuilder();
        sb.append("Nexus 诊断日志（R174）\n生成时间：").append(generatedAt).append('\n');
        sb.append("内容：设备名、节点号前 8 位、网络地址、路径类型与断开原因；不含流量内容、密钥和加入码。\n");
        section(sb, "设备与系统", header);
        section(sb, "最近一小时摘要", summary);
        sb.append("\n== 事件（核心 + 外壳，按时间，JSON 每行一条）==\n");
        StringBuilder ev = new StringBuilder();
        for (String l : events) {
            ev.append(l).append('\n');
        }
        sb.append(tail(ev.toString(), SECTION_MAX));
        sb.append("\n== daemon.log（核心标准错误，最后一段）==\n").append(tail(daemonLog, SECTION_MAX));
        sb.append("\n== logcat（本应用）==\n").append(tail(logcat, SECTION_MAX));
        return sb.toString();
    }

    private static void section(StringBuilder sb, String name, List<String> rows) {
        sb.append("\n== ").append(name).append(" ==\n");
        if (rows.isEmpty()) {
            sb.append("（无）\n");
        }
        for (String r : rows) {
            sb.append(r).append('\n');
        }
    }
}
