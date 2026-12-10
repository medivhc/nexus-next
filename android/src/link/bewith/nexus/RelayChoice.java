package link.bewith.nexus;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;

/**
 * 入网可选中继（R180）的纯逻辑：地址校验与规范化、保存格式、延迟分级与显示文字。
 * 不依赖 Android，可以用普通 JDK 测试（RelayChoiceTest）。
 */
public final class RelayChoice {
    /** 传给核心的「公共中继」：由 iroh 自动选最近的一个。 */
    public static final String DEFAULT = "default";
    /** 公共中继的各个地区（与 vendor/iroh/src/defaults.rs 一致），只用来测速、显示哪个最近。 */
    public static final String[][] PUBLIC = {
        {"美东", "https://use1-1.relay.n0.iroh.link"},
        {"美西", "https://usw1-1.relay.n0.iroh.link"},
        {"欧洲", "https://euc1-1.relay.n0.iroh.link"},
        {"亚太", "https://aps1-1.relay.n0.iroh.link"},
    };
    /** 测速结果：还在测。 */
    public static final long PENDING = -2;
    /** 测速结果：不通。 */
    public static final long DOWN = -1;

    private RelayChoice() {}

    /** 用户输入的中继地址 → 规范形式（小写 scheme/host，去掉末尾的 / 和 /ping）；不合法时抛出带中文原因的异常。 */
    public static String normalize(String input) {
        String s = input == null ? "" : input.trim();
        if (s.isEmpty()) throw new IllegalArgumentException("请输入中继地址");
        int sep = s.indexOf("://");
        if (sep <= 0) throw new IllegalArgumentException("地址要以 http:// 或 https:// 开头");
        String scheme = s.substring(0, sep).toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new IllegalArgumentException("地址要以 http:// 或 https:// 开头");
        }
        String rest = s.substring(sep + 3);
        while (rest.endsWith("/")) rest = rest.substring(0, rest.length() - 1);
        if (rest.endsWith("/ping")) rest = rest.substring(0, rest.length() - 5);
        while (rest.endsWith("/")) rest = rest.substring(0, rest.length() - 1);
        int slash = rest.indexOf('/');
        String hostPort = slash < 0 ? rest : rest.substring(0, slash);
        String path = slash < 0 ? "" : rest.substring(slash);
        if (hostPort.isEmpty() || hostPort.startsWith(":") || hostPort.contains(" ") || hostPort.contains("@")) {
            throw new IllegalArgumentException("地址里没有有效的主机名");
        }
        String host = hostPort;
        int colon = hostPort.lastIndexOf(':');
        if (colon > 0 && !hostPort.endsWith("]")) {
            host = hostPort.substring(0, colon);
            String port = hostPort.substring(colon + 1);
            int p;
            try {
                p = Integer.parseInt(port);
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("端口不是数字：" + port);
            }
            if (p < 1 || p > 65535) throw new IllegalArgumentException("端口超出范围：" + port);
        }
        if (host.isEmpty()) throw new IllegalArgumentException("地址里没有有效的主机名");
        return scheme + "://" + hostPort.toLowerCase(Locale.ROOT) + path;
    }

    /** 测速用的地址：中继都提供 GET /ping。 */
    public static String pingUrl(String relay) {
        return relay + "/ping";
    }

    /** 列表里显示的名字：主机（带端口）。 */
    public static String displayName(String relay) {
        if (DEFAULT.equals(relay)) return "默认（公共中继）";
        int sep = relay.indexOf("://");
        String rest = sep < 0 ? relay : relay.substring(sep + 3);
        int slash = rest.indexOf('/');
        return slash < 0 ? rest : rest.substring(0, slash);
    }

    /** 自定义中继的保存格式：一行一个，去重保序，跳过不合法的行。 */
    public static List<String> decodeList(String saved) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        if (saved != null) {
            for (String line : saved.split("\n")) {
                try {
                    out.add(normalize(line));
                } catch (IllegalArgumentException ignored) {
                    // 坏行忽略
                }
            }
        }
        return new ArrayList<>(out);
    }

    public static String encodeList(List<String> relays) {
        StringBuilder sb = new StringBuilder();
        for (String r : relays) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(r);
        }
        return sb.toString();
    }

    /** 保存的选择是否还有效：default 或者自定义列表里的一个；否则回到 default。 */
    public static String effective(String selected, List<String> custom) {
        if (selected == null || DEFAULT.equals(selected)) return DEFAULT;
        return custom.contains(selected) ? selected : DEFAULT;
    }

    /** 延迟分级：good（&lt;150ms）、ok（&lt;400ms）、slow、down、pending。 */
    public static String level(long ms) {
        if (ms == PENDING) return "pending";
        if (ms < 0) return "down";
        if (ms < 150) return "good";
        if (ms < 400) return "ok";
        return "slow";
    }

    public static String latencyText(long ms) {
        if (ms == PENDING) return "测速中…";
        if (ms < 0) return "不通";
        return ms + " ms";
    }

    /** 多次测速取中位数；全部失败是 DOWN。 */
    public static long median(List<Long> samples) {
        List<Long> ok = new ArrayList<>();
        for (Long s : samples) if (s != null && s >= 0) ok.add(s);
        if (ok.isEmpty()) return DOWN;
        Collections.sort(ok);
        return ok.get(ok.size() / 2);
    }

    /** 公共中继里最快的一个的下标；都不通返回 -1。 */
    public static int fastest(long[] latencies) {
        int best = -1;
        for (int i = 0; i < latencies.length; i++) {
            if (latencies[i] < 0) continue;
            if (best < 0 || latencies[i] < latencies[best]) best = i;
        }
        return best;
    }

    /** 「默认」一行的副标题。 */
    public static String publicSummary(long[] latencies) {
        for (long l : latencies) if (l == PENDING) return "自动选最近的：测速中…";
        int i = fastest(latencies);
        if (i < 0) return "自动选最近的：都不通";
        return "自动选最近的：" + PUBLIC[i][0] + " · " + latencies[i] + " ms";
    }
}
