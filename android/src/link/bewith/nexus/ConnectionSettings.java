package link.bewith.nexus;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Android 连接设置（R298）：中继/碰头候选池与公共后备开关的纯逻辑模型。
 * 不依赖 Android API，可用普通 JDK 测试；持久化与迁移由 ConnectionStore 负责。
 */
final class ConnectionSettings {
    static final String PREFS = "nexus_connection";
    static final String KEY_JSON = "config_v1";
    static final String DEFAULT_RELAY = "https://signal.bewith.link";
    static final String DEFAULT_RENDEZVOUS_1 = "https://signal.bewith.link/pkarr";
    static final String DEFAULT_RENDEZVOUS_2 = "http://124.221.50.187:3341/pkarr";
    static final int MAX_CANDIDATES = 32;

    static final class ParseException extends IllegalArgumentException {
        final String reason; // "parse" | "version" | "field"

        ParseException(String reason, String message) {
            super(message);
            this.reason = reason;
        }
    }

    private int version = 1;
    private boolean seeded = true;
    private List<String> relayCandidates = new ArrayList<>();
    private boolean relayPublicFallback;
    private List<String> rendezvousCandidates = new ArrayList<>();
    private boolean rendezvousPublicFallback;

    private ConnectionSettings() {}

    static ConnectionSettings defaults() {
        ConnectionSettings s = new ConnectionSettings();
        s.relayCandidates.add(DEFAULT_RELAY);
        // R291：新装中继默认允许公共中继后备；碰头公共后备仍默认关闭（用户可关/开）。
        s.relayPublicFallback = true;
        s.rendezvousCandidates.add(DEFAULT_RENDEZVOUS_1);
        s.rendezvousCandidates.add(DEFAULT_RENDEZVOUS_2);
        return s;
    }

    static ConnectionSettings publicFallbackOnly() {
        ConnectionSettings s = new ConnectionSettings();
        s.relayPublicFallback = true;
        s.rendezvousPublicFallback = true;
        return s;
    }

    /** 恢复预置候选项（R298）：只替换候选列表并保留公共后备开关，不自动保存。 */
    ConnectionSettings withPresetCandidates() {
        return of(relayPublicFallback, Arrays.asList(DEFAULT_RELAY),
            rendezvousPublicFallback, Arrays.asList(DEFAULT_RENDEZVOUS_1, DEFAULT_RENDEZVOUS_2));
    }

    static ConnectionSettings of(boolean relayFallback, List<String> relays,
                                 boolean rendezvousFallback, List<String> rendezvous) {
        ConnectionSettings s = publicFallbackOnly();
        s.setRelayCandidates(relays == null ? Collections.<String>emptyList() : relays);
        s.setRendezvousCandidates(rendezvous == null ? Collections.<String>emptyList() : rendezvous);
        s.setRelayPublicFallback(relayFallback);
        s.setRendezvousPublicFallback(rendezvousFallback);
        return s;
    }

    static ConnectionSettings fromJson(String json) throws ParseException {
        if (json == null) throw new ParseException("parse", "连接设置 JSON 为空");
        Object root;
        try {
            root = new JsonParser(json).parseDocument();
        } catch (ParseException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new ParseException("parse", "连接设置 JSON 语法错误");
        }
        if (!(root instanceof Map)) throw new ParseException("parse", "连接设置必须是 JSON 对象");
        @SuppressWarnings("unchecked")
        Map<String, Object> obj = (Map<String, Object>) root;
        if (!obj.containsKey("version")) throw new ParseException("version", "缺少 version");
        Object versionValue = obj.get("version");
        if (!(versionValue instanceof Long) || ((Long) versionValue) != 1L) {
            throw new ParseException("version", "不支持的连接设置版本");
        }
        Set<String> allowed = new HashSet<>(Arrays.asList(
            "version", "seeded", "relay_candidates", "relay_public_fallback",
            "rendezvous_candidates", "rendezvous_public_fallback"));
        for (String key : obj.keySet()) {
            if (!allowed.contains(key)) throw new ParseException("field", "未知字段：" + key);
        }
        for (String key : allowed) {
            if (!obj.containsKey(key)) throw new ParseException("field", "缺少字段：" + key);
        }
        Object seededValue = obj.get("seeded");
        if (!(seededValue instanceof Boolean)) throw new ParseException("field", "seeded 必须是布尔值");
        if (!((Boolean) seededValue)) throw new ParseException("field", "seeded 只能为 true");
        boolean relayFallback = readBoolean(obj, "relay_public_fallback");
        boolean rendezvousFallback = readBoolean(obj, "rendezvous_public_fallback");
        List<String> relays = readCandidates(obj.get("relay_candidates"), false);
        List<String> rendezvous = readCandidates(obj.get("rendezvous_candidates"), true);
        ConnectionSettings s = new ConnectionSettings();
        s.version = 1;
        s.seeded = true;
        s.relayCandidates = relays;
        s.relayPublicFallback = relayFallback;
        s.rendezvousCandidates = rendezvous;
        s.rendezvousPublicFallback = rendezvousFallback;
        return s;
    }

    private static boolean readBoolean(Map<String, Object> obj, String key) throws ParseException {
        Object value = obj.get(key);
        if (!(value instanceof Boolean)) throw new ParseException("field", key + " 必须是布尔值");
        return (Boolean) value;
    }

    private static List<String> readCandidates(Object value, boolean rendezvous) throws ParseException {
        if (!(value instanceof List)) {
            throw new ParseException("field", (rendezvous ? "rendezvous_candidates" : "relay_candidates") + " 必须是字符串数组");
        }
        @SuppressWarnings("unchecked")
        List<Object> raw = (List<Object>) value;
        if (raw.size() > MAX_CANDIDATES) throw new ParseException("field", "每类最多 32 个候选");
        List<String> out = new ArrayList<>();
        for (Object item : raw) {
            if (!(item instanceof String)) {
                throw new ParseException("field", "候选数组只能包含字符串");
            }
            String normalized;
            try {
                normalized = rendezvous ? normalizeRendezvousCandidate((String) item)
                    : normalizeRelayCandidate((String) item);
            } catch (IllegalArgumentException e) {
                throw new ParseException("field", e.getMessage());
            }
            if (out.contains(normalized)) {
                throw new ParseException("field", "候选规范化后重复");
            }
            out.add(normalized);
        }
        return out;
    }

    String toJson() {
        StringBuilder b = new StringBuilder();
        b.append("{\"version\":").append(version);
        b.append(",\"seeded\":true");
        b.append(",\"relay_candidates\":").append(jsonArray(relayCandidates));
        b.append(",\"relay_public_fallback\":").append(relayPublicFallback);
        b.append(",\"rendezvous_candidates\":").append(jsonArray(rendezvousCandidates));
        b.append(",\"rendezvous_public_fallback\":").append(rendezvousPublicFallback);
        b.append('}');
        return b.toString();
    }

    private static String jsonArray(List<String> values) {
        StringBuilder b = new StringBuilder("[");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) b.append(',');
            jsonString(b, values.get(i));
        }
        return b.append(']').toString();
    }

    private static void jsonString(StringBuilder b, String value) {
        b.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\b': b.append("\\b"); break;
                case '\f': b.append("\\f"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20) b.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                    else b.append(c);
            }
        }
        b.append('"');
    }

    static String normalizeRelayCandidate(String input) {
        return normalizeCandidate(input, false);
    }

    static String normalizeRendezvousCandidate(String input) {
        return normalizeCandidate(input, true);
    }

    private static final String RENDEZVOUS_FIXED = "碰头服务地址需要 http:// 或 https://、有效主机和 /pkarr 路径";

    private static IllegalArgumentException relayOrRendezvous(boolean rendezvous, String message) {
        return new IllegalArgumentException(rendezvous ? RENDEZVOUS_FIXED : message);
    }

    private static String normalizeCandidate(String input, boolean rendezvous) {
        String s = input == null ? "" : input.trim();
        if (s.isEmpty()) {
            throw relayOrRendezvous(rendezvous, "请输入中继地址");
        }
        if (s.length() > 2048) throw relayOrRendezvous(rendezvous, "地址过长");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c) || Character.isISOControl(c)) {
                throw relayOrRendezvous(rendezvous, "地址不能包含空白或控制字符");
            }
        }
        int sep = s.indexOf("://");
        if (sep <= 0) throw relayOrRendezvous(rendezvous, "地址要以 http:// 或 https:// 开头");
        String scheme = s.substring(0, sep).toLowerCase(Locale.ROOT);
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw relayOrRendezvous(rendezvous, "地址要以 http:// 或 https:// 开头");
        }
        String rest = s.substring(sep + 3);
        if (rest.indexOf('?') >= 0 || rest.indexOf('#') >= 0) {
            throw relayOrRendezvous(rendezvous, "中继地址不能包含查询参数或片段");
        }
        int slash = rest.indexOf('/');
        String authority = slash < 0 ? rest : rest.substring(0, slash);
        String path = slash < 0 ? "" : rest.substring(slash);
        if (authority.isEmpty()) throw relayOrRendezvous(rendezvous, "地址里没有有效的主机名");
        if (authority.indexOf('@') >= 0) throw relayOrRendezvous(rendezvous, "中继地址不能包含用户信息");
        String host;
        String portText = null;
        if (authority.startsWith("[")) {
            int close = authority.indexOf(']');
            if (close < 0) throw relayOrRendezvous(rendezvous, "地址里没有有效的主机名");
            String inside = authority.substring(1, close);
            if (inside.isEmpty()) throw relayOrRendezvous(rendezvous, "地址里没有有效的主机名");
            host = authority.substring(0, close + 1);
            String rem = authority.substring(close + 1);
            if (!rem.isEmpty()) {
                if (!rem.startsWith(":")) throw relayOrRendezvous(rendezvous, "地址里没有有效的主机名");
                portText = rem.substring(1);
            }
        } else {
            int colon = authority.lastIndexOf(':');
            if (colon >= 0) {
                String h = authority.substring(0, colon);
                if (h.indexOf(':') >= 0) throw relayOrRendezvous(rendezvous, "地址里没有有效的主机名");
                host = h;
                portText = authority.substring(colon + 1);
            } else {
                host = authority;
            }
        }
        if (host.isEmpty() || host.equals("[]")) throw relayOrRendezvous(rendezvous, "地址里没有有效的主机名");
        String authorityNorm = host.toLowerCase(Locale.ROOT);
        if (portText != null) {
            if (!portText.matches("[0-9]+")) {
                throw relayOrRendezvous(rendezvous, "端口不是数字：" + portText);
            }
            if (portText.length() > 1 && portText.charAt(0) == '0') {
                throw relayOrRendezvous(rendezvous, "端口超出范围：" + portText);
            }
            int port;
            try {
                port = Integer.parseInt(portText);
            } catch (NumberFormatException e) {
                throw relayOrRendezvous(rendezvous, "端口不是数字：" + portText);
            }
            if (port < 1 || port > 65535) {
                throw relayOrRendezvous(rendezvous, "端口超出范围：" + portText);
            }
            authorityNorm = authorityNorm + ":" + port;
        }
        if (rendezvous) {
            if (!path.equals("/pkarr") && !path.equals("/pkarr/")) {
                throw new IllegalArgumentException(RENDEZVOUS_FIXED);
            }
            return scheme + "://" + authorityNorm + "/pkarr";
        }
        // 去掉末尾斜杠，但不剥离 /ping 路径本身。
        while (path.endsWith("/")) path = path.substring(0, path.length() - 1);
        return scheme + "://" + authorityNorm + path;
    }

    List<String> getRelayCandidates() {
        return Collections.unmodifiableList(new ArrayList<>(relayCandidates));
    }

    boolean relayPublicFallback() {
        return relayPublicFallback;
    }

    List<String> getRendezvousCandidates() {
        return Collections.unmodifiableList(new ArrayList<>(rendezvousCandidates));
    }

    boolean rendezvousPublicFallback() {
        return rendezvousPublicFallback;
    }

    void setRelayCandidates(List<String> candidates) {
        relayCandidates = normalizeSet(candidates, false);
    }

    void setRelayPublicFallback(boolean enabled) {
        relayPublicFallback = enabled;
    }

    void setRendezvousCandidates(List<String> candidates) {
        rendezvousCandidates = normalizeSet(candidates, true);
    }

    void setRendezvousPublicFallback(boolean enabled) {
        rendezvousPublicFallback = enabled;
    }

    private static List<String> normalizeSet(List<String> candidates, boolean rendezvous) {
        if (candidates == null) throw new IllegalArgumentException("候选列表不能为空");
        if (candidates.size() > MAX_CANDIDATES) throw new IllegalArgumentException("每类最多 32 个候选");
        List<String> out = new ArrayList<>();
        for (String raw : candidates) {
            String normalized = rendezvous ? normalizeRendezvousCandidate(raw)
                : normalizeRelayCandidate(raw);
            if (out.contains(normalized)) {
                throw new IllegalArgumentException("该地址已在列表中");
            }
            out.add(normalized);
        }
        return out;
    }

    List<String> effectiveRelays() {
        List<String> out = new ArrayList<>(relayCandidates);
        if (relayPublicFallback) out.add("default");
        if (out.isEmpty()) out.add("disabled");
        return out;
    }

    List<String> effectiveRendezvous() {
        List<String> out = new ArrayList<>(rendezvousCandidates);
        if (rendezvousPublicFallback) out.add("default");
        if (out.isEmpty()) out.add("disabled");
        return out;
    }

    String summaryLabel() {
        String relayPart;
        if (relayCandidates.isEmpty()) {
            relayPart = relayPublicFallback ? "公共中继后备" : "未配置中继";
        } else {
            relayPart = hostLabel(relayCandidates.get(0));
            if (relayCandidates.size() > 1) relayPart += " 等 " + relayCandidates.size() + " 个中继";
        }
        String rendezvousPart;
        if (rendezvousCandidates.isEmpty()) {
            rendezvousPart = rendezvousPublicFallback ? "公共碰头后备" : "未配置碰头服务";
        } else {
            rendezvousPart = rendezvousCandidates.size() + " 个碰头候选";
        }
        return relayPart + " + " + rendezvousPart;
    }

    private static String hostLabel(String url) {
        int sep = url.indexOf("://");
        String rest = sep < 0 ? url : url.substring(sep + 3);
        int slash = rest.indexOf('/');
        return slash < 0 ? rest : rest.substring(0, slash);
    }

    @Override
    public boolean equals(Object other) {
        if (!(other instanceof ConnectionSettings)) return false;
        ConnectionSettings o = (ConnectionSettings) other;
        return version == o.version && seeded == o.seeded
            && relayCandidates.equals(o.relayCandidates)
            && relayPublicFallback == o.relayPublicFallback
            && rendezvousCandidates.equals(o.rendezvousCandidates)
            && rendezvousPublicFallback == o.rendezvousPublicFallback;
    }

    @Override
    public int hashCode() {
        int h = relayCandidates.hashCode();
        h = 31 * h + rendezvousCandidates.hashCode();
        h = 31 * h + (relayPublicFallback ? 1 : 0);
        h = 31 * h + (rendezvousPublicFallback ? 2 : 0);
        return h;
    }

    /** 严格 JSON 解析：拒绝重复 key、尾随内容和非对象根；区分 parse / field。 */
    private static final class JsonParser {
        private final String text;
        private int pos;

        JsonParser(String text) {
            this.text = text;
        }

        Object parseDocument() {
            skipWs();
            Object value = parseValue();
            skipWs();
            if (pos != text.length()) throw new ParseException("parse", "JSON 后有多余内容");
            return value;
        }

        private void skipWs() {
            while (pos < text.length()) {
                char c = text.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
                else break;
            }
        }

        private Object parseValue() {
            skipWs();
            if (pos >= text.length()) throw new ParseException("parse", "JSON 意外结束");
            char c = text.charAt(pos);
            switch (c) {
                case '{': return parseObject();
                case '[': return parseArray();
                case '"': return parseString();
                case 't': expect("true"); return Boolean.TRUE;
                case 'f': expect("false"); return Boolean.FALSE;
                case 'n': expect("null"); return null;
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) return parseNumber();
                    throw new ParseException("parse", "JSON 值不合法");
            }
        }

        private void expect(String literal) {
            if (!text.startsWith(literal, pos)) throw new ParseException("parse", "JSON 字面量不合法");
            pos += literal.length();
        }

        private Map<String, Object> parseObject() {
            pos++; // {
            Map<String, Object> out = new LinkedHashMap<>();
            skipWs();
            if (pos < text.length() && text.charAt(pos) == '}') {
                pos++;
                return out;
            }
            while (true) {
                skipWs();
                if (pos >= text.length() || text.charAt(pos) != '"') {
                    throw new ParseException("parse", "JSON 对象的键必须是字符串");
                }
                String key = parseString();
                skipWs();
                if (pos >= text.length() || text.charAt(pos) != ':') throw new ParseException("parse", "缺少冒号");
                pos++;
                Object value = parseValue();
                if (out.containsKey(key)) throw new ParseException("field", "重复 key：" + key);
                out.put(key, value);
                skipWs();
                if (pos >= text.length()) throw new ParseException("parse", "JSON 对象未结束");
                char c = text.charAt(pos++);
                if (c == '}') return out;
                if (c != ',') throw new ParseException("parse", "JSON 对象分隔符错误");
            }
        }

        private List<Object> parseArray() {
            pos++; // [
            List<Object> out = new ArrayList<>();
            skipWs();
            if (pos < text.length() && text.charAt(pos) == ']') {
                pos++;
                return out;
            }
            while (true) {
                out.add(parseValue());
                skipWs();
                if (pos >= text.length()) throw new ParseException("parse", "JSON 数组未结束");
                char c = text.charAt(pos++);
                if (c == ']') return out;
                if (c != ',') throw new ParseException("parse", "JSON 数组分隔符错误");
            }
        }

        private String parseString() {
            pos++; // "
            StringBuilder b = new StringBuilder();
            while (pos < text.length()) {
                char c = text.charAt(pos++);
                if (c == '"') return b.toString();
                if (c < 0x20) throw new ParseException("parse", "JSON 字符串含未转义控制字符");
                if (c != '\\') {
                    b.append(c);
                    continue;
                }
                if (pos >= text.length()) throw new ParseException("parse", "JSON 转义不完整");
                char e = text.charAt(pos++);
                switch (e) {
                    case '"': b.append('"'); break;
                    case '\\': b.append('\\'); break;
                    case '/': b.append('/'); break;
                    case 'b': b.append('\b'); break;
                    case 'f': b.append('\f'); break;
                    case 'n': b.append('\n'); break;
                    case 'r': b.append('\r'); break;
                    case 't': b.append('\t'); break;
                    case 'u':
                        if (pos + 4 > text.length()) throw new ParseException("parse", "JSON Unicode 转义不完整");
                        String hex = text.substring(pos, pos + 4);
                        try {
                            b.append((char) Integer.parseInt(hex, 16));
                        } catch (NumberFormatException ex) {
                            throw new ParseException("parse", "JSON Unicode 转义不合法");
                        }
                        pos += 4;
                        break;
                    default:
                        throw new ParseException("parse", "JSON 转义不合法");
                }
            }
            throw new ParseException("parse", "JSON 字符串未闭合");
        }

        private Object parseNumber() {
            int start = pos;
            if (text.charAt(pos) == '-') pos++;
            if (pos >= text.length()) throw new ParseException("parse", "JSON 数字不合法");
            if (text.charAt(pos) == '0') {
                pos++;
                if (pos < text.length() && Character.isDigit(text.charAt(pos))) {
                    throw new ParseException("parse", "JSON 数字前导零不合法");
                }
            } else if (text.charAt(pos) >= '1' && text.charAt(pos) <= '9') {
                while (pos < text.length() && Character.isDigit(text.charAt(pos))) pos++;
            } else {
                throw new ParseException("parse", "JSON 数字不合法");
            }
            boolean integral = true;
            if (pos < text.length() && text.charAt(pos) == '.') {
                integral = false;
                pos++;
                int digits = pos;
                while (pos < text.length() && Character.isDigit(text.charAt(pos))) pos++;
                if (pos == digits) throw new ParseException("parse", "JSON 小数不合法");
            }
            if (pos < text.length() && (text.charAt(pos) == 'e' || text.charAt(pos) == 'E')) {
                integral = false;
                pos++;
                if (pos < text.length() && (text.charAt(pos) == '+' || text.charAt(pos) == '-')) pos++;
                int digits = pos;
                while (pos < text.length() && Character.isDigit(text.charAt(pos))) pos++;
                if (pos == digits) throw new ParseException("parse", "JSON 指数不合法");
            }
            String token = text.substring(start, pos);
            if (!integral) return token; // 非整数数字不可能是 version=1
            try {
                return Long.parseLong(token);
            } catch (NumberFormatException e) {
                return token;
            }
        }
    }
}
