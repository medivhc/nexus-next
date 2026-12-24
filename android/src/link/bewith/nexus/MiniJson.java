package link.bewith.nexus;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** 最小严格 JSON 读写（R286 纯 JDK 事务日志/元数据用；拒绝重复 key 与尾随内容）。 */
final class MiniJson {
    private MiniJson() {}

    static final class ParseException extends IllegalArgumentException {
        ParseException(String message) { super(message); }
    }

    static Object parse(String text) {
        if (text == null) throw new ParseException("JSON 为空");
        Parser p = new Parser(text);
        Object v = p.value();
        p.ws();
        if (p.pos != text.length()) throw new ParseException("JSON 后有多余内容");
        return v;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> parseObject(String text) {
        Object v = parse(text);
        if (!(v instanceof Map)) throw new ParseException("JSON 不是对象");
        return (Map<String, Object>) v;
    }

    static String stringify(Object value) {
        StringBuilder b = new StringBuilder();
        write(b, value);
        return b.toString();
    }

    private static void write(StringBuilder b, Object value) {
        if (value == null) {
            b.append("null");
        } else if (value instanceof String) {
            writeString(b, (String) value);
        } else if (value instanceof Boolean || value instanceof Number) {
            b.append(value.toString());
        } else if (value instanceof Map) {
            b.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : ((Map<?, ?>) value).entrySet()) {
                if (!first) b.append(',');
                first = false;
                writeString(b, String.valueOf(e.getKey()));
                b.append(':');
                write(b, e.getValue());
            }
            b.append('}');
        } else if (value instanceof List) {
            b.append('[');
            boolean first = true;
            for (Object item : (List<?>) value) {
                if (!first) b.append(',');
                first = false;
                write(b, item);
            }
            b.append(']');
        } else {
            throw new IllegalArgumentException("不支持的 JSON 值");
        }
    }

    private static void writeString(StringBuilder b, String s) {
        b.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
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

    private static final class Parser {
        final String s;
        int pos;

        Parser(String s) { this.s = s; }

        void ws() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') pos++;
                else break;
            }
        }

        Object value() {
            ws();
            if (pos >= s.length()) throw new ParseException("JSON 意外结束");
            char c = s.charAt(pos);
            switch (c) {
                case '{': return object();
                case '[': return array();
                case '"': return string();
                case 't': literal("true"); return Boolean.TRUE;
                case 'f': literal("false"); return Boolean.FALSE;
                case 'n': literal("null"); return null;
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) return number();
                    throw new ParseException("JSON 值不合法");
            }
        }

        void literal(String lit) {
            if (!s.startsWith(lit, pos)) throw new ParseException("JSON 字面量不合法");
            pos += lit.length();
        }

        Map<String, Object> object() {
            pos++;
            Map<String, Object> out = new LinkedHashMap<>();
            ws();
            if (pos < s.length() && s.charAt(pos) == '}') { pos++; return out; }
            while (true) {
                ws();
                if (pos >= s.length() || s.charAt(pos) != '"') throw new ParseException("键必须是字符串");
                String key = string();
                ws();
                if (pos >= s.length() || s.charAt(pos) != ':') throw new ParseException("缺少冒号");
                pos++;
                Object v = value();
                if (out.containsKey(key)) throw new ParseException("重复 key：" + key);
                out.put(key, v);
                ws();
                if (pos >= s.length()) throw new ParseException("对象未结束");
                char c = s.charAt(pos++);
                if (c == '}') return out;
                if (c != ',') throw new ParseException("对象分隔符错误");
            }
        }

        List<Object> array() {
            pos++;
            List<Object> out = new ArrayList<>();
            ws();
            if (pos < s.length() && s.charAt(pos) == ']') { pos++; return out; }
            while (true) {
                out.add(value());
                ws();
                if (pos >= s.length()) throw new ParseException("数组未结束");
                char c = s.charAt(pos++);
                if (c == ']') return out;
                if (c != ',') throw new ParseException("数组分隔符错误");
            }
        }

        String string() {
            pos++;
            StringBuilder b = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') return b.toString();
                if (c < 0x20) throw new ParseException("字符串含控制字符");
                if (c != '\\') { b.append(c); continue; }
                if (pos >= s.length()) throw new ParseException("转义不完整");
                char e = s.charAt(pos++);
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
                        if (pos + 4 > s.length()) throw new ParseException("Unicode 转义不完整");
                        try {
                            b.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                        } catch (NumberFormatException ex) {
                            throw new ParseException("Unicode 转义不合法");
                        }
                        pos += 4;
                        break;
                    default: throw new ParseException("转义不合法");
                }
            }
            throw new ParseException("字符串未闭合");
        }

        Object number() {
            int start = pos;
            if (s.charAt(pos) == '-') pos++;
            if (pos >= s.length()) throw new ParseException("数字不合法");
            if (s.charAt(pos) == '0') pos++;
            else if (s.charAt(pos) >= '1' && s.charAt(pos) <= '9') {
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
            } else throw new ParseException("数字不合法");
            boolean integral = true;
            if (pos < s.length() && s.charAt(pos) == '.') {
                integral = false;
                pos++;
                int d = pos;
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
                if (pos == d) throw new ParseException("小数不合法");
            }
            if (pos < s.length() && (s.charAt(pos) == 'e' || s.charAt(pos) == 'E')) {
                integral = false;
                pos++;
                if (pos < s.length() && (s.charAt(pos) == '+' || s.charAt(pos) == '-')) pos++;
                int d = pos;
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) pos++;
                if (pos == d) throw new ParseException("指数不合法");
            }
            String token = s.substring(start, pos);
            if (integral) {
                try { return Long.parseLong(token); } catch (NumberFormatException ignored) { }
            }
            try { return Double.parseDouble(token); } catch (NumberFormatException ex) { throw new ParseException("数字不合法"); }
        }
    }
}
