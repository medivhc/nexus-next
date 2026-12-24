package link.bewith.nexus;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

// covers: R285 F285-1 F285-2 F285-3
public final class ConnectionSettingsTest {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private static void expectInvalid(String raw, boolean rendezvous, String needle) {
        try {
            if (rendezvous) ConnectionSettings.normalizeRendezvousCandidate(raw);
            else ConnectionSettings.normalizeRelayCandidate(raw);
            throw new AssertionError("应拒绝：" + raw);
        } catch (IllegalArgumentException e) {
            if (needle != null && (e.getMessage() == null || !e.getMessage().contains(needle))) {
                throw new AssertionError("错误文案不含 " + needle + "：" + e.getMessage());
            }
        }
    }

    private static void expectParse(String json, String reason) {
        try {
            ConnectionSettings.fromJson(json);
            throw new AssertionError("应判损坏：" + json);
        } catch (ConnectionSettings.ParseException e) {
            check(reason.equals(e.reason), "reason 期望 " + reason + " 实际 " + e.reason + "：" + e.getMessage());
        }
    }

    public static void main(String[] args) throws Exception {
        defaultsAndRoundTrip();
        normalizers();
        fieldValidation();
        setterDuplicateCandidates();
        effectiveCombinations();
        invalidJsonReasons();
        restorePresetCandidates();
        System.out.println("ConnectionSettingsTest OK");
    }

    private static void restorePresetCandidates() throws Exception {
        ConnectionSettings edited = ConnectionSettings.of(true,
            Arrays.asList("https://custom.example"), false, new ArrayList<String>());
        ConnectionSettings restored = edited.withPresetCandidates();
        check(restored.getRelayCandidates().equals(Arrays.asList(ConnectionSettings.DEFAULT_RELAY)), "恢复预置中继");
        check(restored.getRendezvousCandidates().equals(Arrays.asList(
            ConnectionSettings.DEFAULT_RENDEZVOUS_1, ConnectionSettings.DEFAULT_RENDEZVOUS_2)), "恢复预置碰头");
        check(restored.relayPublicFallback(), "恢复预置保留公共中继后备开关");
        check(!restored.rendezvousPublicFallback(), "恢复预置保留公共碰头后备开关");
        check(edited.getRelayCandidates().equals(Arrays.asList("https://custom.example")), "原编辑对象不变");
        String src = new String(java.nio.file.Files.readAllBytes(
            java.nio.file.Paths.get("android/src/link/bewith/nexus/RelayPickerActivity.java")),
            java.nio.charset.StandardCharsets.UTF_8);
        int marker = src.indexOf("r285_restore_presets");
        check(marker >= 0, "存在恢复预置候选入口");
        int handlerEnd = src.indexOf("content.addView(restorePresets)", marker);
        check(handlerEnd > marker, "恢复预置候选 handler 完整");
        String handler = src.substring(marker, handlerEnd);
        check(handler.contains("working.withPresetCandidates()"), "恢复预置候选填入 working");
        check(!handler.contains("ConnectionStore.save"), "恢复预置候选不得自动保存");
    }

    private static void defaultsAndRoundTrip() {
        ConnectionSettings s = ConnectionSettings.defaults();
        check(s.getRelayCandidates().equals(Arrays.asList("https://signal.bewith.link")), "默认中继");
        check(s.getRendezvousCandidates().equals(Arrays.asList(
            "https://signal.bewith.link/pkarr", "http://124.221.50.187:3341/pkarr")), "默认碰头两条");
        check(s.relayPublicFallback() && !s.rendezvousPublicFallback(), "R291 默认中继后备 true、碰头后备 false");
        check(s.effectiveRelays().equals(Arrays.asList("https://signal.bewith.link", "default")),
            "默认中继有效列表含公共后备");
        check(s.effectiveRendezvous().equals(Arrays.asList(
            "https://signal.bewith.link/pkarr", "http://124.221.50.187:3341/pkarr")),
            "默认碰头有效列表不含公共后备");
        String expected = "{\"version\":1,\"seeded\":true,"
            + "\"relay_candidates\":[\"https://signal.bewith.link\"],\"relay_public_fallback\":true,"
            + "\"rendezvous_candidates\":[\"https://signal.bewith.link/pkarr\",\"http://124.221.50.187:3341/pkarr\"],"
            + "\"rendezvous_public_fallback\":false}";
        check(s.toJson().equals(expected), "默认 JSON 精确：" + s.toJson());
        ConnectionSettings parsed = ConnectionSettings.fromJson(expected);
        check(parsed.equals(s), "JSON 往返");
        ConnectionSettings explicitOff = ConnectionSettings.fromJson(
            expected.replace("\"relay_public_fallback\":true", "\"relay_public_fallback\":false"));
        check(!explicitOff.relayPublicFallback(), "已保存显式 false 不得被默认值覆盖");
        check(explicitOff.effectiveRelays().equals(Arrays.asList("https://signal.bewith.link")),
            "显式关闭后备时有效列表只含候选");
        ConnectionSettings fallback = ConnectionSettings.publicFallbackOnly();
        check(fallback.getRelayCandidates().isEmpty() && fallback.relayPublicFallback(), "公共后备模型");
        check(ConnectionSettings.fromJson(fallback.toJson()).equals(fallback), "公共后备往返");
    }

    private static void normalizers() {
        check(ConnectionSettings.normalizeRelayCandidate(" HTTPS://Signal.Bewith.Link/Ping/ ").equals(
            "https://signal.bewith.link/Ping"), "保留 /ping 路径且规范 scheme/host");
        check(ConnectionSettings.normalizeRelayCandidate("https://signal.bewith.link/").equals("https://signal.bewith.link"), "末尾斜杠规范化");
        check(ConnectionSettings.normalizeRelayCandidate("http://[::1]:8080/ping").equals("http://[::1]:8080/ping"), "IPv6 中继");
        expectInvalid("https://signal.bewith.link/ping?x=1", false, "查询参数或片段");
        expectInvalid("https://signal.bewith.link/ping#frag", false, "查询参数或片段");
        expectInvalid("https://user:pass@signal.bewith.link", false, "用户信息");
        expectInvalid("ftp://signal.bewith.link", false, "http:// 或 https://");
        expectInvalid("https://signal.bewith.link:70000", false, "端口超出范围");
        expectInvalid("https://signal.bewith.link:abc", false, "端口不是数字");
        expectInvalid("https://signal.bewith.link:0", false, "端口超出范围");
        expectInvalid("https://signal.bewith.link/a b", false, "空白");
        expectInvalid("", false, "请输入中继地址");
        check(ConnectionSettings.normalizeRendezvousCandidate("HTTPS://Signal.bewith.link/pkarr/").equals(
            "https://signal.bewith.link/pkarr"), "碰头规范化");
        check(ConnectionSettings.normalizeRendezvousCandidate("http://124.221.50.187:3341/pkarr").equals(
            "http://124.221.50.187:3341/pkarr"), "明文碰头允许");
        expectInvalid("https://signal.bewith.link/other", true, "碰头服务地址需要");
        expectInvalid("https://signal.bewith.link", true, "碰头服务地址需要");
        expectInvalid("https://u:p@signal.bewith.link/pkarr", true, "碰头服务地址需要");
        expectInvalid("https://signal.bewith.link/pkarr?x=1", true, "碰头服务地址需要");
    }

    private static void setterDuplicateCandidates() {
        ConnectionSettings s = ConnectionSettings.defaults();
        for (String candidate : new String[] {"https://a.example", "https://A.EXAMPLE/"}) {
            try {
                s.setRelayCandidates(java.util.Arrays.asList(candidate, candidate));
                throw new AssertionError("setter 必须拒绝规范化后重复项");
            } catch (IllegalArgumentException e) {
                if (!"该地址已在列表中".equals(e.getMessage())) throw new AssertionError(e.getMessage());
            }
        }
        if (s.toJson().contains("https://a.example")) throw new AssertionError("拒绝后原设置不变且不写出重复项");
    }

    private static void fieldValidation() {
        ConnectionSettings s = ConnectionSettings.defaults();
        s.setRelayCandidates(Arrays.asList("https://a.example", "https://b.example/ping"));
        check(s.getRelayCandidates().equals(Arrays.asList("https://a.example", "https://b.example/ping")), "setter 保留顺序");
        try {
            s.setRelayCandidates(Arrays.asList("https://a.example", "https://A.EXAMPLE/"));
            throw new AssertionError("setter 应拒绝规范化后重复");
        } catch (IllegalArgumentException e) {
            check(e.getMessage().contains("该地址已在列表中"), "重复文案：" + e.getMessage());
        }
        List<String> tooMany = new ArrayList<>();
        for (int i = 0; i < 33; i++) tooMany.add("https://r" + i + ".example");
        try {
            s.setRelayCandidates(tooMany);
            throw new AssertionError("setter 应拒绝 33 条");
        } catch (IllegalArgumentException e) {
            check(e.getMessage().contains("每类最多 32 个候选"), "上限文案：" + e.getMessage());
        }
        check(s.getRelayCandidates().size() == 2, "非法 setter 不改变原值");
        try {
            s.setRendezvousCandidates(Arrays.asList("https://signal.bewith.link/pkarr", "https://signal.bewith.link/pkarr/"));
            throw new AssertionError("碰头 setter 应拒绝重复");
        } catch (IllegalArgumentException e) {
            check(e.getMessage().contains("该地址已在列表中"), "碰头重复文案");
        }
        // JSON 读写必须已规范化：重复规范化候选按 field 拒绝；seeded=false 也拒绝。
        String base = ConnectionSettings.defaults().toJson();
        expectParse(base.replace("\"relay_candidates\":[\"https://signal.bewith.link\"]",
            "\"relay_candidates\":[\"https://a.example\",\"https://A.EXAMPLE/\"]"), "field");
        expectParse(base.replace("\"rendezvous_candidates\":[\"https://signal.bewith.link/pkarr\",\"http://124.221.50.187:3341/pkarr\"]",
            "\"rendezvous_candidates\":[\"https://a.example/pkarr\",\"https://a.example/pkarr/\"]"), "field");
        expectParse(base.replace("\"seeded\":true", "\"seeded\":false"), "field");
        expectParse(base.replace("\"version\":1", "\"version\":2"), "version");
        expectParse(base.replace("\"version\":1,", ""), "version");
        expectParse(base.replace("\"seeded\":true,", ""), "field");
        expectParse(base.replace("\"relay_public_fallback\":true", "\"relay_public_fallback\":\"false\""), "field");
        expectParse(base.replace("}", ",\"extra\":1}"), "field");
        expectParse(base.replace("\"version\":1", "\"version\":1,\"version\":1"), "field");
        expectParse("not json", "parse");
        expectParse("[]", "parse");
        expectParse("{\"version\":1,\"seeded\":true,\"relay_candidates\":[],\"relay_public_fallback\":false,\"rendezvous_candidates\":[],\"rendezvous_public_fallback\":false} trailing", "parse");
        String many = ConnectionSettings.defaults().toJson().replace("\"relay_candidates\":[\"https://signal.bewith.link\"]",
            "\"relay_candidates\":[" + join33() + "]");
        expectParse(many, "field");
    }

    private static String join33() {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 33; i++) {
            if (i > 0) b.append(',');
            b.append("\"https://r").append(i).append(".example\"");
        }
        return b.toString();
    }

    private static void effectiveCombinations() {
        ConnectionSettings s = ConnectionSettings.of(false, Arrays.asList("https://a.example"), false, new ArrayList<String>());
        check(s.effectiveRelays().equals(Arrays.asList("https://a.example")), "有候选无后备");
        check(s.effectiveRendezvous().equals(Arrays.asList("disabled")), "空候选无后备 = disabled");
        s.setRelayPublicFallback(true);
        check(s.effectiveRelays().equals(Arrays.asList("https://a.example", "default")), "候选后追加 default");
        ConnectionSettings emptyFallback = ConnectionSettings.of(true, new ArrayList<String>(), true, new ArrayList<String>());
        check(emptyFallback.effectiveRelays().equals(Arrays.asList("default")), "空候选 + 后备 = default");
        check(emptyFallback.effectiveRendezvous().equals(Arrays.asList("default")), "碰头空候选 + 后备 = default");
        ConnectionSettings empty = ConnectionSettings.of(false, new ArrayList<String>(), false, new ArrayList<String>());
        check(empty.effectiveRelays().equals(Arrays.asList("disabled")), "全空 = disabled");
        check(empty.effectiveRendezvous().equals(Arrays.asList("disabled")), "碰头全空 = disabled");
        check(empty.summaryLabel().contains("未配置中继"), "摘要空中继");
        check(empty.summaryLabel().contains("未配置碰头服务"), "摘要空碰头");
        check(ConnectionSettings.defaults().summaryLabel().contains("signal.bewith.link"), "摘要含主机");
        // 清空后有效为 disabled 且不再有默认
        ConnectionSettings cleared = ConnectionSettings.defaults();
        cleared.setRelayCandidates(new ArrayList<String>());
        cleared.setRendezvousCandidates(new ArrayList<String>());
        cleared.setRelayPublicFallback(false);
        cleared.setRendezvousPublicFallback(false);
        check(cleared.effectiveRelays().equals(Arrays.asList("disabled")), "清空中继后 disabled");
        check(cleared.effectiveRendezvous().equals(Arrays.asList("disabled")), "清空碰头后 disabled");
    }

    private static void invalidJsonReasons() {
        // 确保构造函数异常类型可被调用方分类
        try {
            ConnectionSettings.fromJson("{");
        } catch (ConnectionSettings.ParseException e) {
            check("parse".equals(e.reason), "语法错误 reason=parse");
        }
    }
}
