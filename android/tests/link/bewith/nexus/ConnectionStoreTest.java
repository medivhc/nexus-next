package link.bewith.nexus;

import android.content.SharedPreferences;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

// covers: R285 F285-1 F285-2 F285-3
public final class ConnectionStoreTest {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    static final class FakePrefs implements SharedPreferences {
        final Map<String, Object> data = new TreeMap<>();
        boolean commitOk = true;
        boolean applyOnFailedCommit = false;
        int commits = 0;

        @Override public Map<String, ?> getAll() { return new HashMap<>(data); }
        @Override public String getString(String key, String defValue) {
            Object v = data.get(key);
            if (v instanceof String) return (String) v;
            if (data.containsKey(key)) throw new ClassCastException("SharedPreferences value is " + v.getClass().getName());
            return defValue;
        }
        @Override public Set<String> getStringSet(String key, Set<String> defValues) { return defValues; }
        @Override public int getInt(String key, int defValue) { return data.get(key) instanceof Integer ? (Integer) data.get(key) : defValue; }
        @Override public long getLong(String key, long defValue) { return data.get(key) instanceof Long ? (Long) data.get(key) : defValue; }
        @Override public float getFloat(String key, float defValue) { return data.get(key) instanceof Float ? (Float) data.get(key) : defValue; }
        @Override public boolean getBoolean(String key, boolean defValue) { return data.get(key) instanceof Boolean ? (Boolean) data.get(key) : defValue; }
        @Override public boolean contains(String key) { return data.containsKey(key); }
        @Override public Editor edit() {
            return new Editor() {
                final Map<String, Object> pending = new HashMap<>();
                final Set<String> removed = new HashSet<>();
                boolean clear;
                @Override public Editor putString(String key, String value) { pending.put(key, value); removed.remove(key); return this; }
                @Override public Editor putStringSet(String key, Set<String> values) { pending.put(key, values); removed.remove(key); return this; }
                @Override public Editor putInt(String key, int value) { pending.put(key, value); removed.remove(key); return this; }
                @Override public Editor putLong(String key, long value) { pending.put(key, value); removed.remove(key); return this; }
                @Override public Editor putFloat(String key, float value) { pending.put(key, value); removed.remove(key); return this; }
                @Override public Editor putBoolean(String key, boolean value) { pending.put(key, value); removed.remove(key); return this; }
                @Override public Editor remove(String key) { pending.remove(key); removed.add(key); return this; }
                @Override public Editor clear() { clear = true; return this; }
                private void applyPending() {
                    if (clear) data.clear();
                    for (String k : removed) data.remove(k);
                    data.putAll(pending);
                }
                @Override public boolean commit() {
                    commits++;
                    if (!commitOk) {
                        if (applyOnFailedCommit) applyPending();
                        return false;
                    }
                    applyPending();
                    return true;
                }
                @Override public void apply() { commit(); }
            };
        }
        @Override public void registerOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {}
        @Override public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {}
    }

    public static void main(String[] args) throws Exception {
        freshDefaultsAndNoReseed();
        legacyMigration();
        existingProfilesNotOverwritten();
        corruptedLoadDoesNotOverwrite();
        nonStringConfigTreatedAsCorrupted();
        saveFailureKeepsOldValue();
        freshPresetWriteFailureRetries();
        System.out.println("ConnectionStoreTest OK");
    }

    private static File tempDir() throws IOException {
        return Files.createTempDirectory("nexus-conn-test-").toFile();
    }

    private static void freshDefaultsAndNoReseed() throws Exception {
        File files = tempDir();
        File data = new File(files, "legacy");
        FakePrefs conn = new FakePrefs();
        FakePrefs legacy = new FakePrefs();
        ConnectionSettings s = ConnectionStore.ensureInitialized(conn, legacy, files, data);
        check(s.equals(ConnectionSettings.defaults()), "新装注入默认");
        check(conn.contains(ConnectionSettings.KEY_JSON), "落盘 config_v1");
        check(conn.commits == 1, "一次性 commit 写入");
        check(conn.getString(ConnectionSettings.KEY_JSON, "").equals(ConnectionSettings.defaults().toJson()), "持久化 JSON 精确");
        check(legacy.data.isEmpty(), "不写旧 prefs");
        // 已保存的显式 relay_public_fallback=false 不得被新默认 true 覆盖。
        ConnectionSettings explicitOff = ConnectionSettings.fromJson(
            ConnectionSettings.defaults().toJson().replace("\"relay_public_fallback\":true", "\"relay_public_fallback\":false"));
        ConnectionStore.save(conn, explicitOff);
        ConnectionSettings reloadedOff = ConnectionStore.ensureInitialized(conn, legacy, files, data);
        check(!reloadedOff.relayPublicFallback(), "显式 relay false 重读保持 false");
        check(reloadedOff.toJson().equals(explicitOff.toJson()), "显式 false JSON 不改写");
        // 用户清空候选并保存后，再次 ensureInitialized 绝不重新注入默认。
        ConnectionSettings cleared = ConnectionSettings.of(false, new ArrayList<String>(), false, new ArrayList<String>());
        ConnectionStore.save(conn, cleared);
        ConnectionSettings again = ConnectionStore.ensureInitialized(conn, legacy, files, data);
        check(again.equals(cleared), "清空后不重种");
        check(conn.getString(ConnectionSettings.KEY_JSON, "").equals(cleared.toJson()), "原始清空 JSON 保留");
        // 旧实现 prefs 无 key 的第一种情况：ensure 已存在损坏值也不覆写
        FakePrefs corrupt = new FakePrefs();
        corrupt.data.put(ConnectionSettings.KEY_JSON, "{\"version\":9}");
        ConnectionSettings fallback = ConnectionStore.ensureInitialized(corrupt, new FakePrefs(), files, data);
        check(fallback.equals(ConnectionSettings.publicFallbackOnly()), "损坏返回公共后备");
        check(corrupt.getString(ConnectionSettings.KEY_JSON, "").equals("{\"version\":9}"), "损坏原值不被覆写");
        check(corrupt.commits == 0, "损坏不写盘");
    }

    private static void legacyMigration() throws Exception {
        File files = tempDir();
        File data = new File(files, "legacy");
        {
            FakePrefs conn = new FakePrefs();
            FakePrefs legacy = new FakePrefs();
            legacy.data.put("selected", "https://old.example");
            legacy.data.put("custom", "https://old.example/ping\nhttps://other.example\nhttps://other.example");
            ConnectionSettings s = ConnectionStore.ensureInitialized(conn, legacy, files, data);
            check(s.getRelayCandidates().equals(Arrays.asList("https://old.example", "https://other.example")),
                "旧 selected 迁移在前 + 其余旧列表：" + s.getRelayCandidates());
            check(!s.relayPublicFallback(), "旧 selected URL 不打开公共后备");
            check(s.getRendezvousCandidates().isEmpty() && s.rendezvousPublicFallback(), "旧版无碰头配置保持公共后备");
            check(conn.contains(ConnectionSettings.KEY_JSON), "迁移写新 JSON");
            check(legacy.contains("selected"), "旧 prefs 保留");
            check(legacy.getString("selected", "").equals("https://old.example"), "旧值未改");
            check(s.toJson().contains("https://old.example"), "迁移 includes selected");
        }
        {
            FakePrefs conn = new FakePrefs();
            FakePrefs legacy = new FakePrefs();
            legacy.data.put("selected", "default");
            legacy.data.put("custom", "https://old.example\nhttps://second.example");
            ConnectionSettings s = ConnectionStore.ensureInitialized(conn, legacy, files, data);
            check(s.getRelayCandidates().equals(Arrays.asList("https://old.example", "https://second.example")), "旧 default 迁移候选");
            check(s.relayPublicFallback(), "旧 default 打开公共后备");
            check(s.rendezvousPublicFallback() && s.getRendezvousCandidates().isEmpty(), "旧碰头公共后备");
        }
        {
            FakePrefs conn = new FakePrefs();
            FakePrefs legacy = new FakePrefs();
            // 仅有 legacy custom 键（没有 selected）且列表为空：仍算已有旧配置，不注入 signal。
            legacy.data.put("custom", "https://only.example");
            ConnectionSettings s = ConnectionStore.ensureInitialized(conn, legacy, files, data);
            check(s.getRelayCandidates().equals(Arrays.asList("https://only.example")), "只读 custom 迁移");
            check(s.relayPublicFallback(), "未设置 selected 视为 default 公共后备");
            check(!s.getRelayCandidates().contains("https://signal.bewith.link"), "迁移不得注入 signal");
        }
    }

    private static Path write(String path, byte[] content) throws IOException {
        Path p = java.nio.file.Paths.get(path);
        Files.createDirectories(p.getParent());
        Files.write(p, content);
        return p;
    }

    private static void existingProfilesNotOverwritten() throws Exception {
        byte[] marker = "signed-connectivity-bytes".getBytes(StandardCharsets.UTF_8);
        // 夹具 1：无索引但当前 profile 有 core 文件（legacy 数据目录）
        File f1 = tempDir();
        write(new File(f1, "connectivity-v1.bin").getPath(), marker);
        FakePrefs c1 = new FakePrefs();
        ConnectionSettings s1 = ConnectionStore.ensureInitialized(c1, new FakePrefs(), f1, f1);
        check(s1.getRelayCandidates().isEmpty() && s1.relayPublicFallback(), "已有 core 文件不注入中继");
        check(s1.getRendezvousCandidates().isEmpty() && s1.rendezvousPublicFallback(), "已有 core 文件碰头公共后备");
        check(Arrays.equals(Files.readAllBytes(new File(f1, "connectivity-v1.bin").toPath()), marker), "已有 connectivity 字节不变");
        check(c1.contains(ConnectionSettings.KEY_JSON), "写出 seeded=true");
        // 夹具 2：只有 legacy 索引文件（哪怕没有 core 文件）也视为非全新
        File f2 = tempDir();
        write(new File(f2, "network-profiles.properties").getPath(),
            "version=1\nactive=legacy\nids=legacy\n".getBytes(StandardCharsets.UTF_8));
        ConnectionSettings s2 = ConnectionStore.ensureInitialized(new FakePrefs(), new FakePrefs(), f2, f2);
        check(s2.getRelayCandidates().isEmpty() && s2.relayPublicFallback(), "legacy-only 索引不注入默认");
        check(s2.getRendezvousCandidates().isEmpty() && s2.rendezvousPublicFallback(), "legacy-only 索引碰头空");
        // 夹具 3：有 UUID profile 子目录与索引
        File f3 = tempDir();
        String uuid = "01234567-89ab-cdef-0123-456789abcdef";
        Files.createDirectories(new File(f3, "network-profiles/" + uuid).toPath());
        write(new File(f3, "network-profiles.properties").getPath(),
            ("version=1\nactive=" + uuid + "\nids=legacy," + uuid + "\n").getBytes(StandardCharsets.UTF_8));
        ConnectionSettings s3 = ConnectionStore.ensureInitialized(new FakePrefs(), new FakePrefs(), f3, new File(f3, "network-profiles/" + uuid));
        check(s3.getRelayCandidates().isEmpty() && s3.relayPublicFallback(), "UUID profile 不注入默认");
        // 仅 profile 子目录无索引也算非全新
        File f4 = tempDir();
        Files.createDirectories(new File(f4, "network-profiles/" + uuid).toPath());
        ConnectionSettings s4 = ConnectionStore.ensureInitialized(new FakePrefs(), new FakePrefs(), f4, new File(f4, "network-profiles/" + uuid));
        check(s4.getRelayCandidates().isEmpty() && s4.relayPublicFallback(), "profile 目录不注入默认");
    }

    private static void corruptedLoadDoesNotOverwrite() throws Exception {
        File files = tempDir();
        FakePrefs conn = new FakePrefs();
        conn.data.put(ConnectionSettings.KEY_JSON, "{broken");
        ConnectionStore.LoadResult r = ConnectionStore.load(conn, files, files);
        check(r.corrupted && "parse".equals(r.reason), "parse 损坏分类");
        check(r.settings.equals(ConnectionSettings.publicFallbackOnly()), "损坏返回公共后备模型");
        check(conn.getString(ConnectionSettings.KEY_JSON, "").equals("{broken"), "损坏原值不变");

        conn.data.put(ConnectionSettings.KEY_JSON, "{\"version\":2}");
        r = ConnectionStore.load(conn, files, files);
        check(r.corrupted && "version".equals(r.reason), "version 损坏分类");

        conn.data.put(ConnectionSettings.KEY_JSON, ConnectionSettings.defaults().toJson().replace("\"seeded\":true", "\"seeded\":false"));
        r = ConnectionStore.load(conn, files, files);
        check(r.corrupted && "field".equals(r.reason), "field 损坏分类 seeded=false");

        String dup = "{\"version\":1,\"seeded\":true,\"relay_candidates\":[\"https://a.example\",\"https://A.EXAMPLE/\"],"
            + "\"relay_public_fallback\":false,\"rendezvous_candidates\":[\"https://signal.bewith.link/pkarr\"],"
            + "\"rendezvous_public_fallback\":false}";
        conn.data.put(ConnectionSettings.KEY_JSON, dup);
        r = ConnectionStore.load(conn, files, files);
        check(r.corrupted && "field".equals(r.reason), "规范化后重复候选 field 损坏");
        check(conn.getString(ConnectionSettings.KEY_JSON, "").equals(dup), "重复候选原值不变");

        conn.data.put(ConnectionSettings.KEY_JSON, ConnectionSettings.defaults().toJson());
        r = ConnectionStore.load(conn, files, files);
        check(!r.corrupted && r.reason.isEmpty() && r.errorMessage.isEmpty(), "正常 load");
        check(r.settings.equals(ConnectionSettings.defaults()), "正常 settings");
    }

    private static void nonStringConfigTreatedAsCorrupted() throws Exception {
        File files = tempDir();
        File data = new File(files, "legacy");
        for (Object bad : new Object[] {Long.valueOf(7L), Boolean.TRUE, Arrays.asList("x")}) {
            FakePrefs conn = new FakePrefs();
            conn.data.put(ConnectionSettings.KEY_JSON, bad);
            ConnectionStore.LoadResult r = ConnectionStore.load(conn, files, data);
            check(r.corrupted && "parse".equals(r.reason), "非 String 配置走损坏分类");
            check(r.settings.equals(ConnectionSettings.publicFallbackOnly()), "损坏返回公共后备模型");
            ConnectionSettings ensured = ConnectionStore.ensureInitialized(conn, new FakePrefs(), files, data);
            check(ensured.equals(ConnectionSettings.publicFallbackOnly()), "ensure 不因非 String 抛异常");
            check(conn.commits == 0, "损坏配置不被覆写");
            check(bad.equals(conn.data.get(ConnectionSettings.KEY_JSON)), "原非 String 值不被改写");
        }
    }

    private static void saveFailureKeepsOldValue() throws Exception {
        File files = tempDir();
        FakePrefs conn = new FakePrefs();
        conn.applyOnFailedCommit = true; // 模拟 Android：commit 返回 false 前已改内存 map
        ConnectionSettings initial = ConnectionSettings.defaults();
        ConnectionStore.save(conn, initial);
        String before = conn.getString(ConnectionSettings.KEY_JSON, "");
        conn.commitOk = false;
        ConnectionSettings changed = ConnectionSettings.of(true, new ArrayList<String>(), true, new ArrayList<String>());
        boolean threw = false;
        try {
            ConnectionStore.save(conn, changed);
        } catch (IOException e) {
            threw = true;
        }
        check(threw, "commit 失败抛 IOException");
        conn.commitOk = true;
        check(conn.getString(ConnectionSettings.KEY_JSON, "").equals(before), "保存失败回滚内存与磁盘原值");
        check(ConnectionStore.load(conn, files, files).settings.equals(initial), "load 仍为原设置");
        // 原值为损坏的非 String 时，失败保存也恢复原类型，不把新配置留在内存。
        FakePrefs corrupt = new FakePrefs();
        corrupt.applyOnFailedCommit = true;
        corrupt.data.put(ConnectionSettings.KEY_JSON, Long.valueOf(9L));
        corrupt.commitOk = false;
        boolean threwCorrupt = false;
        try {
            ConnectionStore.save(corrupt, changed);
        } catch (IOException e) {
            threwCorrupt = true;
        }
        check(threwCorrupt, "损坏原值保存失败也抛 IOException");
        check(Long.valueOf(9L).equals(corrupt.data.get(ConnectionSettings.KEY_JSON)), "损坏原值类型恢复");
        check(ConnectionStore.load(corrupt, files, files).corrupted, "核心仍读到损坏公共后备，不读到新值");
    }

    private static void freshPresetWriteFailureRetries() throws Exception {
        File files = tempDir();
        File data = new File(files, "legacy");
        FakePrefs conn = new FakePrefs();
        conn.applyOnFailedCommit = true;
        conn.commitOk = false;
        boolean threw = false;
        try {
            ConnectionStore.ensureInitialized(conn, new FakePrefs(), files, data);
        } catch (IOException e) {
            threw = true;
        }
        check(threw, "新装预置落盘失败抛 IOException");
        check(!conn.contains(ConnectionSettings.KEY_JSON), "写失败内存不留下新预置");
        conn.commitOk = true;
        ConnectionSettings retry = ConnectionStore.ensureInitialized(conn, new FakePrefs(), files, data);
        check(retry.equals(ConnectionSettings.defaults()), "下次启动重试注入预置不永久丢失");
        check(conn.getString(ConnectionSettings.KEY_JSON, "").equals(retry.toJson()), "重试后落盘默认 JSON");
    }
}
