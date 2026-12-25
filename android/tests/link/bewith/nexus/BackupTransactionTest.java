package link.bewith.nexus;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

// covers: R299 F299-1 F299-3 F299-4
public final class BackupTransactionTest {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    static final class FakePrefs implements BackupPrefs {
        Map<String, String> managed = new TreeMap<>();
        String connectionJson = "{\"old\":true}";
        String powerMode = "balanced";
        boolean policyNoticeOff = false;
        @Override public Map<String, String> snapshotManaged() { return new TreeMap<>(managed); }
        @Override public void restoreManaged(Map<String, String> values) { managed = new TreeMap<>(values); }
        @Override public String connectionJson() { return connectionJson; }
        @Override public void setConnectionJson(String json) { connectionJson = json; }
        @Override public String powerMode() { return powerMode; }
        @Override public void setPowerMode(String value) { powerMode = value; }
        @Override public boolean policyNoticeOff() { return policyNoticeOff; }
        @Override public void setPolicyNoticeOff(boolean off) { policyNoticeOff = off; }
    }

    static final class RealLabels implements BackupLabels {
        @Override public void restoreActiveLabels(Path filesDir, String expectedProfileId, String networkName, String deviceName)
                throws IOException {
            new NetworkProfiles(filesDir).restoreActiveLabels(filesDir, expectedProfileId, networkName, deviceName);
        }
    }

    static final class FaultHook implements BackupHooks {
        final String failAt;
        FaultHook(String failAt) { this.failAt = failAt; }
        @Override public void beforeStep(String step) throws IOException {
            if (failAt.equals(step)) throw new IOException("injected failure at " + step);
        }
    }

    static final class CrashHook implements BackupHooks {
        final String crashAt;
        CrashHook(String crashAt) { this.crashAt = crashAt; }
        @Override public void beforeStep(String step) {
            if (crashAt.equals(step)) throw new AssertionError("simulated process kill at " + step);
        }
    }

    private static BackupHooks noHooks() {
        return new BackupHooks() { @Override public void beforeStep(String step) { } };
    }

    private static Path tempDir() throws IOException {
        return Files.createTempDirectory("nexus-backup-tx-");
    }

    private static Map<String, byte[]> newFilesFixture(String rootKey) {
        Map<String, byte[]> files = new HashMap<>();
        files.put("device_key.bin", bytes("new-device"));
        files.put("root_pub.bin", bytes("new-root-pub"));
        files.put("roster.bin", bytes("new-roster"));
        files.put("proxy-engine/config.json", bytes("{\"enabled\":false}"));
        files.put("proxy-engine/subscription.raw.yaml", bytes("proxies: []"));
        if (rootKey != null) files.put("root_key.bin", bytes(rootKey));
        return files;
    }

    private static byte[] bytes(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    private static String text(Path p) throws IOException { return new String(Files.readAllBytes(p), StandardCharsets.UTF_8); }

    private static void write(Path path, String content) throws IOException {
        Files.createDirectories(path.getParent());
        Files.write(path, bytes(content));
    }

    public static void main(String[] args) throws Exception {
        applySuccessAndCleanup();
        rollbackEachStep();
        existingIndexRollback();
        crashRecovery();
        committedJournalAndCorruptFailClosed();
        staleFilesAndPathSafety();
        atomicWriteFsyncsRenamedDirectory();
        rollbackUsesJournalProfileAndRequiresPrefs();
        oversizedSnapshotRejectedBeforeJournalWrite();
        System.out.println("BackupTransactionTest OK");
    }

    private static void oversizedSnapshotRejectedBeforeJournalWrite() throws Exception {
        // 单项快照超上限（connection JSON）→ 未写 journal、未改目标、事务目录清理。
        for (String kind : new String[] {"connection", "managed", "index", "bypass", "journal-total"}) {
            Path files = tempDir();
            Path data = files;
            write(data.resolve("device_key.bin"), "old-device");
            FakePrefs prefs = new FakePrefs();
            if (kind.equals("connection")) {
                prefs.connectionJson = repeat('x', 300 * 1024);
            } else if (kind.equals("managed")) {
                prefs.managed.put("app_route:com.example.app", repeat('v', 300 * 1024));
            } else if (kind.equals("index")) {
                Files.write(files.resolve(NetworkProfiles.INDEX), repeat('i', 300 * 1024).getBytes(StandardCharsets.UTF_8));
            } else if (kind.equals("bypass")) {
                write(files.resolve("app_bypass.txt"), repeat('b', 300 * 1024));
            } else {
                // 各项都在单项上限内，但合计 journal 超过 1MiB。
                prefs.connectionJson = repeat('c', 250 * 1024);
                prefs.managed.put("app_route:com.example.app", repeat('m', 250 * 1024));
                write(files.resolve("app_bypass.txt"), repeat('b', 250 * 1024));
                Files.write(files.resolve(NetworkProfiles.INDEX), repeat('i', 250 * 1024).getBytes(StandardCharsets.UTF_8));
            }
            boolean threw = false;
            try {
                BackupTransaction.apply(files, data, NetworkProfiles.LEGACY, newFilesFixture(null),
                    new HashSet<>(BackupTransaction.ALLOWED_TARGETS), "n", "d",
                    new HashMap<String, String>(), "{}", "balanced", null, false,
                    prefs, new RealLabels(), noHooks());
            } catch (BackupException e) {
                threw = true;
                check("too_large".equals(e.code), kind + " 应因快照上限失败：" + e.code);
            }
            check(threw, kind + " 超限快照必须拒绝");
            check(text(data.resolve("device_key.bin")).equals("old-device"), kind + ": 目标不变");
            check(!Files.exists(files.resolve(".backup-import")), kind + ": 不残留事务目录/journal");
            BackupTransaction.RecoveryResult r = BackupTransaction.recoverIfNeeded(
                files, new FakePrefs(), new RealLabels(), noHooks());
            check("clean".equals(r.state), kind + ": 后续恢复不得被 corrupt_journal 阻塞：" + r.state + "/" + r.errorCode);
        }
    }

    private static String repeat(char c, int count) {
        char[] out = new char[count];
        Arrays.fill(out, c);
        return new String(out);
    }

    private static void rollbackUsesJournalProfileAndRequiresPrefs() throws Exception {
        Path files = tempDir();
        String uuid = "01234567-89ab-cdef-0123-456789abcdef";
        Path uuidDir = files.resolve("network-profiles").resolve(uuid);
        Files.createDirectories(uuidDir);
        String index = "version=1\nactive=" + uuid + "\nids=legacy," + uuid + "\n"
            + uuid + ".network=UUID网络\n" + uuid + ".device=UUID设备\nlegacy.network=\nlegacy.device=\n";
        write(files.resolve(NetworkProfiles.INDEX), index);
        write(files.resolve("device_key.bin"), "legacy-stay");
        write(uuidDir.resolve("device_key.bin"), "uuid-new");
        Path importDir = files.resolve(".backup-import");
        Files.createDirectories(importDir.resolve("backup"));
        Files.write(importDir.resolve("backup/device_key.bin"), bytes("uuid-old"));
        Map<String, Object> journal = baseJournal(files, "applying");
        journal.put("profile_id", uuid);
        journal.put("index_existed", true);
        journal.put("index_before", java.util.Base64.getEncoder().encodeToString(bytes(index)));
        journal.put("active_before", uuid);
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("existed", true);
        entry.put("backup_path", "backup/device_key.bin");
        Map<String, Object> filesBefore = new LinkedHashMap<>();
        filesBefore.put("device_key.bin", entry);
        journal.put("files_before", filesBefore);
        Map<String, Object> prefsBefore = new LinkedHashMap<>();
        prefsBefore.put("vpn_managed", new LinkedHashMap<String, Object>());
        prefsBefore.put("nexus_connection", "{\"old\":true}");
        prefsBefore.put("power_mode", "powersave");
        prefsBefore.put("app_bypass", null);
        prefsBefore.put("policy_notice_off", false);
        journal.put("prefs_before", prefsBefore);
        Files.write(importDir.resolve("journal.json"),
            MiniJson.stringify(journal).getBytes(StandardCharsets.UTF_8));
        check(BackupTransaction.recoveryDataDir(files, files.resolve("other")).equals(uuidDir.toAbsolutePath().normalize()),
            "recoveryDataDir 按 journal profile 绑定 UUID 目录");
        check(BackupTransaction.recoveryDataDir(files, files.resolve("other")).equals(
            files.toAbsolutePath().normalize().resolve("network-profiles").resolve(uuid).normalize()), "UUID 目录精确");
        FakePrefs prefs = new FakePrefs();
        prefs.managed.put("app_route:new", "direct");
        prefs.connectionJson = "{\"new\":true}";
        prefs.powerMode = "balanced";
        BackupTransaction.RecoveryResult r = BackupTransaction.recoverIfNeeded(
            files, prefs, new RealLabels(), noHooks());
        check("rolled_back".equals(r.state), "UUID profile journal 恢复：" + r.state);
        check(text(uuidDir.resolve("device_key.bin")).equals("uuid-old"), "恢复 journal profile 的旧文件");
        check(text(files.resolve("device_key.bin")).equals("legacy-stay"), "其他 profile 文件不受影响");
        check(text(files.resolve(NetworkProfiles.INDEX)).equals(index), "索引恢复原字节");
        check(prefs.connectionJson.equals("{\"old\":true}") && prefs.powerMode.equals("powersave")
            && prefs.managed.isEmpty(), "prefs 随 journal 完整恢复");
        // legacy journal 即使当前 active 是 UUID，recoveryDataDir 也绑定 legacy（files 根）。
        Map<String, Object> legacyJournal = baseJournal(files, "applying");
        Files.createDirectories(files.resolve(".backup-import"));
        Files.write(files.resolve(".backup-import/journal.json"),
            MiniJson.stringify(legacyJournal).getBytes(StandardCharsets.UTF_8));
        check(BackupTransaction.recoveryDataDir(files, uuidDir).equals(files.toAbsolutePath().normalize()),
            "legacy journal 绑定 legacy 根目录而非当前 active UUID");
        // 传 null prefs 不得半恢复文件。
        write(uuidDir.resolve("device_key.bin"), "uuid-new-2");
        Files.createDirectories(importDir.resolve("backup"));
        Files.write(importDir.resolve("journal.json"), MiniJson.stringify(journal).getBytes(StandardCharsets.UTF_8));
        Files.write(importDir.resolve("backup/device_key.bin"), bytes("uuid-old"));
        BackupTransaction.RecoveryResult nullPrefs = BackupTransaction.recoverIfNeeded(files, null, new RealLabels(), noHooks());
        check("blocked".equals(nullPrefs.state) && "rollback_failed".equals(nullPrefs.errorCode), "缺 prefs 适配器 fail-closed");
        check(text(uuidDir.resolve("device_key.bin")).equals("uuid-new-2"), "缺 prefs 时不半恢复目标文件");
        String androidSrc = new String(Files.readAllBytes(
            java.nio.file.Paths.get("android/src/link/bewith/nexus/BackupAndroid.java")), StandardCharsets.UTF_8);
        check(androidSrc.contains("BackupTransaction.recoveryDataDir("), "Android 恢复按 journal 取 prefs 目录");
    }

    private static void atomicWriteFsyncsRenamedDirectory() throws Exception {
        Path files = tempDir();
        Path target = files.resolve("nested/device_key.bin");
        BackupTransaction.atomicWritePrivate(target, bytes("durable"));
        check(text(target).equals("durable"), "原子写内容正确");
        // 实际执行了父目录 fsync（Linux 支持目录 FileChannel.force）；静态钉住 rename 后调用顺序。
        String src = new String(Files.readAllBytes(
            java.nio.file.Paths.get("android/src/link/bewith/nexus/BackupTransaction.java")), StandardCharsets.UTF_8);
        int atom = src.indexOf("static void atomicWritePrivate");
        int end = src.indexOf("private static void fsyncDirectory", atom);
        check(atom >= 0 && end > atom, "atomicWritePrivate 与 fsyncDirectory 存在");
        String body = src.substring(atom, end);
        int move = body.indexOf("Files.move(tmp, target");
        int sync = body.indexOf("fsyncDirectory(parent)", move);
        check(move >= 0 && sync > move, "rename 后 fsync 父目录");
    }

    private static void applySuccessAndCleanup() throws Exception {
        Path files = tempDir();
        Path data = files;
        write(data.resolve("root_key.bin"), "old-root-key");
        write(data.resolve("connectivity-v1.bin"), "old-connectivity");
        write(data.resolve("proxy-engine/engine.log"), "diagnostic-log");
        write(data.resolve("proxy-engine/runtime.yaml"), "derived");
        write(data.resolve("proxy-engine/controller.secret"), "secret");
        write(files.resolve("app_bypass.txt"), "com.example.old\n");
        FakePrefs prefs = new FakePrefs();
        prefs.managed.put("app_route:com.example.app", "direct");
        prefs.managed.put("socks5_upstreams", "127.0.0.1:1080");
        Map<String, String> newManaged = new TreeMap<>();
        newManaged.put("app_route:com.example.imported", "direct");
        Map<String, byte[]> newFiles = newFilesFixture(null); // 不含 root_key/connectivity → 必须删除旧文件
        BackupTransaction.apply(files, data, NetworkProfiles.LEGACY, newFiles,
            new HashSet<>(BackupTransaction.ALLOWED_TARGETS), "我的网络", "phone", newManaged,
            "{\"imported\":true}", "powersave", "com.example.bypass\n", true,
            prefs, new RealLabels(), noHooks());
        check(text(data.resolve("device_key.bin")).equals("new-device"), "写入新身份");
        check(!Files.exists(data.resolve("root_key.bin")), "备份无 root_key 时删除旧 root_key");
        check(!Files.exists(data.resolve("connectivity-v1.bin")), "备份无 connectivity 时删除旧文件");
        check(Files.exists(data.resolve("proxy-engine/engine.log")), "保留 engine.log 诊断");
        check(!Files.exists(data.resolve("proxy-engine/runtime.yaml")), "清理派生 runtime.yaml");
        check(!Files.exists(data.resolve("proxy-engine/controller.secret")), "清理 controller.secret");
        check(prefs.managed.equals(newManaged), "受管 vpn prefs 整体替换");
        check(prefs.connectionJson.equals("{\"imported\":true}"), "替换连接设置");
        check(prefs.powerMode.equals("powersave"), "写入电源模式");
        check(prefs.policyNoticeOff, "写入 policy_notice_off");
        check(text(data.resolve("app_bypass.txt")).trim().equals("com.example.bypass"), "写入绕过包");
        check(Files.exists(files.resolve("network-profiles.properties")), "legacy 无索引时创建索引");
        NetworkProfiles.Profile saved = new NetworkProfiles(files).snapshot().profile("legacy");
        check(saved.networkName.equals("我的网络") && saved.deviceName.equals("phone"), "索引标签");
        check(!Files.exists(files.resolve(".backup-import")), "提交后清理事务目录");
        check(!Files.exists(files.resolve(".backup-work")), "清理工作目录");
    }

    private static void rollbackEachStep() throws Exception {
        for (String step : new String[] {"staging", "files", "labels", "prefs", "proxy_cleanup", "commit"}) {
            Path files = tempDir();
            Path data = files;
            write(data.resolve("device_key.bin"), "old-device");
            write(data.resolve("root_key.bin"), "old-root-key");
            write(data.resolve("app_bypass.txt"), "old.bypass\n");
            write(data.resolve("proxy-engine/runtime.yaml"), "old-runtime");
            FakePrefs prefs = new FakePrefs();
            prefs.managed.put("app_route:old", "direct");
            String oldConn = prefs.connectionJson;
            Map<String, byte[]> newFiles = newFilesFixture("new-root-key");
            boolean threw = false;
            try {
                BackupTransaction.apply(files, data, NetworkProfiles.LEGACY, newFiles,
                    new HashSet<>(BackupTransaction.ALLOWED_TARGETS), "新网络", "新设备",
                    Collections.singletonMap("app_route:new", "direct"),
                    "{\"new\":true}", "realtime", "new.bypass\n", true,
                    prefs, new RealLabels(), new FaultHook(step));
            } catch (BackupException e) {
                threw = true;
                check("io".equals(e.code), "故障映射 io：" + e.code);
            }
            check(threw, "步骤 " + step + " 应失败");
            check(text(data.resolve("device_key.bin")).equals("old-device"), step + ": 回滚旧 device_key");
            check(text(data.resolve("root_key.bin")).equals("old-root-key"), step + ": 回滚旧 root_key");
            check(!Files.exists(data.resolve("roster.bin")), step + ": 删除新增可选文件 roster");
            check(!Files.exists(data.resolve("proxy-engine/config.json")), step + ": 删除新增代理配置");
            check(text(data.resolve("app_bypass.txt")).trim().equals("old.bypass"), step + ": 回滚 app_bypass");
            if (!step.equals("commit")) check(Files.exists(data.resolve("proxy-engine/runtime.yaml")), step + ": 旧派生文件保持");
            check(prefs.managed.containsKey("app_route:old") && !prefs.managed.containsKey("app_route:new"), step + ": 回滚受管 prefs");
            check(prefs.connectionJson.equals(oldConn), step + ": 回滚连接设置");
            check(!prefs.policyNoticeOff, step + ": 回滚 policy_notice_off");
            check(!Files.exists(files.resolve("network-profiles.properties")), step + ": legacy 无索引回滚删除新建索引");
            check(!Files.exists(files.resolve(".backup-import")), step + ": 清理事务目录");
        }
    }

    private static void existingIndexRollback() throws Exception {
        Path files = tempDir();
        String uuid = "01234567-89ab-cdef-0123-456789abcdef";
        Path data = files.resolve("network-profiles").resolve(uuid);
        Files.createDirectories(data);
        String indexBefore = "version=1\nactive=" + uuid + "\nids=legacy," + uuid + "\n"
            + uuid + ".network=旧网络\n" + uuid + ".device=旧手机\nlegacy.network=\nlegacy.device=\n";
        write(files.resolve("network-profiles.properties"), indexBefore);
        write(data.resolve("device_key.bin"), "old-device");
        FakePrefs prefs = new FakePrefs();
        boolean threw = false;
        try {
            BackupTransaction.apply(files, data, uuid, newFilesFixture("new-root"), new HashSet<>(BackupTransaction.ALLOWED_TARGETS),
                "被覆盖网络", "新手机", Collections.singletonMap("k", "v"), "{}", "balanced", null, false,
                prefs, new RealLabels(), new FaultHook("prefs"));
        } catch (BackupException e) {
            threw = true;
        }
        check(threw, "已有索引失败");
        check(text(files.resolve("network-profiles.properties")).equals(indexBefore), "已有索引恢复原始字节/active/labels");
        check(text(data.resolve("device_key.bin")).equals("old-device"), "UUID profile 旧文件恢复");
        check(!Files.exists(data.resolve("root_key.bin")), "UUID profile 新增文件删除");
    }

    private static void crashRecovery() throws Exception {
        Path files = tempDir();
        Path data = files;
        write(data.resolve("device_key.bin"), "old-device");
        write(data.resolve("root_key.bin"), "old-root");
        FakePrefs prefs = new FakePrefs();
        prefs.managed.put("app_route:old", "direct");
        String oldConn = prefs.connectionJson;
        boolean crashed = false;
        try {
            BackupTransaction.apply(files, data, NetworkProfiles.LEGACY, newFilesFixture("new-root"),
                new HashSet<>(BackupTransaction.ALLOWED_TARGETS), "崩溃测试", "phone",
                Collections.singletonMap("app_route:new", "direct"), "{\"crash\":true}", "powersave", "new\n", true,
                prefs, new RealLabels(), new CrashHook("commit"));
        } catch (AssertionError expected) {
            crashed = true;
        }
        check(crashed, "模拟进程被杀");
        check(Files.exists(files.resolve(".backup-import/journal.json")), "崩溃后保留 journal");
        check(text(data.resolve("device_key.bin")).equals("new-device"), "崩溃时文件处于新状态");
        // 模拟被杀遗留的 ciphertext 工作目录
        write(files.resolve(".backup-work/temp.cipher"), "ciphertext");
        BackupTransaction.RecoveryResult r = BackupTransaction.recoverIfNeeded(files, prefs, new RealLabels(), noHooks());
        check("rolled_back".equals(r.state), "applying journal 恢复 rolled_back：" + r.state);
        check(text(data.resolve("device_key.bin")).equals("old-device"), "恢复旧 device_key");
        check(text(data.resolve("root_key.bin")).equals("old-root"), "恢复旧 root_key");
        check(!Files.exists(data.resolve("roster.bin")), "删除新 roster");
        check(prefs.managed.containsKey("app_route:old") && !prefs.managed.containsKey("app_route:new"), "恢复旧 prefs");
        check(prefs.connectionJson.equals(oldConn), "恢复旧 connectionJson");
        check(!Files.exists(files.resolve("network-profiles.properties")), "回滚删除新建 legacy 索引");
        check(!Files.exists(files.resolve(".backup-import")), "恢复后删除事务目录");
        check(!Files.exists(files.resolve(".backup-work")), "恢复后清理 .backup-work");
        // 幂等
        check("clean".equals(BackupTransaction.recoverIfNeeded(files, prefs, new RealLabels(), noHooks()).state), "幂等 clean");
    }

    private static Map<String, Object> baseJournal(Path files, String state) {
        Map<String, Object> journal = new LinkedHashMap<>();
        journal.put("version", 1L);
        journal.put("state", state);
        journal.put("profile_id", "legacy");
        journal.put("index_existed", false);
        journal.put("index_before", null);
        journal.put("active_before", "legacy");
        journal.put("targets", Collections.singletonList("device_key.bin"));
        Map<String, Object> entry = new LinkedHashMap<>();
        entry.put("existed", false);
        entry.put("backup_path", "backup/device_key.bin");
        Map<String, Object> filesBefore = new LinkedHashMap<>();
        filesBefore.put("device_key.bin", entry);
        journal.put("files_before", filesBefore);
        Map<String, Object> labels = new LinkedHashMap<>();
        labels.put("network_name", "");
        labels.put("device_name", "");
        journal.put("labels_before", labels);
        Map<String, Object> prefs = new LinkedHashMap<>();
        prefs.put("vpn_managed", new LinkedHashMap<String, Object>());
        prefs.put("nexus_connection", null);
        prefs.put("power_mode", null);
        prefs.put("app_bypass", null);
        prefs.put("policy_notice_off", false);
        journal.put("prefs_before", prefs);
        return journal;
    }

    private static void committedJournalAndCorruptFailClosed() throws Exception {
        // committed journal：即使部分清理已删除 backup 文件，也必须继续清理并保留新状态，不得误判 corrupt_journal。
        Path files = tempDir();
        Path data = files;
        write(data.resolve("device_key.bin"), "new-state");
        Path importDir = files.resolve(".backup-import");
        Files.createDirectories(importDir.resolve("staging"));
        Map<String, Object> committedJournal = baseJournal(files, "committed");
        Map<String, Object> committedEntry = new LinkedHashMap<>();
        committedEntry.put("existed", true);
        committedEntry.put("backup_path", "backup/device_key.bin");
        Map<String, Object> committedFilesBefore = new LinkedHashMap<>();
        committedFilesBefore.put("device_key.bin", committedEntry);
        committedJournal.put("files_before", committedFilesBefore);
        Files.write(importDir.resolve("journal.json"),
            MiniJson.stringify(committedJournal).getBytes(StandardCharsets.UTF_8));
        write(files.resolve(".backup-work/left.cipher"), "cipher");
        BackupTransaction.RecoveryResult r = BackupTransaction.recoverIfNeeded(files, new FakePrefs(), new RealLabels(), noHooks());
        check("committed".equals(r.state), "committed 部分清理后应继续清理而非阻塞：" + r.state + "/" + r.errorCode);
        check(text(data.resolve("device_key.bin")).equals("new-state"), "committed 保留新状态");
        check(!Files.exists(importDir) && !Files.exists(files.resolve(".backup-work")), "committed 清理事务与工作目录");
        // committed 仍保留完整校验，损坏 version 仍 fail-closed。
        Path filesBad = tempDir();
        Path importBad = filesBad.resolve(".backup-import");
        Files.createDirectories(importBad);
        Map<String, Object> badCommitted = baseJournal(filesBad, "committed");
        badCommitted.put("version", 9L);
        Files.write(importBad.resolve("journal.json"),
            MiniJson.stringify(badCommitted).getBytes(StandardCharsets.UTF_8));
        BackupTransaction.RecoveryResult badR = BackupTransaction.recoverIfNeeded(filesBad, new FakePrefs(), new RealLabels(), noHooks());
        check("blocked".equals(badR.state) && "corrupt_journal".equals(badR.errorCode), "损坏 committed journal 仍阻塞");

        // 损坏 journal -> blocked/corrupt_journal，保留证据
        Path files2 = tempDir();
        Path data2 = files2;
        write(data2.resolve("device_key.bin"), "old");
        Path import2 = files2.resolve(".backup-import");
        Files.createDirectories(import2.resolve("staging"));
        Files.write(import2.resolve("journal.json"), "{broken".getBytes(StandardCharsets.UTF_8));
        write(import2.resolve("staging/device_key.bin"), "staged");
        write(files2.resolve(".backup-work/tmp.cipher"), "cipher");
        r = BackupTransaction.recoverIfNeeded(files2, new FakePrefs(), new RealLabels(), noHooks());
        check("blocked".equals(r.state) && "corrupt_journal".equals(r.errorCode), "损坏 journal 阻塞");
        check(r.message.equals(BackupTransaction.CORRUPT_JOURNAL_MESSAGE), "corrupt_journal 固定文案");
        check(Files.exists(import2.resolve("journal.json")) && Files.exists(import2.resolve("staging/device_key.bin")), "保留 journal 与证据");
        check(text(data2.resolve("device_key.bin")).equals("old"), "损坏 journal 不改目标");
        check(!Files.exists(files2.resolve(".backup-work")), "损坏 journal 清理工作目录");

        // 版本不支持 / targets 越界 / 缺少 backup 文件 -> corrupt_journal
        for (String mutation : new String[] {"version", "target", "missing-backup"}) {
            Path f = tempDir();
            Files.createDirectories(f.resolve("legacy"));
            Path imp = f.resolve(".backup-import");
            Files.createDirectories(imp.resolve("backup"));
            Map<String, Object> j = baseJournal(f, "applying");
            if (mutation.equals("version")) j.put("version", 2L);
            if (mutation.equals("target")) {
                j.put("targets", Collections.singletonList("../escape"));
                Map<String, Object> fb = new LinkedHashMap<>();
                fb.put("../escape", new LinkedHashMap<String, Object>());
                j.put("files_before", fb);
            }
            if (mutation.equals("missing-backup")) {
                Map<String, Object> fb = new LinkedHashMap<>();
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("existed", true);
                entry.put("backup_path", "backup/device_key.bin");
                fb.put("device_key.bin", entry);
                j.put("files_before", fb);
                j.put("targets", Collections.singletonList("device_key.bin"));
            }
            Files.write(imp.resolve("journal.json"), MiniJson.stringify(j).getBytes(StandardCharsets.UTF_8));
            BackupTransaction.RecoveryResult bad = BackupTransaction.recoverIfNeeded(f, new FakePrefs(), new RealLabels(), noHooks());
            check("blocked".equals(bad.state) && "corrupt_journal".equals(bad.errorCode), mutation + " 应 corrupt_journal");
            check(Files.exists(imp.resolve("journal.json")), mutation + " 保留 journal");
        }

        // 回滚失败：合法 journal 但目标父路径被普通文件占用无法恢复 -> blocked/rollback_failed
        Path files3 = tempDir();
        write(files3.resolve("proxy-engine"), "not-a-directory");
        Path import3 = files3.resolve(".backup-import");
        Files.createDirectories(import3.resolve("backup"));
        Map<String, Object> j3 = baseJournal(files3, "applying");
        j3.put("targets", Collections.singletonList("proxy-engine/config.json"));
        Map<String, Object> fb3 = new LinkedHashMap<>();
        Map<String, Object> e3 = new LinkedHashMap<>();
        e3.put("existed", true);
        e3.put("backup_path", "backup/proxy-engine/config.json");
        fb3.put("proxy-engine/config.json", e3);
        j3.put("files_before", fb3);
        Files.createDirectories(import3.resolve("backup/proxy-engine"));
        Files.write(import3.resolve("backup/proxy-engine/config.json"), bytes("old-config"));
        Files.write(import3.resolve("journal.json"), MiniJson.stringify(j3).getBytes(StandardCharsets.UTF_8));
        BackupTransaction.RecoveryResult failed = BackupTransaction.recoverIfNeeded(files3, new FakePrefs(), new RealLabels(), noHooks());
        check("blocked".equals(failed.state) && "rollback_failed".equals(failed.errorCode), "回滚失败阻塞：" + failed.state + "/" + failed.errorCode);
        check(failed.message.equals(BackupTransaction.ROLLBACK_FAILED_MESSAGE), "rollback_failed 固定文案");
        check(Files.exists(import3.resolve("journal.json")), "回滚失败保留 journal");
    }

    private static void staleFilesAndPathSafety() throws Exception {
        Path files = tempDir();
        Path data = files;
        // 非法 target 名称/越界
        for (String bad : new String[] {"../escape.bin", "/etc/passwd", "unknown.bin", "proxy-engine/../device_key.bin"}) {
            Map<String, byte[]> nf = new HashMap<>();
            nf.put(bad, bytes("x"));
            boolean threw = false;
            try {
                BackupTransaction.apply(files, data, NetworkProfiles.LEGACY, nf,
                    new HashSet<>(BackupTransaction.ALLOWED_TARGETS), "n", "d",
                    new HashMap<String, String>(), "{}", "balanced", null, false,
                    new FakePrefs(), new RealLabels(), noHooks());
            } catch (BackupException e) {
                threw = true;
                check("invalid_payload".equals(e.code), "非法路径返回 invalid_payload");
            }
            check(threw, "拒绝非法 target：" + bad);
        }
        // 目标符号链接拒绝
        Files.createDirectories(data);
        Path outside = tempDir().resolve("outside.bin");
        write(outside, "outside");
        Files.createSymbolicLink(data.resolve("device_key.bin"), outside);
        boolean threw = false;
        try {
            BackupTransaction.apply(files, data, NetworkProfiles.LEGACY, newFilesFixture(null),
                new HashSet<>(BackupTransaction.ALLOWED_TARGETS), "n", "d",
                new HashMap<String, String>(), "{}", "balanced", null, false,
                new FakePrefs(), new RealLabels(), noHooks());
        } catch (BackupException e) {
            threw = true;
            check("invalid_payload".equals(e.code), "符号链接目标 invalid_payload");
        }
        check(threw, "拒绝符号链接目标");
        check(text(outside).equals("outside"), "符号链接目标未被改写");
    }
}
