package link.bewith.nexus;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;

/**
 * 导入事务（R286，纯 JDK）：journal + staging/backup + 原子替换 + 启动恢复。
 * 不引用 Android API；Android 适配器通过 BackupPrefs/BackupLabels/BackupHooks 注入。
 */
final class BackupTransaction {
    static final String IMPORT_DIR = ".backup-import";
    static final String WORK_DIR = ".backup-work";
    static final String INDEX = "network-profiles.properties";
    static final String CORRUPT_JOURNAL_MESSAGE =
        "导入恢复记录损坏，VPN 已保持停止；请保留应用数据并重新导入合法备份。";
    static final String ROLLBACK_FAILED_MESSAGE =
        "恢复失败且未能完整还原，VPN 已保持停止；请重启应用后重试，或重新导入合法备份。";
    static final List<String> ALLOWED_TARGETS = Collections.unmodifiableList(Arrays.asList(
        "connectivity-v1.bin",
        "device_key.bin",
        "enrollment-v1.bin",
        "proxy-engine/config.json",
        "proxy-engine/subscription.raw.yaml",
        "root-rotations-v1.bin",
        "root_key.bin",
        "root_pub.bin",
        "roster.bin",
        "transit-local-v1.bin"
    ));
    private static final Set<String> ALLOWED = new HashSet<>(ALLOWED_TARGETS);
    static final int MAX_JOURNAL_BYTES = 1024 * 1024;
    static final int MAX_INDEX_SNAPSHOT_BYTES = 256 * 1024;
    static final int MAX_PREFS_SNAPSHOT_KEYS = 4096;
    static final int MAX_PREFS_KEY_CHARS = 256;
    static final int MAX_PREFS_SNAPSHOT_CHARS = 256 * 1024;
    static final int MAX_CONNECTION_SNAPSHOT_CHARS = 256 * 1024;
    static final int MAX_BYPASS_SNAPSHOT_BYTES = 256 * 1024;
    static final int MAX_POWER_MODE_CHARS = 64;
    static final int MAX_LABEL_SNAPSHOT_CHARS = 1024;

    private BackupTransaction() {}

    static final class RecoveryResult {
        final String state;      // "clean" | "rolled_back" | "committed" | "blocked"
        final String errorCode;  // null 或 "rollback_failed" | "corrupt_journal"
        final String message;

        RecoveryResult(String state, String errorCode, String message) {
            this.state = state;
            this.errorCode = errorCode;
            this.message = message == null ? "" : message;
        }
    }

    private static BackupException error(String code, String message) {
        return new BackupException(code, message);
    }

    private static BackupException ioError(Exception e) {
        String reason = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        return error("io", "读取或写入备份失败：" + reason);
    }

    static RecoveryResult recoverIfNeeded(
            Path filesDir, BackupPrefs prefs, BackupLabels labels, BackupHooks hooks) {
        if (prefs == null || labels == null) {
            // 禁止只恢复文件/prefs 一半；缺适配器直接 fail-closed。
            return new RecoveryResult("blocked", "rollback_failed", ROLLBACK_FAILED_MESSAGE);
        }
        Path workDir = filesDir.resolve(WORK_DIR);
        cleanupWork(workDir);
        Path importDir = filesDir.resolve(IMPORT_DIR);
        Path journalPath = importDir.resolve("journal.json");
        if (Files.notExists(importDir, LinkOption.NOFOLLOW_LINKS)) {
            return new RecoveryResult("clean", null, "");
        }
        if (Files.notExists(journalPath, LinkOption.NOFOLLOW_LINKS)) {
            cleanupDir(importDir);
            return new RecoveryResult("clean", null, "");
        }
        Map<String, Object> journal;
        try {
            journal = readValidatedJournal(filesDir, journalPath, importDir);
        } catch (RuntimeException | IOException e) {
            cleanupWork(workDir);
            return new RecoveryResult("blocked", "corrupt_journal", CORRUPT_JOURNAL_MESSAGE);
        }
        Object stateObj = journal.get("state");
        if ("committed".equals(stateObj)) {
            cleanupDir(importDir);
            cleanupWork(workDir);
            return new RecoveryResult("committed", null, "");
        }
        // state == applying：按 journal 回滚到旧完整状态。
        try {
            rollback(filesDir, journal, prefs, importDir);
            cleanupDir(importDir);
            cleanupWork(workDir);
            return new RecoveryResult("rolled_back", null, "");
        } catch (Exception e) {
            cleanupWork(workDir);
            return new RecoveryResult("blocked", "rollback_failed", ROLLBACK_FAILED_MESSAGE);
        }
    }

    static void apply(
            Path filesDir, Path activeDataDir, String profileId,
            Map<String, byte[]> newFiles, Set<String> managedTargets,
            String networkName, String deviceName,
            Map<String, String> vpnManaged, String connectionJson,
            String powerMode, String appBypass, boolean policyNoticeOff,
            BackupPrefs prefs, BackupLabels labels, BackupHooks hooks) throws BackupException {
        if (prefs == null || labels == null) throw error("io", "读取或写入备份失败：缺少适配器");
        RecoveryResult recovered = recoverIfNeeded(filesDir, prefs, labels, hooks);
        if ("blocked".equals(recovered.state)) {
            throw error(recovered.errorCode == null ? "corrupt_journal" : recovered.errorCode,
                recovered.message == null || recovered.message.isEmpty()
                    ? ROLLBACK_FAILED_MESSAGE : recovered.message);
        }
        if (newFiles == null) newFiles = Collections.emptyMap();
        if (managedTargets == null) managedTargets = Collections.emptySet();
        for (String target : newFiles.keySet()) validateTargetName(target);
        for (String target : managedTargets) validateTargetName(target);
        Set<String> targets = new HashSet<>(ALLOWED_TARGETS);
        targets.addAll(newFiles.keySet());
        targets.addAll(managedTargets);
        List<String> targetList = new ArrayList<>(targets);
        Collections.sort(targetList);
        Path filesAbs = filesDir.toAbsolutePath().normalize();
        Path dataAbs = activeDataDir.toAbsolutePath().normalize();
        for (String target : targetList) {
            checkNoSymlink(dataAbs, target);
        }
        Path importDir = filesAbs.resolve(IMPORT_DIR);
        Path stagingDir = importDir.resolve("staging");
        Path backupDir = importDir.resolve("backup");
        Path journalPath = importDir.resolve("journal.json");
        if (Files.exists(journalPath, LinkOption.NOFOLLOW_LINKS)) {
            throw error("corrupt_journal", CORRUPT_JOURNAL_MESSAGE);
        }
        cleanupWork(filesAbs.resolve(WORK_DIR));
        cleanupDir(importDir);
        try {
            createPrivateDir(importDir);
            createPrivateDir(stagingDir);
            createPrivateDir(backupDir);
            if (hooks != null) hooks.beforeStep("staging");
            Map<String, Object> filesBefore = new LinkedHashMap<>();
            for (String target : targetList) {
                Path targetPath = dataAbs.resolve(target);
                boolean existed = Files.isRegularFile(targetPath, LinkOption.NOFOLLOW_LINKS);
                if (Files.isSymbolicLink(targetPath)) throw error("invalid_payload", "不支持符号链接目标");
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("existed", existed);
                entry.put("backup_path", "backup/" + target);
                filesBefore.put(target, entry);
                if (existed) {
                    atomicWritePrivate(backupDir.resolve(target), Files.readAllBytes(targetPath));
                }
                if (newFiles.containsKey(target)) {
                    atomicWritePrivate(stagingDir.resolve(target), newFiles.get(target));
                }
            }
            Path indexPath = filesAbs.resolve(INDEX);
            if (Files.isSymbolicLink(indexPath)) throw error("invalid_payload", "不支持符号链接索引");
            boolean indexExisted = Files.isRegularFile(indexPath, LinkOption.NOFOLLOW_LINKS);
            byte[] indexBefore = null;
            if (indexExisted) {
                if (Files.size(indexPath) > MAX_INDEX_SNAPSHOT_BYTES) throw snapshotTooLarge();
                indexBefore = Files.readAllBytes(indexPath);
                if (indexBefore.length > MAX_INDEX_SNAPSHOT_BYTES) throw snapshotTooLarge();
            }
            String activeBefore = indexExisted ? indexActive(indexBefore, profileId) : NetworkProfiles.LEGACY;
            Map<String, Object> labelsBefore = indexExisted
                ? indexLabels(indexBefore, profileId) : emptyLabels();
            validateLabelSnapshot(labelsBefore.get("network_name"));
            validateLabelSnapshot(labelsBefore.get("device_name"));
            Map<String, Object> prefsBefore = new LinkedHashMap<>();
            Map<String, String> oldManaged = new TreeMap<>(prefs.snapshotManaged());
            validateManagedSnapshot(oldManaged);
            prefsBefore.put("vpn_managed", new TreeMap<String, Object>(oldManaged));
            String oldConnectionJson = prefs.connectionJson();
            if (oldConnectionJson != null && oldConnectionJson.length() > MAX_CONNECTION_SNAPSHOT_CHARS) {
                throw snapshotTooLarge();
            }
            prefsBefore.put("nexus_connection", oldConnectionJson);
            String oldPowerMode = prefs.powerMode();
            if (oldPowerMode != null && oldPowerMode.length() > MAX_POWER_MODE_CHARS) throw snapshotTooLarge();
            prefsBefore.put("power_mode", oldPowerMode);
            String oldBypass = readOptionalTextLimited(dataAbs.resolve("app_bypass.txt"), MAX_BYPASS_SNAPSHOT_BYTES);
            prefsBefore.put("app_bypass", oldBypass);
            prefsBefore.put("policy_notice_off", prefs.policyNoticeOff());

            Map<String, Object> journal = new LinkedHashMap<>();
            journal.put("version", 1L);
            journal.put("state", "applying");
            journal.put("profile_id", profileId);
            journal.put("index_existed", indexExisted);
            journal.put("index_before", indexBefore == null ? null
                : Base64.getEncoder().encodeToString(indexBefore));
            journal.put("active_before", activeBefore);
            journal.put("targets", new ArrayList<Object>(targetList));
            journal.put("files_before", filesBefore);
            journal.put("labels_before", labelsBefore);
            journal.put("prefs_before", prefsBefore);
            byte[] journalBytes = encodeJournal(journal);
            Map<String, Object> committedJournal = new LinkedHashMap<>(journal);
            committedJournal.put("state", "committed");
            byte[] committedJournalBytes = encodeJournal(committedJournal);
            atomicWritePrivate(journalPath, journalBytes);

            if (hooks != null) hooks.beforeStep("files");
            for (String target : targetList) {
                Path targetPath = dataAbs.resolve(target);
                if (newFiles.containsKey(target)) {
                    atomicWritePrivate(targetPath, newFiles.get(target));
                } else {
                    Files.deleteIfExists(targetPath);
                }
            }
            if (hooks != null) hooks.beforeStep("labels");
            labels.restoreActiveLabels(filesAbs, profileId, networkName, deviceName);
            if (hooks != null) hooks.beforeStep("prefs");
            prefs.restoreManaged(vpnManaged == null ? Collections.<String, String>emptyMap() : vpnManaged);
            prefs.setConnectionJson(connectionJson);
            prefs.setPowerMode(powerMode);
            prefs.setPolicyNoticeOff(policyNoticeOff);
            Path bypassPath = dataAbs.resolve("app_bypass.txt");
            if (appBypass == null || appBypass.isEmpty()) Files.deleteIfExists(bypassPath);
            else atomicWritePrivate(bypassPath, appBypass.getBytes(StandardCharsets.UTF_8));
            if (hooks != null) hooks.beforeStep("proxy_cleanup");
            cleanupProxyRuntime(dataAbs);
            if (hooks != null) hooks.beforeStep("commit");
            atomicWritePrivate(journalPath, committedJournalBytes);
            cleanupDir(importDir);
        } catch (BackupException e) {
            rollbackAfterFailure(filesAbs, dataAbs, journalPath, importDir, prefs, e);
            throw e;
        } catch (Exception e) {
            BackupException mapped = ioError(e);
            rollbackAfterFailure(filesAbs, dataAbs, journalPath, importDir, prefs, mapped);
            throw mapped;
        }
    }

    private static void rollbackAfterFailure(
            Path filesDir, Path activeDataDir, Path journalPath, Path importDir,
            BackupPrefs prefs, BackupException original) throws BackupException {
        if (Files.notExists(journalPath, LinkOption.NOFOLLOW_LINKS)) {
            // Journal 尚未写（staging 阶段失败）：删除事务目录即可，目标未改。
            cleanupDir(importDir);
            throw original;
        }
        try {
            Map<String, Object> journal = readValidatedJournal(filesDir, journalPath, importDir);
            rollback(filesDir, journal, prefs, importDir);
            cleanupDir(importDir);
            throw original;
        } catch (BackupException alreadyRolledBack) {
            if (alreadyRolledBack == original) throw original;
            throw error("rollback_failed", ROLLBACK_FAILED_MESSAGE);
        } catch (Exception rollbackError) {
            throw error("rollback_failed", ROLLBACK_FAILED_MESSAGE);
        }
    }

    private static void rollback(
            Path filesDir, Map<String, Object> journal, BackupPrefs prefs, Path importDir) throws Exception {
        Path dataDir = journalDataDir(filesDir, journal);
        @SuppressWarnings("unchecked")
        Map<String, Object> filesBefore = (Map<String, Object>) journal.get("files_before");
        @SuppressWarnings("unchecked")
        List<Object> targets = (List<Object>) journal.get("targets");
        for (Object t : targets) {
            String target = (String) t;
            @SuppressWarnings("unchecked")
            Map<String, Object> entry = (Map<String, Object>) filesBefore.get(target);
            Path targetPath = dataDir.resolve(target);
            if (Boolean.TRUE.equals(entry.get("existed"))) {
                Path backup = importDir.resolve((String) entry.get("backup_path")).normalize();
                if (!backup.startsWith(importDir) || !Files.isRegularFile(backup, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("缺少回滚副本");
                }
                atomicWritePrivate(targetPath, Files.readAllBytes(backup));
            } else {
                Files.deleteIfExists(targetPath);
            }
        }
        boolean indexExisted = Boolean.TRUE.equals(journal.get("index_existed"));
        Path indexPath = filesDir.resolve(INDEX);
        if (indexExisted) {
            String encoded = (String) journal.get("index_before");
            if (encoded == null) throw new IOException("缺少索引快照");
            atomicWritePrivate(indexPath, Base64.getDecoder().decode(encoded));
        } else {
            Files.deleteIfExists(indexPath);
        }
        if (prefs != null) {
            @SuppressWarnings("unchecked")
            Map<String, Object> prefsBefore = (Map<String, Object>) journal.get("prefs_before");
            @SuppressWarnings("unchecked")
            Map<String, Object> oldManagedObj = (Map<String, Object>) prefsBefore.get("vpn_managed");
            Map<String, String> oldManaged = new TreeMap<>();
            for (Map.Entry<String, Object> e : oldManagedObj.entrySet()) {
                if (e.getValue() != null) oldManaged.put(e.getKey(), String.valueOf(e.getValue()));
            }
            prefs.restoreManaged(oldManaged);
            prefs.setConnectionJson((String) prefsBefore.get("nexus_connection"));
            prefs.setPowerMode((String) prefsBefore.get("power_mode"));
            prefs.setPolicyNoticeOff(Boolean.TRUE.equals(prefsBefore.get("policy_notice_off")));
            String oldBypass = (String) prefsBefore.get("app_bypass");
            Path bypass = dataDir.resolve("app_bypass.txt");
            if (oldBypass == null) Files.deleteIfExists(bypass);
            else atomicWritePrivate(bypass, oldBypass.getBytes(StandardCharsets.UTF_8));
        }
    }

    private static Path journalDataDir(Path filesDir, Map<String, Object> journal) {
        String profileId = (String) journal.get("profile_id");
        Path dir = profileDataDir(filesDir, profileId);
        if (dir == null) throw new IllegalArgumentException("invalid profile id");
        return dir;
    }

    /** journal 的 profile_id 对应数据目录（legacy 或小写 UUID），不信任路径穿越。 */
    static Path profileDataDir(Path filesDir, String profileId) {
        Path root = filesDir.toAbsolutePath().normalize();
        if (NetworkProfiles.LEGACY.equals(profileId)) return root;
        if (profileId == null || !profileId.matches("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}")) {
            return null;
        }
        Path parent = root.resolve("network-profiles").normalize();
        Path dir = parent.resolve(profileId).normalize();
        return dir.startsWith(parent) ? dir : null;
    }

    /**
     * 恢复 prefs 适配器必须绑定 journal 中的 profile 数据目录，而不是恢复时当前 active profile。
     * journal 缺失/损坏时返回 fallback（此时不会进入回滚路径）。
     */
    static Path recoveryDataDir(Path filesDir, Path fallback) {
        Path root = filesDir.toAbsolutePath().normalize();
        Path fallbackDir = fallback == null ? root : fallback.toAbsolutePath().normalize();
        Path journalPath = root.resolve(IMPORT_DIR).resolve("journal.json");
        try {
            if (!Files.isRegularFile(journalPath, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(journalPath) > MAX_JOURNAL_BYTES) {
                return fallbackDir;
            }
            Map<String, Object> journal = MiniJson.parseObject(
                new String(Files.readAllBytes(journalPath), StandardCharsets.UTF_8));
            Object profile = journal.get("profile_id");
            if (!(profile instanceof String)) return fallbackDir;
            Path dir = profileDataDir(root, (String) profile);
            return dir == null ? fallbackDir : dir;
        } catch (IOException | RuntimeException ignored) {
            return fallbackDir;
        }
    }

    private static Map<String, Object> readValidatedJournal(Path filesDir, Path journalPath, Path importDir)
            throws IOException {
        if (!Files.isRegularFile(journalPath, LinkOption.NOFOLLOW_LINKS) || Files.size(journalPath) > MAX_JOURNAL_BYTES) {
            throw new IOException("journal 不可读");
        }
        Map<String, Object> j;
        try {
            j = MiniJson.parseObject(new String(Files.readAllBytes(journalPath), StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            throw new IOException("journal JSON 损坏", e);
        }
        if (!(j.get("version") instanceof Long) || ((Long) j.get("version")) != 1L) throw new IOException("version");
        Object state = j.get("state");
        if (!"applying".equals(state) && !"committed".equals(state)) throw new IOException("state");
        String profileId = requireString(j.get("profile_id"));
        if (!NetworkProfiles.LEGACY.equals(profileId)
                && !profileId.matches("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}")) {
            throw new IOException("profile_id");
        }
        if (!(j.get("index_existed") instanceof Boolean)) throw new IOException("index_existed");
        Object indexBefore = j.get("index_before");
        if (indexBefore != null) {
            if (!(indexBefore instanceof String)) throw new IOException("index_before");
            byte[] decoded = Base64.getDecoder().decode((String) indexBefore);
            if (!Base64.getEncoder().encodeToString(decoded).equals(indexBefore)) throw new IOException("index_before base64");
        } else if (Boolean.TRUE.equals(j.get("index_existed"))) {
            throw new IOException("index_before missing");
        }
        requireString(j.get("active_before"));
        Object targetsObj = j.get("targets");
        if (!(targetsObj instanceof List)) throw new IOException("targets");
        @SuppressWarnings("unchecked")
        List<Object> targets = (List<Object>) targetsObj;
        if (targets.isEmpty() || targets.size() > ALLOWED_TARGETS.size()) throw new IOException("targets size");
        Set<String> seen = new HashSet<>();
        for (Object t : targets) {
            if (!(t instanceof String) || !ALLOWED.contains(t) || !seen.add((String) t)) throw new IOException("targets");
        }
        Object filesBeforeObj = j.get("files_before");
        if (!(filesBeforeObj instanceof Map)) throw new IOException("files_before");
        @SuppressWarnings("unchecked")
        Map<String, Object> filesBefore = (Map<String, Object>) filesBeforeObj;
        for (String target : seen) {
            Object entryObj = filesBefore.get(target);
            if (!(entryObj instanceof Map)) throw new IOException("files_before entry");
            @SuppressWarnings("unchecked")
            Map<String, Object> entry = (Map<String, Object>) entryObj;
            if (!(entry.get("existed") instanceof Boolean)) throw new IOException("existed");
            String backupPath = requireString(entry.get("backup_path"));
            if (!backupPath.equals("backup/" + target)) throw new IOException("backup_path");
            if ("applying".equals(state) && Boolean.TRUE.equals(entry.get("existed"))) {
                Path backup = importDir.resolve(backupPath).normalize();
                if (!backup.startsWith(importDir.resolve("backup").normalize())
                        || !Files.isRegularFile(backup, LinkOption.NOFOLLOW_LINKS)) {
                    throw new IOException("backup missing");
                }
            }
        }
        Object labelsObj = j.get("labels_before");
        if (!(labelsObj instanceof Map)) throw new IOException("labels_before");
        @SuppressWarnings("unchecked")
        Map<String, Object> labels = (Map<String, Object>) labelsObj;
        requireString(labels.get("network_name"));
        requireString(labels.get("device_name"));
        Object prefsObj = j.get("prefs_before");
        if (!(prefsObj instanceof Map)) throw new IOException("prefs_before");
        @SuppressWarnings("unchecked")
        Map<String, Object> prefs = (Map<String, Object>) prefsObj;
        if (!(prefs.get("vpn_managed") instanceof Map)) throw new IOException("vpn_managed");
        Object conn = prefs.get("nexus_connection");
        if (conn != null && !(conn instanceof String)) throw new IOException("nexus_connection");
        Object power = prefs.get("power_mode");
        if (power != null && !(power instanceof String)) throw new IOException("power_mode");
        Object bypass = prefs.get("app_bypass");
        if (bypass != null && !(bypass instanceof String)) throw new IOException("app_bypass");
        if (!(prefs.get("policy_notice_off") instanceof Boolean)) throw new IOException("policy_notice_off");
        return j;
    }

    private static String requireString(Object v) throws IOException {
        if (!(v instanceof String)) throw new IOException("string");
        return (String) v;
    }

    private static void validateTargetName(String target) throws BackupException {
        if (target == null || !ALLOWED.contains(target) || target.contains("..")
                || target.startsWith("/") || target.indexOf('\\') >= 0) {
            throw error("invalid_payload", "备份内容不完整或不合法，未导入任何更改。");
        }
    }

    private static void checkNoSymlink(Path dataDir, String target) throws BackupException {
        Path cur = dataDir;
        for (String part : target.split("/")) {
            cur = cur.resolve(part);
            if (Files.isSymbolicLink(cur)) {
                throw error("invalid_payload", "备份内容不完整或不合法，未导入任何更改。");
            }
        }
    }

    private static void cleanupProxyRuntime(Path dataDir) throws IOException {
        Path engine = dataDir.resolve("proxy-engine");
        for (String name : new String[] {"runtime.yaml", "runtime.json", "controller.secret", "hits.json"}) {
            Files.deleteIfExists(engine.resolve(name));
        }
    }

    private static void cleanupWork(Path workDir) {
        cleanupDir(workDir);
    }

    private static void cleanupDir(Path dir) {
        try { deleteRecursively(dir); } catch (IOException ignored) { }
    }

    private static void deleteRecursively(Path dir) throws IOException {
        if (Files.notExists(dir, LinkOption.NOFOLLOW_LINKS)) return;
        if (!Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
            Files.deleteIfExists(dir);
            return;
        }
        Files.walkFileTree(dir, new SimpleFileVisitor<Path>() {
            @Override public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Files.deleteIfExists(file);
                return FileVisitResult.CONTINUE;
            }
            @Override public FileVisitResult postVisitDirectory(Path d, IOException error) throws IOException {
                if (error != null) throw error;
                Files.deleteIfExists(d);
                return FileVisitResult.CONTINUE;
            }
        });
    }

    private static void createPrivateDir(Path dir) throws IOException {
        Files.createDirectories(dir);
        try { Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------")); }
        catch (UnsupportedOperationException | IOException ignored) { }
    }

    static void atomicWritePrivate(Path target, byte[] bytes) throws IOException {
        Path parent = target.toAbsolutePath().getParent();
        if (parent != null) createPrivateDir(parent);
        Path tmp = Files.createTempFile(parent, ".nexus-tmp-", ".part");
        try {
            try { Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------")); }
            catch (UnsupportedOperationException | IOException ignored) { }
            try (FileChannel channel = FileChannel.open(tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buffer = ByteBuffer.wrap(bytes);
                while (buffer.hasRemaining()) channel.write(buffer);
                channel.force(true);
            }
            try {
                Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
            fsyncDirectory(parent);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /** rename 后 fsync 父目录，保证断电后不会只看到半恢复的目录项。 */
    private static void fsyncDirectory(Path dir) throws IOException {
        if (dir == null) return;
        try (FileChannel channel = FileChannel.open(dir, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }

    private static String readOptionalText(Path path) {
        try {
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return null;
            return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }

    private static BackupException snapshotTooLarge() {
        return error("too_large", "备份文件超过大小上限（16 MiB）。");
    }

    private static byte[] encodeJournal(Map<String, Object> journal) throws BackupException {
        String text = MiniJson.stringify(journal);
        if (text.length() > MAX_JOURNAL_BYTES) throw snapshotTooLarge();
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_JOURNAL_BYTES) throw snapshotTooLarge();
        return bytes;
    }

    private static void validateManagedSnapshot(Map<String, String> managed) throws BackupException {
        if (managed.size() > MAX_PREFS_SNAPSHOT_KEYS) throw snapshotTooLarge();
        long total = 0;
        for (Map.Entry<String, String> entry : managed.entrySet()) {
            String key = entry.getKey();
            String value = entry.getValue();
            if (key == null || key.length() > MAX_PREFS_KEY_CHARS || value == null) throw snapshotTooLarge();
            total += (long) key.length() + (long) value.length();
            if (total > MAX_PREFS_SNAPSHOT_CHARS) throw snapshotTooLarge();
        }
    }

    private static void validateLabelSnapshot(Object value) throws BackupException {
        if (!(value instanceof String)) throw snapshotTooLarge();
        if (((String) value).length() > MAX_LABEL_SNAPSHOT_CHARS) throw snapshotTooLarge();
    }

    private static String readOptionalTextLimited(Path path, int maxBytes) throws IOException, BackupException {
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return null;
        if (Files.size(path) > maxBytes) throw snapshotTooLarge();
        byte[] bytes = Files.readAllBytes(path);
        if (bytes.length > maxBytes) throw snapshotTooLarge();
        return new String(bytes, StandardCharsets.UTF_8);
    }

    private static Map<String, Object> emptyLabels() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("network_name", "");
        m.put("device_name", "");
        return m;
    }

    private static Properties loadProps(byte[] bytes) throws IOException {
        Properties p = new Properties();
        try (InputStream in = new java.io.ByteArrayInputStream(bytes)) { p.load(in); }
        return p;
    }

    private static String indexActive(byte[] bytes, String fallback) {
        try {
            String active = loadProps(bytes).getProperty("active");
            return active == null || active.isEmpty() ? fallback : active;
        } catch (IOException | IllegalArgumentException e) {
            return fallback;
        }
    }

    private static Map<String, Object> indexLabels(byte[] bytes, String profileId) {
        Map<String, Object> out = new LinkedHashMap<>();
        try {
            Properties p = loadProps(bytes);
            out.put("network_name", p.getProperty(profileId + ".network", ""));
            out.put("device_name", p.getProperty(profileId + ".device", ""));
        } catch (IOException | IllegalArgumentException e) {
            return emptyLabels();
        }
        return out;
    }
}
