package link.bewith.nexus;

import android.content.ContentResolver;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.net.Uri;
import android.os.Build;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;

/** 身份与配置加密导出/导入编排（R286，Android 层）。 */
final class BackupManager {
    static final String PASSWORD_POLICY_MESSAGE = "备份口令需要 12 到 1024 个 UTF-8 字节。";
    static final String BAD_PASSWORD_MESSAGE = "备份口令错误，或文件已被篡改。";
    static final String CORRUPT_MESSAGE = "备份文件损坏或不完整。";
    static final String BACKUP_CHANGED_MESSAGE = "备份文件已变化，请重新检查。";
    static final String TARGET_CHANGED_MESSAGE = "当前网络已切换，请重新检查备份后再导入。";
    static final String UNSUPPORTED_VERSION_MESSAGE = "备份文件版本较新，当前应用无法恢复：请先升级 Nexus。";
    static final String TOO_LARGE_MESSAGE = "备份文件超过大小上限（16 MiB）。";
    static final String INVALID_PAYLOAD_MESSAGE = "备份内容不完整或不合法，未导入任何更改。";
    static final String VPN_RUNNING_MESSAGE = "请先断开 VPN，等它完全停止后再备份或恢复。";
    static final String PENDING_ENROLLMENT_MESSAGE = "有进行中的入网申请，请先完成或放弃后再备份或恢复。";
    static final String NOT_INITIALIZED_MESSAGE = "当前还没有设备身份；请先启动一次 Nexus 再导出。";
    static final String CONFIRM_JOINED_MESSAGE = "覆盖当前已入网身份需要两次确认。";
    static final String CONFIRM_UNJOINED_MESSAGE = "导入备份需要确认一次。";
    static final String WARNING_TEXT =
        "备份文件可恢复本机设备身份、网络根材料、代理订阅等秘密，等同于身份私钥；只应保存在可信离线位置，不要发给不可信的人。";
    static final String EXCLUDED_TEXT =
        "不包含 Vault、工作区、诊断日志、Android Keystore 签名审批硬件密钥和推送登记；VPN_ENABLED 不会恢复，导入后不会自动启动 VPN。";

    private BackupManager() {}

    private static BackupException error(String code, String message) {
        return new BackupException(code, message);
    }

    private static BackupException mapNative(BackupException e) {
        return e;
    }

    static byte[] encodePassword(char[] password) throws BackupException {
        if (password == null) throw error("password_policy", PASSWORD_POLICY_MESSAGE);
        try {
            ByteBuffer buffer = StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(password));
            byte[] bytes = new byte[buffer.remaining()];
            buffer.get(bytes);
            if (bytes.length < 12 || bytes.length > 1024) {
                Arrays.fill(bytes, (byte) 0);
                throw error("password_policy", PASSWORD_POLICY_MESSAGE);
            }
            return bytes;
        } catch (CharacterCodingException e) {
            throw error("password_policy", PASSWORD_POLICY_MESSAGE);
        }
    }

    static BackupTransaction.RecoveryResult ensureRecovery(Context context) throws BackupException {
        BackupTransaction.RecoveryResult result = BackupAndroid.recover(context);
        if ("blocked".equals(result.state)) {
            if ("corrupt_journal".equals(result.errorCode)) {
                throw error("corrupt_journal", BackupTransaction.CORRUPT_JOURNAL_MESSAGE);
            }
            throw error("rollback_failed", BackupTransaction.ROLLBACK_FAILED_MESSAGE);
        }
        return result;
    }

    private static void waitVpnStopped() throws BackupException {
        for (int i = 0; i < 100; i++) {
            if (NexusVpnService.getVpnState() == NexusVpnService.STATE_DISCONNECTED
                    && !NexusVpnService.isVpnRunning() && NexusVpnService.backupRuntimeStopped()) {
                return;
            }
            try { Thread.sleep(200); } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
        }
        throw error("vpn_running", VPN_RUNNING_MESSAGE);
    }

    private static void checkPending(Context context) throws BackupException {
        try {
            if (new NetworkProfiles(context.getFilesDir().toPath()).pendingEnrollment() != null) {
                throw error("pending_enrollment", PENDING_ENROLLMENT_MESSAGE);
            }
        } catch (IOException e) {
            throw error("io", "读取或写入备份失败：" + (e.getMessage() == null ? "读取入网状态失败" : e.getMessage()));
        }
    }

    private static NetworkProfiles.Selection currentSelection(Context context, File activeDataDir)
            throws BackupException {
        try {
            NetworkProfiles.Selection selection = new NetworkProfiles(context.getFilesDir().toPath()).activeSelection();
            String actual = selection.dataDir.toRealPath().toString();
            String expected = activeDataDir.toPath().toRealPath().toString();
            if (!actual.equals(expected)) {
                throw error("target_changed", TARGET_CHANGED_MESSAGE);
            }
            return selection;
        } catch (IOException e) {
            throw error("io", "读取或写入备份失败：无法确认当前网络");
        }
    }

    private static void checkPreconditions(Context context, File activeDataDir) throws BackupException {
        ensureRecovery(context);
        checkPending(context);
        waitVpnStopped();
        currentSelection(context, activeDataDir);
    }

    private static NetworkProfiles.Selection requireExportIdentity(Context context, File activeDataDir)
            throws BackupException {
        checkPreconditions(context, activeDataDir);
        NetworkProfiles.Selection selection = currentSelection(context, activeDataDir);
        File deviceKey = new File(selection.dataDir.toFile(), "device_key.bin");
        if (!deviceKey.isFile() || deviceKey.length() != 32) {
            throw error("not_initialized", NOT_INITIALIZED_MESSAGE);
        }
        return selection;
    }

    /** 在 SAF 文件选择器之前完成导出前置检查（R286 产品修复）。 */
    static void preflightExport(Context context, File activeDataDir) throws BackupException {
        requireExportIdentity(context, activeDataDir);
    }

    /** 导出失败时 best-effort 清理已创建目标，避免留下 0 字节 .nxbak。 */
    static void discardFailedExport(Context context, Uri destination) {
        if (context == null || destination == null) return;
        final ContentResolver resolver = context.getContentResolver();
        BackupRules.discardFailedExport(new BackupRules.ExportDestination() {
            @Override public boolean delete() {
                return resolver.delete(destination, null, null) > 0;
            }
            @Override public void truncate() throws IOException {
                try (OutputStream out = resolver.openOutputStream(destination, "wt")) {
                    if (out == null) throw new IOException("无法打开目标文件");
                }
            }
        });
    }

    private static Path workDir(Context context) throws BackupException {
        Path dir = context.getFilesDir().toPath().resolve(BackupTransaction.WORK_DIR);
        try {
            Files.createDirectories(dir);
            try { Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------")); }
            catch (UnsupportedOperationException | IOException ignored) { }
            return dir;
        } catch (IOException e) {
            throw error("io", "读取或写入备份失败：无法创建临时目录");
        }
    }

    static void cleanupWork(Context context) {
        Path dir = context.getFilesDir().toPath().resolve(BackupTransaction.WORK_DIR);
        try {
            if (Files.isDirectory(dir, LinkOption.NOFOLLOW_LINKS)) {
                List<Path> paths = new ArrayList<>();
                try (java.util.stream.Stream<Path> walk = Files.walk(dir)) {
                    java.util.Iterator<Path> it = walk.iterator();
                    while (it.hasNext()) paths.add(it.next());
                }
                Collections.sort(paths, Collections.<Path>reverseOrder());
                for (Path p : paths) {
                    try { Files.deleteIfExists(p); } catch (IOException ignored) { }
                }
            }
        } catch (IOException ignored) { }
    }

    private static byte[] readSource(Context context, Uri source, Path workFile) throws BackupException {
        byte[] chunk = new byte[64 * 1024];
        long total = 0;
        ContentResolver resolver = context.getContentResolver();
        try (InputStream in = resolver.openInputStream(source);
             OutputStream out = Files.newOutputStream(workFile, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            if (in == null) throw new IOException("无法打开备份文件");
            int n;
            while ((n = in.read(chunk)) >= 0) {
                total += n;
                if (total > BackupConstants.MAX_ENVELOPE_BYTES) {
                    throw error("too_large", TOO_LARGE_MESSAGE);
                }
                out.write(chunk, 0, n);
            }
        } catch (BackupException e) {
            try { Files.deleteIfExists(workFile); } catch (IOException ignored) { }
            throw e;
        } catch (IOException e) {
            try { Files.deleteIfExists(workFile); } catch (IOException ignored) { }
            throw error("io", "读取或写入备份失败：" + (e.getMessage() == null ? "读取备份失败" : e.getMessage()));
        }
        return chunk; // unused
    }

    private static byte[] copySourceToWork(Context context, Uri source, Path workFile) throws BackupException {
        readSource(context, source, workFile);
        try {
            return Files.readAllBytes(workFile);
        } catch (IOException e) {
            throw error("io", "读取或写入备份失败：读取临时备份失败");
        }
    }

    static String sha256Hex(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder b = new StringBuilder();
            for (byte x : digest) b.append(String.format("%02x", x & 0xff));
            return b.toString();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable");
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> parseObjectBytes(byte[] bytes) throws BackupException {
        try {
            return MiniJson.parseObject(new String(bytes, StandardCharsets.UTF_8));
        } catch (RuntimeException e) {
            throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
        }
    }

    private static Map<String, Object> getMap(Map<String, Object> obj, String key) throws BackupException {
        Object value = obj.get(key);
        if (!(value instanceof Map)) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
        return (Map<String, Object>) value;
    }

    private static String getString(Map<String, Object> obj, String key) throws BackupException {
        Object value = obj.get(key);
        if (!(value instanceof String)) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
        return (String) value;
    }

    private static long getLong(Map<String, Object> obj, String key) throws BackupException {
        Object value = obj.get(key);
        if (!(value instanceof Long)) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
        return (Long) value;
    }

    private static byte[] openPayload(Path workFile, byte[] passwordBytes) throws BackupException {
        byte[] payload = null;
        try {
            payload = NexusCore.nativeBackupOpen(workFile.toString(), passwordBytes);
            return payload;
        } catch (BackupException e) {
            throw mapNative(e);
        } finally {
            // 调用方需要在解析后清零；这里不返回失败明文（JNI 失败不返回数组）。
        }
    }

    static BackupInspection inspect(Context context, File activeDataDir, Uri source, char[] password)
            throws BackupException {
        byte[] passwordBytes = encodePassword(password);
        Path workFile = null;
        byte[] payload = null;
        try {
            checkPreconditions(context, activeDataDir);
            NetworkProfiles.Selection selection = currentSelection(context, activeDataDir);
            Path dir = workDir(context);
            workFile = dir.resolve("inspect-" + UUID.randomUUID() + ".work");
            byte[] sourceBytes = copySourceToWork(context, source, workFile);
            String sha = sha256Hex(sourceBytes);
            Arrays.fill(sourceBytes, (byte) 0);
            payload = NexusCore.nativeBackupOpen(workFile.toString(), passwordBytes);
            Map<String, Object> root = parseObjectBytes(payload);
            Map<String, Object> sourceMap = getMap(root, "source");
            Map<String, Object> identity = getMap(root, "identity");
            Map<String, Object> identityFiles = getMap(identity, "files");
            String networkName = getString(identity, "network_name");
            String deviceName = getString(identity, "device_name");
            long createdAt = getLong(root, "created_at_ms");
            boolean backupHasRootKey = identityFiles.containsKey("root_key.bin");
            boolean targetJoined = new File(selection.dataDir.toFile(), "roster.bin").isFile();
            boolean targetHasRootKey = new File(selection.dataDir.toFile(), "root_key.bin").isFile();
            if (!NetworkProfiles.LEGACY.equals(selection.profile.id)
                    && (networkName.isEmpty() || deviceName.isEmpty())) {
                throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
            }
            return new BackupInspection(sha, createdAt, networkName, deviceName, backupHasRootKey,
                selection.profile.id, selection.dataDir.toRealPath().toString(),
                targetJoined, targetHasRootKey);
        } catch (BackupException e) {
            throw e;
        } catch (IOException e) {
            throw error("io", "读取或写入备份失败：" + (e.getMessage() == null ? "检查备份失败" : e.getMessage()));
        } finally {
            if (payload != null) Arrays.fill(payload, (byte) 0);
            Arrays.fill(passwordBytes, (byte) 0);
            if (workFile != null) try { Files.deleteIfExists(workFile); } catch (IOException ignored) { }
            cleanupWork(context);
        }
    }

    private static String b64(byte[] bytes) {
        return android.util.Base64.encodeToString(bytes, android.util.Base64.NO_WRAP);
    }

    private static byte[] readOptionalPrivateFile(File file, long max) throws BackupException {
        try {
            if (!file.isFile()) return null;
            if (file.length() > max) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
            return Files.readAllBytes(file.toPath());
        } catch (IOException e) {
            throw error("io", "读取或写入备份失败：读取文件失败");
        }
    }

    static void exportTo(Context context, File activeDataDir, Uri destination, char[] password)
            throws BackupException {
        byte[] passwordBytes = encodePassword(password);
        Path cipherFile = null;
        byte[] payloadBytes = null;
        boolean completed = false;
        try {
            NetworkProfiles.Selection selection = requireExportIdentity(context, activeDataDir);
            File dataDir = selection.dataDir.toFile();
            File deviceKey = new File(dataDir, "device_key.bin");
            Map<String, Object> root = new LinkedHashMap<>();
            root.put("format", "nexus-backup-payload");
            root.put("version", 1L);
            root.put("created_at_ms", System.currentTimeMillis());
            String appVersion = "0.6.12";
            try {
                PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
                if (info.versionName != null && !info.versionName.isEmpty()) appVersion = info.versionName;
            } catch (android.content.pm.PackageManager.NameNotFoundException | RuntimeException ignored) { }
            Map<String, Object> sourceMap = new LinkedHashMap<>();
            sourceMap.put("platform", "android");
            sourceMap.put("app_version", appVersion);
            sourceMap.put("profile_id", selection.profile.id);
            root.put("source", sourceMap);

            Map<String, Object> identityFiles = new LinkedHashMap<>();
            identityFiles.put("device_key.bin", b64(Files.readAllBytes(deviceKey.toPath())));
            String[] optionalIdentity = {"root_pub.bin", "root_key.bin", "roster.bin", "root-rotations-v1.bin", "enrollment-v1.bin"};
            for (String name : optionalIdentity) {
                byte[] bytes = readOptionalPrivateFile(new File(dataDir, name), 1024 * 1024);
                if (bytes != null) identityFiles.put(name, b64(bytes));
            }
            Map<String, Object> identity = new LinkedHashMap<>();
            identity.put("network_name", selection.profile.networkName);
            identity.put("device_name", selection.profile.deviceName);
            identity.put("files", identityFiles);
            root.put("identity", identity);

            Map<String, Object> connectionFiles = new LinkedHashMap<>();
            String[] optionalConnection = {"connectivity-v1.bin", "transit-local-v1.bin"};
            for (String name : optionalConnection) {
                byte[] bytes = readOptionalPrivateFile(new File(dataDir, name), 1024 * 1024);
                if (bytes != null) connectionFiles.put(name, b64(bytes));
            }
            android.content.SharedPreferences cp = context.getSharedPreferences(ConnectionSettings.PREFS, Context.MODE_PRIVATE);
            android.content.SharedPreferences lp = context.getSharedPreferences(RelayPickerActivity.PREFS, Context.MODE_PRIVATE);
            ConnectionStore.LoadResult loaded = ConnectionStore.load(cp, context.getFilesDir(), dataDir);
            ConnectionSettings settings = loaded.corrupted ? ConnectionSettings.publicFallbackOnly() : loaded.settings;
            Map<String, Object> connection = new LinkedHashMap<>();
            connection.put("files", connectionFiles);
            connection.put("settings", MiniJson.parseObject(settings.toJson()));
            root.put("connection", connection);

            Map<String, Object> proxyFiles = new LinkedHashMap<>();
            File engineDir = new File(dataDir, "proxy-engine");
            byte[] configBytes = readOptionalPrivateFile(new File(engineDir, "config.json"), 256 * 1024);
            byte[] subBytes = readOptionalPrivateFile(new File(engineDir, "subscription.raw.yaml"), 8 * 1024 * 1024);
            if (subBytes != null && configBytes == null) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
            if (configBytes != null) proxyFiles.put("config.json", b64(configBytes));
            if (subBytes != null) proxyFiles.put("subscription.raw.yaml", b64(subBytes));
            Map<String, Object> proxyEngine = new LinkedHashMap<>();
            proxyEngine.put("files", proxyFiles);
            root.put("proxy_engine", proxyEngine);

            BackupPrefs prefs = BackupAndroid.prefs(context, dataDir);
            Map<String, Object> vpnPrefs = new LinkedHashMap<>();
            for (Map.Entry<String, String> entry : prefs.snapshotManaged().entrySet()) {
                vpnPrefs.put(entry.getKey(), entry.getValue());
            }
            List<Object> bypass = new ArrayList<>();
            String bypassText = readOptionalText(dataDir.toPath().resolve("app_bypass.txt"));
            if (bypassText != null) {
                for (String line : bypassText.split("\n")) {
                    String trimmed = line.trim();
                    if (!trimmed.isEmpty()) bypass.add(trimmed);
                }
            }
            String power = prefs.powerMode();
            if (power == null || !(power.equals("balanced") || power.equals("powersave") || power.equals("realtime"))) {
                power = "balanced";
            }
            Map<String, Object> appSettings = new LinkedHashMap<>();
            appSettings.put("vpn_prefs", vpnPrefs);
            appSettings.put("power_mode", power);
            appSettings.put("bypass_packages", bypass);
            appSettings.put("policy_notice_enabled", !prefs.policyNoticeOff());
            root.put("app_settings", appSettings);

            payloadBytes = MiniJson.stringify(root).getBytes(StandardCharsets.UTF_8);
            if (payloadBytes.length > BackupConstants.MAX_PLAINTEXT_BYTES) {
                throw error("too_large", TOO_LARGE_MESSAGE);
            }
            Path dir = workDir(context);
            cipherFile = dir.resolve("seal-" + UUID.randomUUID() + ".nxbak");
            try {
                NexusCore.nativeBackupSeal(cipherFile.toString(), passwordBytes, payloadBytes);
            } catch (BackupException e) {
                throw mapNative(e);
            }
            ContentResolver resolver = context.getContentResolver();
            try (InputStream in = Files.newInputStream(cipherFile);
                 OutputStream out = resolver.openOutputStream(destination, "w")) {
                if (out == null) throw new IOException("无法打开目标文件");
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = in.read(buf)) >= 0) out.write(buf, 0, n);
                out.flush();
            } catch (IOException e) {
                throw error("io", "读取或写入备份失败：" + (e.getMessage() == null ? "写入备份失败" : e.getMessage()));
            }
            completed = true;
        } catch (BackupException e) {
            throw e;
        } catch (IOException e) {
            throw error("io", "读取或写入备份失败：读取文件失败");
        } catch (RuntimeException e) {
            throw error("io", "读取或写入备份失败：写入备份失败");
        } finally {
            if (!completed) discardFailedExport(context, destination);
            if (payloadBytes != null) Arrays.fill(payloadBytes, (byte) 0);
            Arrays.fill(passwordBytes, (byte) 0);
            if (cipherFile != null) try { Files.deleteIfExists(cipherFile); } catch (IOException ignored) { }
            cleanupWork(context);
        }
    }

    @SuppressWarnings("unchecked")
    static void applyImport(Context context, File activeDataDir, Uri source, char[] password,
                            BackupInspection inspection, int overwriteConfirmations) throws BackupException {
        if (inspection == null) throw error("confirm_required", CONFIRM_UNJOINED_MESSAGE);
        byte[] passwordBytes = encodePassword(password);
        Path workFile = null;
        byte[] payload = null;
        try {
            checkPreconditions(context, activeDataDir);
            NetworkProfiles.Selection selection = currentSelection(context, activeDataDir);
            if (!BackupRules.targetMatches(inspection.targetProfileId, inspection.targetDataDirPath,
                    selection.profile.id, selection.dataDir.toRealPath().toString())) {
                throw error("target_changed", TARGET_CHANGED_MESSAGE);
            }
            Path dir = workDir(context);
            workFile = dir.resolve("apply-" + UUID.randomUUID() + ".work");
            byte[] sourceBytes = copySourceToWork(context, source, workFile);
            String sha = sha256Hex(sourceBytes);
            Arrays.fill(sourceBytes, (byte) 0);
            BackupRules.requireSameSource(inspection.fileSha256, sha);
            payload = NexusCore.nativeBackupOpen(workFile.toString(), passwordBytes);
            Map<String, Object> root = parseObjectBytes(payload);
            Map<String, Object> identity = getMap(root, "identity");
            Map<String, Object> identityFiles = getMap(identity, "files");
            String networkName = getString(identity, "network_name");
            String deviceName = getString(identity, "device_name");
            File dataDir = selection.dataDir.toFile();
            boolean targetJoined = new File(dataDir, "roster.bin").isFile();
            BackupRules.requireConfirmations(inspection.targetJoined || targetJoined, overwriteConfirmations);
            if (!NetworkProfiles.LEGACY.equals(selection.profile.id)
                    && (networkName.isEmpty() || deviceName.isEmpty())) {
                throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
            }
            Map<String, byte[]> newFiles = new HashMap<>();
            for (Map.Entry<String, Object> e : identityFiles.entrySet()) {
                if (!(e.getValue() instanceof String)) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
                newFiles.put(e.getKey(), android.util.Base64.decode((String) e.getValue(), android.util.Base64.DEFAULT));
            }
            Map<String, Object> connection = getMap(root, "connection");
            Map<String, Object> connectionFiles = getMap(connection, "files");
            for (Map.Entry<String, Object> e : connectionFiles.entrySet()) {
                if (!(e.getValue() instanceof String)) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
                newFiles.put(e.getKey(), android.util.Base64.decode((String) e.getValue(), android.util.Base64.DEFAULT));
            }
            Map<String, Object> proxyEngine = getMap(root, "proxy_engine");
            Map<String, Object> proxyFiles = getMap(proxyEngine, "files");
            for (Map.Entry<String, Object> e : proxyFiles.entrySet()) {
                if (!(e.getValue() instanceof String)) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
                byte[] bytes = android.util.Base64.decode((String) e.getValue(), android.util.Base64.DEFAULT);
                if ("config.json".equals(e.getKey())) {
                    // S21：丢弃备份里的 binary_path，只允许应用私有 bundled 默认路径。
                    Map<String, Object> config = MiniJson.parseObject(new String(bytes, StandardCharsets.UTF_8));
                    config.remove("binary_path");
                    bytes = MiniJson.stringify(config).getBytes(StandardCharsets.UTF_8);
                }
                newFiles.put("proxy-engine/" + e.getKey(), bytes);
            }
            Map<String, Object> app = getMap(root, "app_settings");
            Map<String, Object> vpnPrefsRaw = getMap(app, "vpn_prefs");
            Map<String, String> vpnManaged = new TreeMap<>();
            for (Map.Entry<String, Object> e : vpnPrefsRaw.entrySet()) {
                if (!(e.getValue() instanceof String)) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
                vpnManaged.put(e.getKey(), (String) e.getValue());
            }
            String power = getString(app, "power_mode");
            List<Object> bypassList = (List<Object>) app.get("bypass_packages");
            StringBuilder bypass = new StringBuilder();
            if (bypassList != null) {
                for (Object item : bypassList) {
                    if (!(item instanceof String)) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
                    if (bypass.length() > 0) bypass.append('\n');
                    bypass.append((String) item);
                }
            }
            Object policyEnabled = app.get("policy_notice_enabled");
            if (!(policyEnabled instanceof Boolean)) throw error("invalid_payload", INVALID_PAYLOAD_MESSAGE);
            String connectionJson = MiniJson.stringify(getMap(connection, "settings"));
            BackupPrefs prefs = BackupAndroid.prefs(context, dataDir);
            BackupLabels labels = BackupAndroid.labels(context);
            BackupTransaction.apply(
                context.getFilesDir().toPath(), selection.dataDir, selection.profile.id,
                newFiles, new HashSet<>(BackupTransaction.ALLOWED_TARGETS),
                networkName, deviceName, vpnManaged, connectionJson,
                power, bypass.length() == 0 ? null : bypass.toString(),
                !((Boolean) policyEnabled), prefs, labels, BackupAndroid.noHooks());
        } catch (BackupException e) {
            throw e;
        } catch (IOException e) {
            throw error("io", "读取或写入备份失败：无法读取当前网络");
        } finally {
            if (payload != null) Arrays.fill(payload, (byte) 0);
            Arrays.fill(passwordBytes, (byte) 0);
            if (workFile != null) try { Files.deleteIfExists(workFile); } catch (IOException ignored) { }
            cleanupWork(context);
        }
    }

    static String readOptionalText(Path path) {
        try {
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return null;
            return new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return null;
        }
    }
}
