package link.bewith.nexus;

import android.content.Context;
import android.content.SharedPreferences;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

/** Android 侧备份适配器：真实 SharedPreferences/files 与 NetworkProfiles。 */
final class BackupAndroid {
    private BackupAndroid() {}

    static BackupPrefs prefs(Context context, File dataDir) {
        return new BackupPrefs() {
            private final SharedPreferences vpn = NexusVpnService.settings(context);
            private final SharedPreferences connection =
                context.getSharedPreferences(ConnectionSettings.PREFS, Context.MODE_PRIVATE);

            private boolean managedKey(String key) {
                return key.startsWith(NexusVpnService.APP_ROUTE_PREFIX)
                    || "app_route_peer_names".equals(key)
                    || "socks5_upstreams".equals(key);
            }

            @Override public Map<String, String> snapshotManaged() {
                Map<String, String> out = new TreeMap<>();
                for (Map.Entry<String, ?> entry : vpn.getAll().entrySet()) {
                    if (managedKey(entry.getKey()) && entry.getValue() != null) {
                        out.put(entry.getKey(), String.valueOf(entry.getValue()));
                    }
                }
                return out;
            }

            @Override public void restoreManaged(Map<String, String> values) throws IOException {
                SharedPreferences.Editor editor = vpn.edit();
                for (String key : vpn.getAll().keySet()) {
                    if (managedKey(key)) editor.remove(key);
                }
                if (values != null) {
                    for (Map.Entry<String, String> entry : values.entrySet()) {
                        editor.putString(entry.getKey(), entry.getValue());
                    }
                }
                if (!editor.commit()) throw new IOException("恢复设置失败");
            }

            @Override public String connectionJson() {
                return connection.contains(ConnectionSettings.KEY_JSON)
                    ? connection.getString(ConnectionSettings.KEY_JSON, null) : null;
            }

            @Override public void setConnectionJson(String json) throws IOException {
                SharedPreferences.Editor editor = connection.edit();
                if (json == null) editor.remove(ConnectionSettings.KEY_JSON);
                else editor.putString(ConnectionSettings.KEY_JSON, json);
                if (!editor.commit()) throw new IOException("恢复连接设置失败");
            }

            @Override public String powerMode() {
                return BackupManager.readOptionalText(dataDir.toPath().resolve(NexusVpnService.POWER_MODE_FILE));
            }

            @Override public void setPowerMode(String value) throws IOException {
                Path file = dataDir.toPath().resolve(NexusVpnService.POWER_MODE_FILE);
                if (value == null) Files.deleteIfExists(file);
                else BackupTransaction.atomicWritePrivate(file, value.getBytes(StandardCharsets.UTF_8));
            }

            @Override public boolean policyNoticeOff() {
                return Files.isRegularFile(dataDir.toPath().resolve("policy_notice_off"), LinkOption.NOFOLLOW_LINKS);
            }

            @Override public void setPolicyNoticeOff(boolean off) throws IOException {
                Path file = dataDir.toPath().resolve("policy_notice_off");
                if (off) BackupTransaction.atomicWritePrivate(file, "off".getBytes(StandardCharsets.UTF_8));
                else Files.deleteIfExists(file);
            }
        };
    }

    static BackupLabels labels(Context context) {
        return new BackupLabels() {
            @Override public void restoreActiveLabels(Path filesDir, String expectedProfileId,
                                                     String networkName, String deviceName) throws IOException {
                new NetworkProfiles(filesDir).restoreActiveLabels(filesDir, expectedProfileId, networkName, deviceName);
            }
        };
    }

    static BackupHooks noHooks() {
        return new BackupHooks() {
            @Override public void beforeStep(String step) { }
        };
    }

    static BackupTransaction.RecoveryResult recover(Context context) {
        Path filesDir = context.getFilesDir().toPath();
        Path fallback;
        try {
            fallback = new NetworkProfiles(filesDir).activeSelection().dataDir;
        } catch (IOException | RuntimeException e) {
            fallback = filesDir;
        }
        // prefs 必须绑定 journal 的 profile 目录，而非恢复时当前 active profile。
        Path dataDir = BackupTransaction.recoveryDataDir(filesDir, fallback);
        BackupLock.lockForBackup();
        try {
            return BackupTransaction.recoverIfNeeded(filesDir, prefs(context, dataDir.toFile()), labels(context), noHooks());
        } finally {
            BackupLock.unlockForBackup();
        }
    }
}
