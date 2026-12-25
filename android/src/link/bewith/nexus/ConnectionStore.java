package link.bewith.nexus;

import android.content.SharedPreferences;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * 连接设置的持久化与首次迁移（R298）。显式注入 nexus_connection 与旧 nexus_relay 两份 prefs，
 * JDK 测试可传入 fake；写入必须 commit() 同步成功。
 */
final class ConnectionStore {
    private static final String[] CORE_FILES = {
        "connectivity-v1.bin", "roster.bin", "enrollment-v1.bin", "device_key.bin"
    };

    private ConnectionStore() {}

    static final class LoadResult {
        final ConnectionSettings settings; // corrupted=true 时为 publicFallbackOnly()
        final boolean corrupted;
        final String reason;               // corrupted=false 时为空串；否则 "parse" | "version" | "field"
        final String errorMessage;         // corrupted=false 时为空串

        LoadResult(ConnectionSettings settings, boolean corrupted, String reason, String errorMessage) {
            this.settings = settings;
            this.corrupted = corrupted;
            this.reason = reason;
            this.errorMessage = errorMessage;
        }
    }

    // 首次/升级调用：按 §4.2.3 迁移或注入默认，并保证 seeded 一次写入。
    static ConnectionSettings ensureInitialized(
        SharedPreferences connectionPrefs,
        SharedPreferences legacyRelayPrefs,
        File filesDir,
        File dataDir) throws IOException {
        if (connectionPrefs.contains(ConnectionSettings.KEY_JSON)) {
            try {
                return ConnectionSettings.fromJson(connectionPrefs.getString(ConnectionSettings.KEY_JSON, ""));
            } catch (ConnectionSettings.ParseException | ClassCastException e) {
                // 损坏（含类型不是 String）不注入默认、不覆写原值；调用方用 load 获取 corrupted 分类。
                return ConnectionSettings.publicFallbackOnly();
            }
        }
        boolean hasLegacy = legacyRelayPrefs != null
            && (legacyRelayPrefs.contains("selected")
                || legacyRelayPrefs.contains("custom"));
        ConnectionSettings settings;
        if (hasLegacy) {
            settings = migrateLegacy(legacyRelayPrefs);
        } else if (legacyOrExisting(filesDir, dataDir)) {
            settings = ConnectionSettings.of(true, new ArrayList<String>(), true, new ArrayList<String>());
        } else {
            settings = ConnectionSettings.defaults();
        }
        save(connectionPrefs, settings);
        return settings;
    }

    static LoadResult load(SharedPreferences connectionPrefs, File filesDir, File dataDir) {
        if (!connectionPrefs.contains(ConnectionSettings.KEY_JSON)) {
            return new LoadResult(ConnectionSettings.publicFallbackOnly(), true, "parse", "缺少连接设置");
        }
        try {
            ConnectionSettings parsed = ConnectionSettings.fromJson(
                connectionPrefs.getString(ConnectionSettings.KEY_JSON, ""));
            return new LoadResult(parsed, false, "", "");
        } catch (ClassCastException e) {
            return new LoadResult(ConnectionSettings.publicFallbackOnly(), true, "parse",
                "连接设置不是字符串");
        } catch (ConnectionSettings.ParseException e) {
            return new LoadResult(ConnectionSettings.publicFallbackOnly(), true, e.reason, e.getMessage());
        }
    }

    static void save(SharedPreferences connectionPrefs, ConnectionSettings value) throws IOException {
        if (connectionPrefs == null || value == null) throw new IOException("连接设置为空");
        boolean existed = connectionPrefs.contains(ConnectionSettings.KEY_JSON);
        Object previous = existed ? connectionPrefs.getAll().get(ConnectionSettings.KEY_JSON) : null;
        boolean ok;
        try {
            ok = connectionPrefs.edit().putString(ConnectionSettings.KEY_JSON, value.toJson()).commit();
        } catch (RuntimeException e) {
            restorePrevious(connectionPrefs, existed, previous);
            throw new IOException("保存连接设置失败", e);
        }
        if (!ok) {
            restorePrevious(connectionPrefs, existed, previous);
            throw new IOException("保存连接设置失败");
        }
    }

    /** commit() 失败时把内存中的 SharedPreferences 恢复为原值（Android 失败仍会先改内存 map）。 */
    private static void restorePrevious(SharedPreferences connectionPrefs, boolean existed, Object previous) {
        if (connectionPrefs == null) return;
        try {
            SharedPreferences.Editor editor = connectionPrefs.edit();
            if (!existed || previous == null) {
                editor.remove(ConnectionSettings.KEY_JSON);
            } else if (previous instanceof String) {
                editor.putString(ConnectionSettings.KEY_JSON, (String) previous);
            } else if (previous instanceof Boolean) {
                editor.putBoolean(ConnectionSettings.KEY_JSON, (Boolean) previous);
            } else if (previous instanceof Integer) {
                editor.putInt(ConnectionSettings.KEY_JSON, (Integer) previous);
            } else if (previous instanceof Long) {
                editor.putLong(ConnectionSettings.KEY_JSON, (Long) previous);
            } else if (previous instanceof Float) {
                editor.putFloat(ConnectionSettings.KEY_JSON, (Float) previous);
            } else if (previous instanceof Set) {
                @SuppressWarnings("unchecked")
                Set<String> values = (Set<String>) previous;
                editor.putStringSet(ConnectionSettings.KEY_JSON, values);
            } else {
                editor.remove(ConnectionSettings.KEY_JSON);
            }
            editor.commit();
        } catch (RuntimeException ignored) {
            // 磁盘写入失败时无法修复磁盘；尽力恢复内存原值。
        }
    }

    private static ConnectionSettings migrateLegacy(SharedPreferences legacy) {
        List<String> old = RelayChoice.decodeList(legacy.getString("custom", ""));
        String selected = legacy.getString("selected", RelayChoice.DEFAULT);
        String effective = RelayChoice.effective(selected, old);
        List<String> normalizedOld = new ArrayList<>();
        for (String relay : old) {
            try {
                String norm = ConnectionSettings.normalizeRelayCandidate(relay);
                if (!normalizedOld.contains(norm) && normalizedOld.size() < ConnectionSettings.MAX_CANDIDATES) {
                    normalizedOld.add(norm);
                }
            } catch (IllegalArgumentException ignored) {
                // 旧坏行沿用 RelayChoice.decodeList 的跳过行为。
            }
        }
        boolean relayFallback = RelayChoice.DEFAULT.equals(effective);
        List<String> relays = new ArrayList<>();
        if (!relayFallback) {
            try {
                String norm = ConnectionSettings.normalizeRelayCandidate(effective);
                relays.add(norm);
            } catch (IllegalArgumentException ignored) {
                relayFallback = true;
            }
        }
        for (String relay : normalizedOld) {
            if (!relays.contains(relay) && relays.size() < ConnectionSettings.MAX_CANDIDATES) {
                relays.add(relay);
            }
        }
        // 旧版没有碰头配置：保留旧默认 dns.iroh.link 行为（公共碰头后备）。
        return ConnectionSettings.of(relayFallback, relays, true, new ArrayList<String>());
    }

    static boolean legacyOrExisting(File filesDir, File dataDir) {
        if (anyCoreFileExists(dataDir)) return true;
        if (filesDir == null) return false;
        Path root = filesDir.toPath();
        if (Files.isRegularFile(root.resolve("network-profiles.properties"), LinkOption.NOFOLLOW_LINKS)) {
            return true;
        }
        Path parent = root.resolve("network-profiles");
        if (Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS)) {
            File[] children = parent.toFile().listFiles();
            if (children != null) {
                for (File child : children) {
                    if (Files.isDirectory(child.toPath(), LinkOption.NOFOLLOW_LINKS)) return true;
                }
            }
        }
        return false;
    }

    static boolean anyCoreFileExists(File dataDir) {
        if (dataDir == null) return false;
        for (String name : CORE_FILES) {
            if (new File(dataDir, name).exists()) return true;
        }
        return false;
    }
}
