package link.bewith.nexus;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Properties;
import java.util.UUID;

/** Private Android profile metadata. It does not move, read, or copy node identities. */
final class NetworkProfiles {
    static final String LEGACY = "legacy";
    static final String INDEX = "network-profiles.properties";
    private static final String VERSION = "1";
    private static final int MAX_PROFILES = 32;
    private final Path root;

    NetworkProfiles(Path appFilesDir) {
        root = appFilesDir.toAbsolutePath().normalize();
    }

    static final class Profile {
        final String id;
        final String networkName;
        final String deviceName;

        Profile(String id, String networkName, String deviceName) {
            this.id = id;
            this.networkName = networkName;
            this.deviceName = deviceName;
        }
    }

    static final class Snapshot {
        final String activeId;
        final List<Profile> profiles;

        Snapshot(String activeId, List<Profile> profiles) {
            this.activeId = activeId;
            this.profiles = Collections.unmodifiableList(new ArrayList<>(profiles));
        }

        Profile profile(String id) throws IOException {
            for (Profile profile : profiles) {
                if (profile.id.equals(id)) return profile;
            }
            throw new IOException("Unknown Nexus network profile");
        }
    }

    private static boolean safeId(String id) {
        return LEGACY.equals(id) || (id != null && id.matches("[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}"));
    }

    private static String label(String input) throws IOException {
        if (input == null) throw new IOException("Missing Nexus profile name");
        String value = input.trim();
        if (value.isEmpty() || value.length() > 64) {
            throw new IOException("Invalid Nexus profile name");
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) throw new IOException("Invalid Nexus profile name");
        }
        return value;
    }

    private Snapshot read() throws IOException {
        Path index = root.resolve(INDEX);
        if (Files.notExists(index)) {
            // Existing installs keep their original data directory and current identity.
            return new Snapshot(LEGACY, Collections.singletonList(new Profile(LEGACY, "", "")));
        }
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(index)) {
            props.load(in);
        } catch (IllegalArgumentException badProperties) {
            throw new IOException("Invalid Nexus profile index", badProperties);
        }
        if (!VERSION.equals(props.getProperty("version"))) throw new IOException("Unsupported Nexus profile index");
        String active = props.getProperty("active");
        String ids = props.getProperty("ids", "");
        String[] entries = ids.split(",", -1);
        List<Profile> profiles = new ArrayList<>();
        if (entries.length > MAX_PROFILES) throw new IOException("Too many Nexus network profiles");
        for (String id : entries) {
            boolean duplicate = false;
            for (Profile existing : profiles) {
                if (existing.id.equals(id)) { duplicate = true; break; }
            }
            if (!safeId(id) || duplicate) {
                throw new IOException("Invalid or duplicate Nexus profile ID");
            }
            String network = props.getProperty(id + ".network", "");
            String device = props.getProperty(id + ".device", "");
            if (!LEGACY.equals(id) || !network.isEmpty()) network = label(network);
            if (!LEGACY.equals(id) || !device.isEmpty()) device = label(device);
            profiles.add(new Profile(id, network, device));
        }
        Snapshot snapshot = new Snapshot(active, profiles);
        snapshot.profile(LEGACY);
        snapshot.profile(active);
        return snapshot;
    }

    Snapshot snapshot() throws IOException {
        synchronized (NetworkProfiles.class) {
            return read();
        }
    }

    Path dataDir(String id) throws IOException {
        synchronized (NetworkProfiles.class) {
            read().profile(id);
            return LEGACY.equals(id) ? root : root.resolve("network-profiles").resolve(id);
        }
    }

    Profile create(String networkName, String deviceName) throws IOException {
        synchronized (NetworkProfiles.class) {
            Snapshot old = read();
            if (old.profiles.size() >= MAX_PROFILES) throw new IOException("Too many Nexus network profiles");
            Profile profile = new Profile(UUID.randomUUID().toString(), label(networkName), label(deviceName));
            Path parent = root.resolve("network-profiles");
            Files.createDirectories(parent);
            Path sandbox = parent.resolve(profile.id);
            Files.createDirectory(sandbox);
            List<Profile> updated = new ArrayList<>(old.profiles);
            updated.add(profile);
            try {
                write(new Snapshot(old.activeId, updated));
            } catch (IOException error) {
                // No daemon can see this uncommitted profile, so its new directory is empty.
                try { Files.deleteIfExists(sandbox); } catch (IOException ignored) { }
                throw error;
            }
            return profile;
        }
    }

    /**
     * Commit selection only after the VPN controller stops the old runtime and
     * verifies the target runtime. The expected selection prevents stale commits.
     */
    void commitActive(String expectedId, String newId) throws IOException {
        synchronized (NetworkProfiles.class) {
            Snapshot old = read();
            old.profile(newId);
            if (!old.activeId.equals(expectedId)) throw new IOException("Nexus profile changed during switch");
            if (!old.activeId.equals(newId)) write(new Snapshot(newId, old.profiles));
        }
    }

    private void write(Snapshot snapshot) throws IOException {
        Properties props = new Properties();
        props.setProperty("version", VERSION);
        props.setProperty("active", snapshot.activeId);
        List<String> ids = new ArrayList<>();
        for (Profile p : snapshot.profiles) {
            ids.add(p.id);
            props.setProperty(p.id + ".network", p.networkName);
            props.setProperty(p.id + ".device", p.deviceName);
        }
        props.setProperty("ids", String.join(",", ids));
        Path tmp = Files.createTempFile(root, ".network-profiles-", ".tmp");
        try {
            try (OutputStream out = Files.newOutputStream(tmp)) { props.store(out, null); }
            try (FileChannel channel = FileChannel.open(tmp, StandardOpenOption.WRITE)) { channel.force(true); }
            Files.move(tmp, root.resolve(INDEX), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}
