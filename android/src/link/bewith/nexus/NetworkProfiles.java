package link.bewith.nexus;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.FileVisitResult;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.LinkOption;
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
    private static final String PENDING = "network-profile-enrollment.properties";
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

    /** An enrollment workspace is neither saved nor selectable until R122 joins it. */
    static final class StagedEnrollment {
        final Profile profile;
        final Path dataDir;
        final String expectedNetworkId;

        StagedEnrollment(Profile profile, Path dataDir, String expectedNetworkId) {
            this.profile = profile;
            this.dataDir = dataDir;
            this.expectedNetworkId = expectedNetworkId;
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

    /** A single index read pins both the selected identity and its data directory. */
    static final class Selection {
        final Profile profile;
        final Path dataDir;

        Selection(Profile profile, Path dataDir) {
            this.profile = profile;
            this.dataDir = dataDir;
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
        if (Files.notExists(index, LinkOption.NOFOLLOW_LINKS)) {
            // Existing installs keep their original data directory and current identity.
            return new Snapshot(LEGACY, Collections.singletonList(new Profile(LEGACY, "", "")));
        }
        if (!Files.isRegularFile(index, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Invalid Nexus profile index");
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
            return checkedDataDir(read().profile(id));
        }
    }

    Selection activeSelection() throws IOException {
        synchronized (NetworkProfiles.class) {
            Snapshot current = read();
            Profile active = current.profile(current.activeId);
            return new Selection(active, checkedDataDir(active));
        }
    }

    /** Binds only the service's current selection; selection mutation uses the same monitor. */
    RegisteredWorkspaceLifecycle.Epoch bindRegisteredRuntime(Object service, Selection expected) throws IOException {
        synchronized (NetworkProfiles.class) {
            Selection current = activeSelection();
            if (expected == null || !current.profile.id.equals(expected.profile.id)
                    || !current.dataDir.equals(expected.dataDir)
                    || !current.profile.networkName.equals(expected.profile.networkName)
                    || !current.profile.deviceName.equals(expected.profile.deviceName)) {
                RegisteredWorkspaceOwner.PROCESS.runtimeDetached(service);
                return null;
            }
            return RegisteredWorkspaceOwner.PROCESS.runtimeAttached(service, root, current);
        }
    }

    private Path checkedDataDir(Profile profile) throws IOException {
        if (LEGACY.equals(profile.id)) return root;
        Path parent = root.resolve("network-profiles");
        Path directory = parent.resolve(profile.id);
        if (!Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS)
                || !Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
            // Starting native runtime here would otherwise create a fresh device identity.
            throw new IOException("Nexus profile data directory is missing or invalid");
        }
        return directory;
    }

    private Path profileParent() throws IOException {
        Path parent = root.resolve("network-profiles");
        if (Files.notExists(parent, LinkOption.NOFOLLOW_LINKS)) Files.createDirectory(parent);
        if (!Files.isDirectory(parent, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Nexus profile data directory is missing or invalid");
        }
        return parent;
    }

    Profile create(String networkName, String deviceName) throws IOException {
        synchronized (NetworkProfiles.class) {
            Snapshot old = read();
            if (old.profiles.size() >= MAX_PROFILES) throw new IOException("Too many Nexus network profiles");
            Profile profile = new Profile(UUID.randomUUID().toString(), label(networkName), label(deviceName));
            Path parent = profileParent();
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

    private static boolean validNetworkId(String id) {
        return id != null && id.matches("[a-f0-9]{64}");
    }

    private StagedEnrollment readStage(Snapshot snapshot) throws IOException {
        Path path = root.resolve(PENDING);
        if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) return null;
        if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) || Files.size(path) > 4096) {
            throw new IOException("Invalid pending Nexus enrollment");
        }
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(path)) {
            props.load(in);
        } catch (IllegalArgumentException badProperties) {
            throw new IOException("Invalid pending Nexus enrollment", badProperties);
        }
        String id = props.getProperty("id");
        String networkId = props.getProperty("network_id");
        if (!VERSION.equals(props.getProperty("version")) || !safeId(id)
                || LEGACY.equals(id) || !validNetworkId(networkId)) {
            throw new IOException("Invalid pending Nexus enrollment");
        }
        // A crash after committing the main index must not resurrect this stage.
        for (Profile saved : snapshot.profiles) {
            if (saved.id.equals(id)) return null;
        }
        Profile profile = new Profile(id, label(props.getProperty("network")), label(props.getProperty("device")));
        return new StagedEnrollment(profile, checkedDataDir(profile), networkId);
    }

    StagedEnrollment pendingEnrollment() throws IOException {
        synchronized (NetworkProfiles.class) {
            return readStage(read());
        }
    }

    StagedEnrollment stageEnrollment(String networkName, String deviceName, String expectedNetworkId) throws IOException {
        synchronized (NetworkProfiles.class) {
            if (!validNetworkId(expectedNetworkId)) throw new IOException("Invalid Nexus network identity");
            Snapshot old = read();
            if (old.profiles.size() >= MAX_PROFILES || readStage(old) != null) {
                throw new IOException("A new Nexus enrollment cannot be staged");
            }
            Profile profile = new Profile(UUID.randomUUID().toString(), label(networkName), label(deviceName));
            Path dir = Files.createDirectory(profileParent().resolve(profile.id));
            Properties props = new Properties();
            props.setProperty("version", VERSION);
            props.setProperty("id", profile.id);
            props.setProperty("network", profile.networkName);
            props.setProperty("device", profile.deviceName);
            props.setProperty("network_id", expectedNetworkId);
            try {
                writeProperties(props, PENDING);
            } catch (IOException error) {
                try { Files.deleteIfExists(dir); } catch (IOException ignored) { }
                throw error;
            }
            return new StagedEnrollment(profile, dir, expectedNetworkId);
        }
    }

    /** Drop only the exact unindexed local request. This cannot revoke a remote approval. */
    boolean discardEnrollment(String expectedId) throws IOException {
        synchronized (NetworkProfiles.class) {
            StagedEnrollment stage = readStage(read());
            if (stage == null || !stage.profile.id.equals(expectedId)) {
                throw new IOException("Pending Nexus enrollment changed");
            }
            Files.delete(root.resolve(PENDING));
            return deleteUnindexedDirectory(stage.dataDir);
        }
    }

    /** Forget a non-active, non-legacy local identity without modifying the remote roster. */
    boolean forgetMemberProfile(String expectedActive, String id) throws IOException {
        synchronized (NetworkProfiles.class) {
            Snapshot old = read();
            if (!old.activeId.equals(expectedActive) || id.equals(old.activeId) || LEGACY.equals(id)) {
                throw new IOException("Cannot forget the legacy, active, or changed Nexus profile");
            }
            if (!Files.notExists(root.resolve(PENDING), LinkOption.NOFOLLOW_LINKS)) {
                // Even a stale stage marker must not resurrect a profile on index removal.
                throw new IOException("Resolve pending Nexus enrollment first");
            }
            Profile profile = old.profile(id);
            Path directory = checkedDataDir(profile);
            // RealSystem writes root_key.bin. Never delete a root key or its potential atomic-write residue.
            if (!Files.notExists(directory.resolve("root_key.bin"), LinkOption.NOFOLLOW_LINKS)
                    || !Files.notExists(directory.resolve("root_key.tmp"), LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("This device may hold the network root key");
            }
            List<Profile> updated = new ArrayList<>(old.profiles);
            updated.remove(profile);
            write(new Snapshot(old.activeId, updated));
            return deleteUnindexedDirectory(directory);
        }
    }

    /**
     * R181 离开当前网络并重新加入：建一个空的新身份（新名字）并设为当前，下次启动 VPN 时核心生成新节点、显示新的加入码。
     * 旧身份不是原始网络时一并删除；原始网络的目录（应用根目录）只是不再选用。持有根密钥的网络不能离开。
     * 调用前 VPN 必须已经完全停止。
     */
    Profile rejoinFresh(String expectedActive, String deviceName) throws IOException {
        synchronized (NetworkProfiles.class) {
            Snapshot old = read();
            if (!old.activeId.equals(expectedActive)) throw new IOException("Nexus profile changed before leaving");
            if (!Files.notExists(root.resolve(PENDING), LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Resolve pending Nexus enrollment first");
            }
            Profile current = old.profile(old.activeId);
            Path currentDir = checkedDataDir(current);
            if (!Files.notExists(currentDir.resolve("root_key.bin"), LinkOption.NOFOLLOW_LINKS)
                    || !Files.notExists(currentDir.resolve("root_key.tmp"), LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("This device may hold the network root key");
            }
            boolean dropOld = !LEGACY.equals(current.id);
            if (!dropOld && old.profiles.size() >= MAX_PROFILES) throw new IOException("Too many Nexus network profiles");
            String network = current.networkName.isEmpty() ? "我的网络" : current.networkName;
            Profile fresh = new Profile(UUID.randomUUID().toString(), label(network), label(deviceName));
            Path sandbox = profileParent().resolve(fresh.id);
            Files.createDirectory(sandbox);
            List<Profile> updated = new ArrayList<>(old.profiles);
            if (dropOld) updated.remove(current);
            updated.add(fresh);
            try {
                RegisteredWorkspaceOwner.PROCESS.beforeSelectionMutation(root);
                write(new Snapshot(fresh.id, updated));
            } catch (IOException error) {
                try { Files.deleteIfExists(sandbox); } catch (IOException ignored) { }
                throw error;
            }
            if (dropOld) deleteUnindexedDirectory(currentDir);
            return fresh;
        }
    }

    /** R299：导入事务写当前 active profile 的标签；保留其他 profile 与 active id。 */
    void restoreActiveLabels(Path appFilesDir, String expectedProfileId, String networkName, String deviceName)
            throws IOException {
        synchronized (NetworkProfiles.class) {
            if (!root.equals(appFilesDir.toAbsolutePath().normalize())) {
                throw new IOException("Unexpected Nexus profile root");
            }
            Snapshot old = read();
            if (!old.activeId.equals(expectedProfileId)) {
                throw new IOException("Nexus active profile changed");
            }
            Profile active = old.profile(expectedProfileId);
            String network = restoreLabel(networkName, LEGACY.equals(expectedProfileId), "network");
            String device = restoreLabel(deviceName, LEGACY.equals(expectedProfileId), "device");
            List<Profile> updated = new ArrayList<>();
            for (Profile profile : old.profiles) {
                if (profile.id.equals(active.id)) {
                    updated.add(new Profile(profile.id, network, device));
                } else {
                    updated.add(profile);
                }
            }
            RegisteredWorkspaceOwner.PROCESS.beforeSelectionMutation(root);
            write(new Snapshot(old.activeId, updated));
        }
    }

    private static String restoreLabel(String input, boolean legacy, String kind) throws IOException {
        if (input == null) throw new IOException("Missing Nexus profile " + kind);
        if (!input.equals(input.trim()) || input.length() > 64) {
            throw new IOException("Invalid Nexus profile " + kind);
        }
        for (int i = 0; i < input.length(); i++) {
            if (Character.isISOControl(input.charAt(i))) throw new IOException("Invalid Nexus profile " + kind);
        }
        if (!legacy && input.isEmpty()) throw new IOException("Invalid Nexus profile " + kind);
        return input;
    }

    private static boolean deleteUnindexedDirectory(Path directory) {
        try {
            // Does not follow symbolic links, including links placed inside the identity directory.
            Files.walkFileTree(directory, new SimpleFileVisitor<Path>() {
                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                    Files.delete(file);
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult postVisitDirectory(Path dir, IOException error) throws IOException {
                    if (error != null) throw error;
                    Files.delete(dir);
                    return FileVisitResult.CONTINUE;
                }
            });
            return true;
        } catch (IOException cleanupError) {
            // It is already detached from the index. Do not restore a partially removed identity.
            return false;
        }
    }

    /** Call only with the root of the verified membership actually installed by R122. */
    void commitEnrollment(String stageId, String verifiedJoinedNetworkId) throws IOException {
        synchronized (NetworkProfiles.class) {
            Snapshot old = read();
            StagedEnrollment stage = readStage(old);
            if (stage == null || !stage.profile.id.equals(stageId)
                    || !stage.expectedNetworkId.equals(verifiedJoinedNetworkId)) {
                throw new IOException("Verified membership does not match the staged Nexus enrollment");
            }
            if (old.profiles.size() >= MAX_PROFILES) throw new IOException("Too many Nexus network profiles");
            List<Profile> updated = new ArrayList<>(old.profiles);
            updated.add(stage.profile);
            write(new Snapshot(old.activeId, updated));
            // The index is already committed. Failure to clean up is harmless:
            // readStage ignores a pointer whose ID is already in the index.
            try { Files.deleteIfExists(root.resolve(PENDING)); } catch (IOException ignored) { }
        }
    }

    /**
     * Commit selection only after the VPN controller stops the old runtime and
     * verifies the target runtime. The expected selection prevents stale commits.
     */
    void commitActive(String expectedId, String newId) throws IOException {
        synchronized (NetworkProfiles.class) {
            Snapshot old = read();
            checkedDataDir(old.profile(newId));
            if (!old.activeId.equals(expectedId)) throw new IOException("Nexus profile changed during switch");
            if (!old.activeId.equals(newId)) {
                RegisteredWorkspaceOwner.PROCESS.beforeSelectionMutation(root);
                write(new Snapshot(newId, old.profiles));
            }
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
        writeProperties(props, INDEX);
    }

    private void writeProperties(Properties props, String name) throws IOException {
        Path tmp = Files.createTempFile(root, ".network-profiles-", ".tmp");
        try {
            try (OutputStream out = Files.newOutputStream(tmp)) { props.store(out, null); }
            try (FileChannel channel = FileChannel.open(tmp, StandardOpenOption.WRITE)) { channel.force(true); }
            Files.move(tmp, root.resolve(name), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            fsyncDirectory(root);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void fsyncDirectory(Path dir) throws IOException {
        try (FileChannel channel = FileChannel.open(dir, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }
}
