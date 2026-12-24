package link.bewith.nexus;

/** 与 Rust backup 模块一致的常量（避免 Java 层重复魔数）。 */
final class BackupConstants {
    static final long MAX_PLAINTEXT_BYTES = 16L * 1024 * 1024;
    static final long MAX_ENVELOPE_BYTES = 14 + 4096 + 32 + MAX_PLAINTEXT_BYTES + 16;
    private BackupConstants() {}
}
