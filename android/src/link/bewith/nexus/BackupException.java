package link.bewith.nexus;

/** 备份错误码与固定中文文案（§5.5）；JNI 与本类共用 (code, message) 构造签名。 */
public final class BackupException extends Exception {
    final String code;
    final String message;

    public BackupException(String code, String message) {
        super(message == null ? code : message);
        this.code = code == null ? "io" : code;
        this.message = message == null ? "" : message;
    }
}
