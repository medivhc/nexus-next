package link.bewith.nexus;

/** 导入检查摘要（不含任何秘密字段）；C12 绑定目标 profile 与 canonical dataDir。 */
final class BackupInspection {
    final String fileSha256;
    final long createdAtMs;
    final String sourceNetworkName;
    final String sourceDeviceName;
    final boolean backupHasRootKey;
    final String targetProfileId;
    final String targetDataDirPath;
    final boolean targetJoined;
    final boolean targetHasRootKey;
    final int overwriteConfirmationsRequired;

    BackupInspection(String fileSha256, long createdAtMs, String sourceNetworkName, String sourceDeviceName,
                     boolean backupHasRootKey, String targetProfileId, String targetDataDirPath,
                     boolean targetJoined, boolean targetHasRootKey) {
        this.fileSha256 = fileSha256;
        this.createdAtMs = createdAtMs;
        this.sourceNetworkName = sourceNetworkName;
        this.sourceDeviceName = sourceDeviceName;
        this.backupHasRootKey = backupHasRootKey;
        this.targetProfileId = targetProfileId;
        this.targetDataDirPath = targetDataDirPath;
        this.targetJoined = targetJoined;
        this.targetHasRootKey = targetHasRootKey;
        this.overwriteConfirmationsRequired = targetJoined ? 2 : 1;
    }
}
