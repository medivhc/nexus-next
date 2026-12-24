package link.bewith.nexus;

/** R286 纯逻辑绑定/确认规则（JDK 可测）：C12 目标绑定、S16 确认次数、S12 源文件变化。 */
final class BackupRules {
    private BackupRules() {}

    static boolean targetMatches(String expectedId, String expectedPath,
                                 String actualId, String actualPath) {
        return expectedId != null && expectedPath != null
            && expectedId.equals(actualId) && expectedPath.equals(actualPath);
    }

    static int overwriteConfirmationsRequired(boolean targetJoined) {
        return targetJoined ? 2 : 1;
    }

    static void requireConfirmations(boolean targetJoined, int provided) throws BackupException {
        int required = overwriteConfirmationsRequired(targetJoined);
        if (provided < required) {
            throw new BackupException("confirm_required",
                required == 2 ? "覆盖当前已入网身份需要两次确认。" : "导入备份需要确认一次。");
        }
    }

    static void requireSameSource(String expectedSha256, String actualSha256) throws BackupException {
        if (expectedSha256 == null || !expectedSha256.equals(actualSha256)) {
            throw new BackupException("backup_changed", "备份文件已变化，请重新检查。");
        }
    }
}
