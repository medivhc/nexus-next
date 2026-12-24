package link.bewith.nexus;

/** R286 纯逻辑绑定/确认规则（JDK 可测）：C12 目标绑定、S16 确认次数、S12 源文件变化。 */
final class BackupRules {
    static final String VPN_STOP_HINT = "导出/导入前需先停止 VPN。";
    static final String EXPORT_SUCCESS_MESSAGE =
        "加密备份已导出。请将文件保存在可信离线位置；口令遗失无法恢复；建议实际导入验证一次可恢复。";
    static final String IMPORT_SUCCESS_MESSAGE =
        "导入完成。请手动重新启动 VPN；其他 profile 未改变。请核对旧设备已停用或清除数据，避免两台设备共用同一身份。";

    private BackupRules() {}

    /** 导出/导入页顶部 VPN 状态文案（纯逻辑可测）。 */
    static String vpnStatusText(boolean running, boolean runtimeStopped) {
        if (runtimeStopped) return "VPN 状态：已停止，可以导出或导入。";
        if (running) return "VPN 状态：正在运行，请先停止 VPN 后再导出或导入。";
        return "VPN 状态：正在停止，请稍候。";
    }

    /** SAF 目标清理接缝：任何导出失败路径都 best-effort 删除/截断已创建目标。 */
    interface ExportDestination {
        boolean delete() throws Exception;
        void truncate() throws Exception;
    }

    static void discardFailedExport(ExportDestination destination) {
        if (destination == null) return;
        boolean deleted = false;
        try { deleted = destination.delete(); } catch (Exception ignored) { }
        if (deleted) return;
        try { destination.truncate(); } catch (Exception ignored) { }
        try { destination.delete(); } catch (Exception ignored) { }
    }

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
