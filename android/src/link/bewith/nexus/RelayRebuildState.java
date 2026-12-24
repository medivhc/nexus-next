package link.bewith.nexus;

/**
 * R285 中继/碰头重建状态（纯 JDK 可测）：保存新连接配置时清除旧自动化 override，
 * 停止 VPN 时清除未消费的待重建 JSON，避免后续重建拿旧状态覆盖新保存的预置。
 */
final class RelayRebuildState {
    private String relayOverride;
    private String rendezvousOverride;
    private String pendingConnectionJson;

    void savedConnectionJson(String suppliedJson) {
        if (suppliedJson != null) {
            pendingConnectionJson = suppliedJson;
            relayOverride = null;
            rendezvousOverride = null;
        }
    }

    void stopped() {
        pendingConnectionJson = null;
        relayOverride = null;
        rendezvousOverride = null;
    }

    void started(String relay, String rendezvous) {
        relayOverride = relay;
        rendezvousOverride = rendezvous;
        pendingConnectionJson = null;
    }

    String consumePendingConnectionJson(String fallbackJson) {
        String json = pendingConnectionJson != null ? pendingConnectionJson : fallbackJson;
        pendingConnectionJson = null;
        return json;
    }

    String relayOverride() {
        return relayOverride;
    }

    String rendezvousOverride() {
        return rendezvousOverride;
    }

    String pendingConnectionJson() {
        return pendingConnectionJson;
    }
}
