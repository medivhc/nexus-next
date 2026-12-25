package link.bewith.nexus;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

// covers: R298 F298-3
public final class RelayRebuildStateTest {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        savedConfigClearsOverrides();
        stopClearsPendingRebuildJson();
        wiringInServiceUsesState();
        System.out.println("RelayRebuildStateTest OK");
    }

    private static void savedConfigClearsOverrides() {
        RelayRebuildState state = new RelayRebuildState();
        state.started("https://override.example", "https://pk-override.example/pkarr");
        check("https://override.example".equals(state.relayOverride()), "记录旧 relay override");
        state.savedConnectionJson("{\"new\":true}");
        check(state.relayOverride() == null && state.rendezvousOverride() == null,
            "保存新配置必须清空旧 relay/rendezvous override");
        check(state.pendingConnectionJson().equals("{\"new\":true}"), "新 JSON 待重建消费");
        String used = state.consumePendingConnectionJson("{\"disk\":true}");
        check(used.equals("{\"new\":true}"), "重建消费刚保存的 JSON");
        check(state.pendingConnectionJson() == null, "消费后清空 pending");
        check(state.consumePendingConnectionJson("{\"disk\":true}").equals("{\"disk\":true}"),
            "再次重建读取磁盘最新配置而不是旧 override");
        // 旧版无 EXTRA_CONNECTION_JSON 的 RELAY 动作也清 override，重建读磁盘。
        state.started("https://override.example", "https://pk-override.example/pkarr");
        state.savedConnectionJson(null);
        check(state.relayOverride() == null && state.rendezvousOverride() == null,
            "无 JSON 的 RELAY 动作也清旧 override");
        check(state.pendingConnectionJson() == null, "无 JSON 不伪造 pending");
    }

    private static void stopClearsPendingRebuildJson() {
        RelayRebuildState state = new RelayRebuildState();
        state.started("https://override.example", null);
        state.savedConnectionJson("{\"stale\":true}");
        state.stopped();
        check(state.pendingConnectionJson() == null, "停止 VPN 清空待重建 JSON");
        check(state.relayOverride() == null && state.rendezvousOverride() == null, "停止清空 override");
        state.started(null, null);
        check(state.consumePendingConnectionJson("{\"cleared\":true}").equals("{\"cleared\":true}"),
            "停后重启不消费残留旧 JSON");
        // 正常启动也会丢弃任何残留 pending
        state.savedConnectionJson("{\"orphan\":true}");
        state.started(null, null);
        check(state.pendingConnectionJson() == null, "正常启动不遗留 pending");
    }

    private static void wiringInServiceUsesState() throws Exception {
        String src = new String(Files.readAllBytes(
            Paths.get("android/src/link/bewith/nexus/NexusVpnService.java")), StandardCharsets.UTF_8);
        check(src.contains("relayState.savedConnectionJson("), "ACTION_RELAY 接入状态清理");
        int stop = src.indexOf("if (ACTION_STOP.equals(action))");
        int stopEnd = src.indexOf("return START_NOT_STICKY;", stop);
        check(stop >= 0 && stopEnd > stop, "ACTION_STOP 分支存在");
        check(src.substring(stop, stopEnd).contains("relayState.stopped()"), "停止分支清空待重建状态");
        check(src.contains("relayState.consumePendingConnectionJson("), "重建消费 pending 连接 JSON");
        check(src.contains("relayState.relayOverride()"), "nativeStart 使用状态中的 override");
        check(src.contains("relayState.started("), "启动时更新状态 override");
    }
}
