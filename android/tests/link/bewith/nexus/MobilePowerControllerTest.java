package link.bewith.nexus;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

// covers: R409 F409-1, F409-2
public final class MobilePowerControllerTest {
    private static void check(boolean ok, String message) {
        if (!ok) {
            throw new AssertionError(message);
        }
    }

    public static void main(String[] args) throws Exception {
        testModeNormalizationAndSegments();
        testFourTierAutoSwitchAndNoTunRebuild();
        testFromNativeJsonAndFallback();
        testServicePowerWiringInvariants();
        System.out.println("MobilePowerControllerTest OK");
    }

    private static void testModeNormalizationAndSegments() {
        check("balanced".equals(MobilePowerController.normalizeRequestedMode(null)), "null fallback");
        check("balanced".equals(MobilePowerController.normalizeRequestedMode("unknown")), "unknown fallback");
        check("powersave".equals(MobilePowerController.normalizeRequestedMode("powersave")), "legacy powersave");
        check("realtime".equals(MobilePowerController.normalizeRequestedMode("realtime")), "legacy realtime");
        check("ultra_save_leaf".equals(MobilePowerController.normalizeRequestedMode("Ultra-Save/Leaf")), "ultra_save_leaf");
        check("balanced_smart".equals(MobilePowerController.normalizeRequestedMode("balanced_smart")), "balanced_smart");
        check("always_on_mesh".equals(MobilePowerController.normalizeRequestedMode("always_on_mesh")), "always_on_mesh");
        check("on_demand_extreme".equals(MobilePowerController.normalizeRequestedMode("on_demand_extreme")), "on_demand_extreme");

        check("powersave".equals(MobilePowerController.uiSegmentForMode("ultra_save_leaf")), "ui segment ultra");
        check("powersave".equals(MobilePowerController.uiSegmentForMode("on_demand_extreme")), "ui segment extreme");
        check("balanced".equals(MobilePowerController.uiSegmentForMode("balanced_smart")), "ui segment balanced");
        check("realtime".equals(MobilePowerController.uiSegmentForMode("always_on_mesh")), "ui segment realtime");
    }

    private static void testFourTierAutoSwitchAndNoTunRebuild() {
        MobilePowerController.Rules balancedRules = MobilePowerController.Rules.forMode("balanced");
        check(balancedRules.autoSwitchEnabled, "balanced enables auto-switch");

        // 1. 亮屏未充电：保持 balanced_smart，零后台轮询、禁止 transit、不重建 TUN
        MobilePowerController.Environment screenOn =
            new MobilePowerController.Environment(false, true, true, -1L, 80);
        MobilePowerController.EffectivePolicy p1 =
            MobilePowerController.EffectivePolicy.resolveLocal(balancedRules, screenOn, 10_000L);
        check("balanced_smart".equals(p1.profile), "screen on stays balanced_smart");
        check(!p1.allowTransit, "allow_transit must be false");
        check(!p1.idlePollTimersEnabled, "idle_poll_timers must be false");
        check(!p1.requiresTunRebuild(), "power switch never rebuilds TUN");
        check(!p1.keepCellular, "balanced does not hold cellular");

        // 2. 拔电息屏 < 180s：暂留 balanced_smart，返回精确剩余毫秒数
        MobilePowerController.Environment screenOffShort = screenOn.withScreenOn(false, 10_000L);
        MobilePowerController.EffectivePolicy p2 =
            MobilePowerController.EffectivePolicy.resolveLocal(balancedRules, screenOffShort, 100_000L);
        check("balanced_smart".equals(p2.profile), "short screen-off stays balanced_smart");
        check(MobilePowerController.nextQuiesceDelayMs(balancedRules, screenOffShort, 100_000L) == 90_000L,
            "remaining quiesce delay should be 90s");

        // 3. 拔电息屏 >= 180s：自动降档至 ultra_save_leaf，刷新间隔 >= 180s (<= 0.33/min)
        MobilePowerController.EffectivePolicy p3 =
            MobilePowerController.EffectivePolicy.resolveLocal(balancedRules, screenOffShort, 195_000L);
        check("ultra_save_leaf".equals(p3.profile), "long screen-off switches to ultra_save_leaf");
        check(p3.statusPollIntervalMs >= 180_000L, "ultra_save_leaf idle poll >= 180s");
        check(MobilePowerController.nextQuiesceDelayMs(balancedRules, screenOffShort, 195_000L) == -1L,
            "quiesce already elapsed");

        // 4. 拔电低电量 <= 20%：自动进入 on_demand_extreme（空闲休眠隧道，>= 300s）
        MobilePowerController.Environment lowBattery = screenOn.withBatteryPct(15);
        MobilePowerController.EffectivePolicy p4 =
            MobilePowerController.EffectivePolicy.resolveLocal(balancedRules, lowBattery, 200_000L);
        check("on_demand_extreme".equals(p4.profile), "low battery switches to on_demand_extreme");
        check(p4.dormantTunnelWhenIdle, "on_demand_extreme enables dormant tunnel");
        check(p4.statusPollIntervalMs >= 300_000L, "on_demand_extreme poll >= 300s");

        // 5. 充电 + Wi-Fi：自动回到 balanced_smart
        MobilePowerController.Environment chargingWifi = lowBattery.withCharging(true).withOnWifi(true);
        MobilePowerController.EffectivePolicy p5 =
            MobilePowerController.EffectivePolicy.resolveLocal(balancedRules, chargingWifi, 205_000L);
        check("balanced_smart".equals(p5.profile), "charging + wifi restores balanced_smart");

        // 6. 手动固定档位：不随环境自动覆盖
        MobilePowerController.Rules pinnedUltra = MobilePowerController.Rules.forMode("ultra_save_leaf");
        check(!pinnedUltra.autoSwitchEnabled, "pinned ultra_save_leaf disables auto-switch");
        MobilePowerController.EffectivePolicy p6 =
            MobilePowerController.EffectivePolicy.resolveLocal(pinnedUltra, chargingWifi, 210_000L);
        check("ultra_save_leaf".equals(p6.profile), "pinned ultra_save_leaf stays ultra_save_leaf even charging");

        MobilePowerController.Rules pinnedMesh = MobilePowerController.Rules.forMode("always_on_mesh");
        check(!pinnedMesh.autoSwitchEnabled, "pinned always_on_mesh disables auto-switch");
        MobilePowerController.EffectivePolicy p7 =
            MobilePowerController.EffectivePolicy.resolveLocal(pinnedMesh, lowBattery, 210_000L);
        check("always_on_mesh".equals(p7.profile), "pinned always_on_mesh stays always_on_mesh");
        check(p7.keepCellular, "always_on_mesh keeps cellular");
        check(!p7.allowTransit, "always_on_mesh still forbids transit on mobile");
    }

    private static void testFromNativeJsonAndFallback() {
        MobilePowerController.EffectivePolicy fallback =
            MobilePowerController.EffectivePolicy.forProfile("balanced_smart");
        String valid = "{\"ok\":true,\"profile\":\"ultra_save_leaf\",\"legacy_power_mode\":\"powersave\","
            + "\"allow_transit\":false,\"idle_poll_timers_enabled\":false,\"use_single_push_channel\":true,"
            + "\"dormant_tunnel_when_idle\":false,\"pause_probes_when_screen_off\":true,"
            + "\"keep_cellular_with_wifi\":false,\"idle_status_poll_interval_ms\":180000}";
        MobilePowerController.EffectivePolicy parsed =
            MobilePowerController.EffectivePolicy.fromNativeJson(valid, fallback);
        check("ultra_save_leaf".equals(parsed.profile), "parse native ultra_save_leaf");
        check(parsed.statusPollIntervalMs == 180_000L, "parse native poll interval");
        check(!parsed.idlePollTimersEnabled, "parse native zero polling");

        // 非法或 ok=false 安全回退
        check(MobilePowerController.EffectivePolicy.fromNativeJson("{\"ok\":false}", fallback) == fallback,
            "ok=false falls back");
        check(MobilePowerController.EffectivePolicy.fromNativeJson("{bad", fallback) == fallback,
            "malformed json falls back");
    }

    private static void testServicePowerWiringInvariants() throws Exception {
        String src = new String(Files.readAllBytes(
            Paths.get("android/src/link/bewith/nexus/NexusVpnService.java")), StandardCharsets.UTF_8);
        check(src.contains("Intent.ACTION_SCREEN_OFF"), "registers screen-off receiver");
        check(src.contains("Intent.ACTION_BATTERY_LOW"), "registers battery-low receiver");
        check(src.contains("Intent.ACTION_PACKAGE_ADDED"), "registers package-added receiver");
        check(src.contains("addDataScheme(\"package\")"), "package receiver uses package scheme");
        check(src.contains("NexusCore.nativeResolvePowerPolicy("), "wires nativeResolvePowerPolicy");
        check(src.contains("NexusCore.nativeOnTrimMemory("), "wires nativeOnTrimMemory");

        int evalStart = src.indexOf("private synchronized void evaluateEffectivePowerPolicy(");
        int evalEnd = src.indexOf("private void updateUnderlyingNetworks(", evalStart);
        check(evalStart >= 0 && evalEnd > evalStart, "evaluateEffectivePowerPolicy exists");
        String evalBody = src.substring(evalStart, evalEnd);
        check(!evalBody.contains("closeTun(") && !evalBody.contains("establishCapture("),
            "power policy evaluation must never tear down or rebuild TUN");
    }
}
