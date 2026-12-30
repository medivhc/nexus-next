package link.bewith.nexus;

import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

/**
 * 移动端四档电源策略与场景自动切档控制器（R409 / F409-1, F409-2）。
 *
 * 纯 Java 8 逻辑（零 Android SDK 依赖），既可直接在 JDK 单测中验证，又可在 Android 运行时
 * 作为 {@link NexusCore#nativeResolvePowerPolicy(String)} 的请求构造器与安全回退。
 * 所有档位切换均不重建 TUN 网卡，且强制保持 {@code allowTransit = false}（Leaf 角色）与
 * {@code idlePollTimersEnabled = false}（零高频后台轮询）。
 */
final class MobilePowerController {
    static final String TIER_ULTRA_SAVE = "ultra_save_leaf";
    static final String TIER_BALANCED = "balanced_smart";
    static final String TIER_ALWAYS_ON = "always_on_mesh";
    static final String TIER_ON_DEMAND = "on_demand_extreme";

    static final int DEFAULT_SCREEN_OFF_QUIESCE_SECS = 180;
    static final int DEFAULT_LOW_BATTERY_PCT = 20;

    static final long IDLE_POLL_ULTRA_SAVE_MS = 180_000L;
    static final long IDLE_POLL_BALANCED_MS = 60_000L;
    static final long IDLE_POLL_ALWAYS_ON_MS = 15_000L;
    static final long IDLE_POLL_ON_DEMAND_MS = 300_000L;

    private MobilePowerController() {}

    /**
     * 归一化来自 Intent / 配置文件的电源模式名称。
     * 保留旧 3 档（balanced / powersave / realtime）与新 4 档规范名；无法识别时安全回退 balanced。
     */
    static String normalizeRequestedMode(String raw) {
        if (raw == null) {
            return "balanced";
        }
        String norm = raw.trim().toLowerCase(Locale.ROOT).replace('-', '_').replace('/', '_').replace(' ', '_');
        if ("powersave".equals(norm) || "balanced".equals(norm) || "realtime".equals(norm)) {
            return norm;
        }
        if (TIER_ULTRA_SAVE.equals(norm) || "ultra_save".equals(norm) || "ultrasave".equals(norm)
                || "ultrasaveleaf".equals(norm) || "leaf".equals(norm)) {
            return TIER_ULTRA_SAVE;
        }
        if (TIER_BALANCED.equals(norm) || "balancedsmart".equals(norm) || "smart".equals(norm)) {
            return TIER_BALANCED;
        }
        if (TIER_ALWAYS_ON.equals(norm) || "always_on".equals(norm) || "alwayson".equals(norm)
                || "alwaysonmesh".equals(norm)) {
            return TIER_ALWAYS_ON;
        }
        if (TIER_ON_DEMAND.equals(norm) || "on_demand".equals(norm) || "ondemand".equals(norm)
                || "ondemandextreme".equals(norm) || "extreme".equals(norm)) {
            return TIER_ON_DEMAND;
        }
        return "balanced";
    }

    /** 将请求模式映射为 4 档规范名（给 nexus-mobile-core 使用）。 */
    static String toCanonicalProfile(String mode) {
        String norm = normalizeRequestedMode(mode);
        if ("powersave".equals(norm) || TIER_ULTRA_SAVE.equals(norm)) {
            return TIER_ULTRA_SAVE;
        }
        if ("realtime".equals(norm) || TIER_ALWAYS_ON.equals(norm)) {
            return TIER_ALWAYS_ON;
        }
        if (TIER_ON_DEMAND.equals(norm)) {
            return TIER_ON_DEMAND;
        }
        return TIER_BALANCED;
    }

    /** 映射为 MainActivity 现有 3 档按钮高亮态（保持 UI 兼容，不做未批准改版）。 */
    static String uiSegmentForMode(String mode) {
        String canonical = toCanonicalProfile(mode);
        if (TIER_ULTRA_SAVE.equals(canonical) || TIER_ON_DEMAND.equals(canonical)) {
            return "powersave";
        }
        if (TIER_ALWAYS_ON.equals(canonical)) {
            return "realtime";
        }
        return "balanced";
    }

    /** 平衡/智能档启用息屏/低电/充电自动切档；显式固定档位不覆盖用户选择。 */
    static boolean autoSwitchEnabledForMode(String normalizedMode) {
        String norm = normalizeRequestedMode(normalizedMode);
        return "balanced".equals(norm) || TIER_BALANCED.equals(norm);
    }

    static long idleStatusPollIntervalMs(String profile) {
        String canonical = toCanonicalProfile(profile);
        if (TIER_ULTRA_SAVE.equals(canonical)) {
            return IDLE_POLL_ULTRA_SAVE_MS;
        }
        if (TIER_ON_DEMAND.equals(canonical)) {
            return IDLE_POLL_ON_DEMAND_MS;
        }
        if (TIER_ALWAYS_ON.equals(canonical)) {
            return IDLE_POLL_ALWAYS_ON_MS;
        }
        return IDLE_POLL_BALANCED_MS;
    }

    static final class Environment {
        final boolean charging;
        final boolean onWifi;
        final boolean screenOn;
        final long screenOffSinceElapsedMs;
        final int batteryPct;

        Environment(boolean charging, boolean onWifi, boolean screenOn,
                    long screenOffSinceElapsedMs, int batteryPct) {
            this.charging = charging;
            this.onWifi = onWifi;
            this.screenOn = screenOn;
            this.screenOffSinceElapsedMs = screenOn ? -1L : screenOffSinceElapsedMs;
            this.batteryPct = Math.max(0, Math.min(100, batteryPct));
        }

        int screenOffSecs(long nowElapsedMs) {
            if (screenOn || screenOffSinceElapsedMs < 0L || nowElapsedMs <= screenOffSinceElapsedMs) {
                return 0;
            }
            long secs = (nowElapsedMs - screenOffSinceElapsedMs) / 1000L;
            return secs > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) secs;
        }

        Environment withCharging(boolean nextCharging) {
            return new Environment(nextCharging, onWifi, screenOn, screenOffSinceElapsedMs, batteryPct);
        }

        Environment withOnWifi(boolean nextOnWifi) {
            return new Environment(charging, nextOnWifi, screenOn, screenOffSinceElapsedMs, batteryPct);
        }

        Environment withScreenOn(boolean nextScreenOn, long nowElapsedMs) {
            long since = nextScreenOn ? -1L : (screenOn || screenOffSinceElapsedMs < 0L ? nowElapsedMs : screenOffSinceElapsedMs);
            return new Environment(charging, onWifi, nextScreenOn, since, batteryPct);
        }

        Environment withBatteryPct(int nextBatteryPct) {
            return new Environment(charging, onWifi, screenOn, screenOffSinceElapsedMs, nextBatteryPct);
        }
    }

    static final class Rules {
        final String baseProfile;
        final boolean autoSwitchEnabled;
        final String chargingWifiProfile;
        final int screenOffQuiesceSecs;
        final int lowBatteryPct;

        Rules(String baseProfile, boolean autoSwitchEnabled, String chargingWifiProfile,
              int screenOffQuiesceSecs, int lowBatteryPct) {
            this.baseProfile = toCanonicalProfile(baseProfile);
            this.autoSwitchEnabled = autoSwitchEnabled;
            this.chargingWifiProfile = toCanonicalProfile(chargingWifiProfile);
            this.screenOffQuiesceSecs = Math.max(0, screenOffQuiesceSecs);
            this.lowBatteryPct = Math.max(0, Math.min(100, lowBatteryPct));
        }

        static Rules forMode(String requestedMode) {
            String norm = normalizeRequestedMode(requestedMode);
            String canonical = toCanonicalProfile(norm);
            boolean auto = autoSwitchEnabledForMode(norm);
            return new Rules(canonical, auto, TIER_BALANCED, DEFAULT_SCREEN_OFF_QUIESCE_SECS, DEFAULT_LOW_BATTERY_PCT);
        }
    }

    static String buildResolveRequestJson(Rules rules, Environment env, long nowElapsedMs) {
        Map<String, Object> req = new LinkedHashMap<>();
        req.put("base_profile", rules.baseProfile);
        req.put("auto_switch_enabled", rules.autoSwitchEnabled);
        req.put("charging_wifi_profile", rules.chargingWifiProfile);
        req.put("screen_off_quiesce_secs", rules.screenOffQuiesceSecs);
        req.put("low_battery_pct", rules.lowBatteryPct);
        req.put("charging", env.charging);
        req.put("on_wifi", env.onWifi);
        req.put("screen_on", env.screenOn);
        req.put("screen_off_secs", env.screenOffSecs(nowElapsedMs));
        req.put("battery_pct", env.batteryPct);
        return MiniJson.stringify(req);
    }

    static final class EffectivePolicy {
        final String profile;
        final String legacyPowerMode;
        final boolean allowTransit;
        final boolean idlePollTimersEnabled;
        final boolean useSinglePushChannel;
        final boolean dormantTunnelWhenIdle;
        final boolean pauseProbesWhenScreenOff;
        final long statusPollIntervalMs;
        final boolean keepCellular;

        EffectivePolicy(String profile, String legacyPowerMode, boolean allowTransit,
                        boolean idlePollTimersEnabled, boolean useSinglePushChannel,
                        boolean dormantTunnelWhenIdle, boolean pauseProbesWhenScreenOff,
                        long statusPollIntervalMs, boolean keepCellular) {
            this.profile = profile;
            this.legacyPowerMode = legacyPowerMode;
            this.allowTransit = allowTransit;
            this.idlePollTimersEnabled = idlePollTimersEnabled;
            this.useSinglePushChannel = useSinglePushChannel;
            this.dormantTunnelWhenIdle = dormantTunnelWhenIdle;
            this.pauseProbesWhenScreenOff = pauseProbesWhenScreenOff;
            this.statusPollIntervalMs = statusPollIntervalMs;
            this.keepCellular = keepCellular;
        }

        /** 电源档位切换只更新策略与心跳，绝不重建 TUN 网卡。 */
        boolean requiresTunRebuild() {
            return false;
        }

        static EffectivePolicy forProfile(String profile) {
            String canonical = toCanonicalProfile(profile);
            if (TIER_ULTRA_SAVE.equals(canonical)) {
                return new EffectivePolicy(TIER_ULTRA_SAVE, "powersave", false, false, true, false, true,
                    IDLE_POLL_ULTRA_SAVE_MS, false);
            }
            if (TIER_ON_DEMAND.equals(canonical)) {
                return new EffectivePolicy(TIER_ON_DEMAND, "powersave", false, false, false, true, true,
                    IDLE_POLL_ON_DEMAND_MS, false);
            }
            if (TIER_ALWAYS_ON.equals(canonical)) {
                return new EffectivePolicy(TIER_ALWAYS_ON, "realtime", false, false, true, false, false,
                    IDLE_POLL_ALWAYS_ON_MS, true);
            }
            return new EffectivePolicy(TIER_BALANCED, "balanced", false, false, true, false, true,
                IDLE_POLL_BALANCED_MS, false);
        }

        static EffectivePolicy resolveLocal(Rules rules, Environment env, long nowElapsedMs) {
            String profile;
            if (!rules.autoSwitchEnabled) {
                profile = rules.baseProfile;
            } else if (env.charging && env.onWifi) {
                profile = rules.chargingWifiProfile;
            } else if (!env.charging && env.batteryPct <= rules.lowBatteryPct) {
                profile = TIER_ON_DEMAND;
            } else if (!env.charging && !env.screenOn && env.screenOffSecs(nowElapsedMs) >= rules.screenOffQuiesceSecs) {
                profile = TIER_ULTRA_SAVE;
            } else {
                profile = rules.baseProfile;
            }
            return forProfile(profile);
        }

        static EffectivePolicy fromNativeJson(String json, EffectivePolicy fallback) {
            if (json == null || json.trim().isEmpty()) {
                return fallback;
            }
            try {
                Map<String, Object> obj = MiniJson.parseObject(json);
                if (!Boolean.TRUE.equals(obj.get("ok"))) {
                    return fallback;
                }
                Object rawProfile = obj.get("profile");
                if (!(rawProfile instanceof String) || ((String) rawProfile).trim().isEmpty()) {
                    return fallback;
                }
                EffectivePolicy base = forProfile((String) rawProfile);
                String legacy = obj.get("legacy_power_mode") instanceof String
                    ? (String) obj.get("legacy_power_mode") : base.legacyPowerMode;
                boolean allowTransit = obj.get("allow_transit") instanceof Boolean
                    ? ((Boolean) obj.get("allow_transit")).booleanValue() : false;
                boolean idlePollTimers = obj.get("idle_poll_timers_enabled") instanceof Boolean
                    ? ((Boolean) obj.get("idle_poll_timers_enabled")).booleanValue() : false;
                boolean singlePush = obj.get("use_single_push_channel") instanceof Boolean
                    ? ((Boolean) obj.get("use_single_push_channel")).booleanValue() : base.useSinglePushChannel;
                boolean dormant = obj.get("dormant_tunnel_when_idle") instanceof Boolean
                    ? ((Boolean) obj.get("dormant_tunnel_when_idle")).booleanValue() : base.dormantTunnelWhenIdle;
                boolean pauseProbes = obj.get("pause_probes_when_screen_off") instanceof Boolean
                    ? ((Boolean) obj.get("pause_probes_when_screen_off")).booleanValue() : base.pauseProbesWhenScreenOff;
                boolean keepCell = obj.get("keep_cellular_with_wifi") instanceof Boolean
                    ? ((Boolean) obj.get("keep_cellular_with_wifi")).booleanValue() : base.keepCellular;
                long pollMs = base.statusPollIntervalMs;
                Object rawPoll = obj.get("idle_status_poll_interval_ms");
                if (rawPoll instanceof Number) {
                    long parsed = ((Number) rawPoll).longValue();
                    if (parsed > 0L) {
                        pollMs = parsed;
                    }
                }
                return new EffectivePolicy(base.profile, legacy, allowTransit, idlePollTimers,
                    singlePush, dormant, pauseProbes, pollMs, keepCell);
            } catch (RuntimeException e) {
                return fallback;
            }
        }
    }

    /** 若当前处于拔电息屏倒计时中，返回距离切入 UltraSaveLeaf 的剩余毫秒数；否则返回 -1。 */
    static long nextQuiesceDelayMs(Rules rules, Environment env, long nowElapsedMs) {
        if (!rules.autoSwitchEnabled || env.charging || env.screenOn) {
            return -1L;
        }
        if (env.batteryPct <= rules.lowBatteryPct) {
            return -1L;
        }
        if (env.screenOffSinceElapsedMs < 0L) {
            return rules.screenOffQuiesceSecs * 1000L;
        }
        long targetMs = rules.screenOffQuiesceSecs * 1000L;
        long elapsedMs = Math.max(0L, nowElapsedMs - env.screenOffSinceElapsedMs);
        long remaining = targetMs - elapsedMs;
        return remaining > 0L ? remaining : -1L;
    }
}
