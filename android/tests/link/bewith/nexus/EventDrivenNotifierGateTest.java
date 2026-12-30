package link.bewith.nexus;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;

// covers: R409 F409-2
public final class EventDrivenNotifierGateTest {
    private static void check(boolean ok, String message) {
        if (!ok) {
            throw new AssertionError(message);
        }
    }

    public static void main(String[] args) throws Exception {
        testDefaultDisablesPeriodicTimers();
        testPendingFreshnessInEventDrivenMode();
        testForegroundWakeThrottle();
        testNotifierSourceWiring();
        System.out.println("EventDrivenNotifierGateTest OK");
    }

    private static void testDefaultDisablesPeriodicTimers() {
        EventDrivenNotifierGate approvalGate = new EventDrivenNotifierGate(3000L, 3000L);
        check(!approvalGate.isIdlePollTimersEnabled(), "default disables idle poll timers");
        check(approvalGate.nextPeriodicDelayMs() == -1L, "no 3s background polling by default");

        approvalGate.setIdlePollTimersEnabled(true);
        check(approvalGate.nextPeriodicDelayMs() == 3000L, "explicit enable restores period");

        approvalGate.setIdlePollTimersEnabled(false);
        check(approvalGate.nextPeriodicDelayMs() == -1L, "disabling stops periodic delay");
    }

    private static void testPendingFreshnessInEventDrivenMode() {
        EventDrivenNotifierGate policyGate = new EventDrivenNotifierGate(5000L, 5000L);
        check(!policyGate.isPendingFresh(0L, 10_000L), "zero observedAt is not fresh");
        // 事件驱动模式下 60 秒后仍保持当前 VPN 会话有效，不会因为关闭 5s 轮询而误判过期
        check(policyGate.isPendingFresh(1_000L, 61_000L), "event-driven pending stays fresh across idle");

        policyGate.setIdlePollTimersEnabled(true);
        check(policyGate.isPendingFresh(1_000L, 10_500L), "periodic mode fresh within 2*POLL_MS");
        check(!policyGate.isPendingFresh(1_000L, 12_000L), "periodic mode expires after 2*POLL_MS");
    }

    private static void testForegroundWakeThrottle() {
        EventDrivenNotifierGate gate = new EventDrivenNotifierGate(3000L, 3000L);
        check(gate.allowForegroundWake(10_000L), "first foreground wake allowed");
        check(!gate.allowForegroundWake(11_500L), "duplicate within throttle window blocked");
        check(gate.allowForegroundWake(13_000L), "wake after interval allowed");
        gate.reset();
        check(gate.allowForegroundWake(13_100L), "reset clears throttle state");
    }

    private static void testNotifierSourceWiring() throws Exception {
        String approvalSrc = new String(Files.readAllBytes(
            Paths.get("android/src/link/bewith/nexus/ApprovalNotifier.java")), StandardCharsets.UTF_8);
        check(approvalSrc.contains("EventDrivenNotifierGate"), "ApprovalNotifier uses EventDrivenNotifierGate");
        check(approvalSrc.contains("gate.nextPeriodicDelayMs()"), "ApprovalNotifier gates periodic postDelayed");
        check(approvalSrc.contains("NexusCore.nativeDrainPushEvents()"), "ApprovalNotifier drains PushHub");

        String policySrc = new String(Files.readAllBytes(
            Paths.get("android/src/link/bewith/nexus/PolicyNotifier.java")), StandardCharsets.UTF_8);
        check(policySrc.contains("EventDrivenNotifierGate"), "PolicyNotifier uses EventDrivenNotifierGate");
        check(policySrc.contains("gate.nextPeriodicDelayMs()"), "PolicyNotifier gates periodic postDelayed");
        check(policySrc.contains("isPendingFresh("), "PolicyNotifier.pendingFor uses isPendingFresh");

        String pushSrc = new String(Files.readAllBytes(
            Paths.get("android/src/link/bewith/nexus/PushWake.java")), StandardCharsets.UTF_8);
        check(pushSrc.contains("NexusCore.nativeOnPushEvent("), "PushWake enqueues into PushHub");
        check(pushSrc.contains("ApprovalNotifier.pollSoon()"), "PushWake wakes ApprovalNotifier");
        check(pushSrc.contains("PolicyNotifier.pollSoon()"), "PushWake wakes PolicyNotifier");
    }
}
