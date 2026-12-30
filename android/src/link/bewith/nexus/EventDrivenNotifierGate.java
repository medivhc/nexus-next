package link.bewith.nexus;

/**
 * 事件驱动通知门控（R409 / F409-2）：取代 {@link ApprovalNotifier}（3s）与 {@link PolicyNotifier}（5s）
 * 的无条件后台周期轮询。
 *
 * 默认 {@code idlePollTimersEnabled = false}：VPN 连接后只拉取一次，后续由 PushWake/PushHub、
 * 受管策略钩子、通知按钮回执以及（仅前台可见时节流的）界面刷新触发，后台息屏唤醒为 0。
 */
final class EventDrivenNotifierGate {
    private volatile boolean idlePollTimersEnabled;
    private final long periodicPollMs;
    private final long foregroundMinIntervalMs;
    private long lastForegroundWakeElapsedMs = -1L;

    EventDrivenNotifierGate(long periodicPollMs, long foregroundMinIntervalMs) {
        this.periodicPollMs = Math.max(1000L, periodicPollMs);
        this.foregroundMinIntervalMs = Math.max(1000L, foregroundMinIntervalMs);
        this.idlePollTimersEnabled = false;
    }

    void setIdlePollTimersEnabled(boolean enabled) {
        this.idlePollTimersEnabled = enabled;
    }

    boolean isIdlePollTimersEnabled() {
        return idlePollTimersEnabled;
    }

    /** 返回下一次后台定时轮询间隔；返回 -1 表示禁用后台周期轮询（事件驱动模式）。 */
    long nextPeriodicDelayMs() {
        return idlePollTimersEnabled ? periodicPollMs : -1L;
    }

    /** 仅当主界面在前台运行且距上次前台唤醒已过节流窗口时放行一次刷新。 */
    synchronized boolean allowForegroundWake(long nowElapsedMs) {
        if (lastForegroundWakeElapsedMs >= 0L && nowElapsedMs - lastForegroundWakeElapsedMs < foregroundMinIntervalMs) {
            return false;
        }
        lastForegroundWakeElapsedMs = nowElapsedMs;
        return true;
    }

    /**
     * 判断待确认策略视图是否仍新鲜：
     * 事件驱动模式下没有 5 秒周期心跳，视图在当前 VPN 会话内持续有效直到下一次事件刷新或停止；
     * 仅在显式开启周期轮询时保留 2×POLL_MS 过期窗口。
     */
    boolean isPendingFresh(long observedAtElapsedMs, long nowElapsedMs) {
        if (observedAtElapsedMs <= 0L) {
            return false;
        }
        if (!idlePollTimersEnabled) {
            return true;
        }
        return nowElapsedMs >= observedAtElapsedMs && (nowElapsedMs - observedAtElapsedMs) <= 2L * periodicPollMs;
    }

    synchronized void reset() {
        lastForegroundWakeElapsedMs = -1L;
    }
}
