package link.bewith.nexus;

import java.util.concurrent.locks.ReentrantLock;

/**
 * R286 备份/恢复与 VPN 启动的进程内互斥锁（纯 JDK 可测）：
 * 备份解密+提交期间独占，VPN 启动使用 tryLock fail-closed，不阻塞主线程；
 * 同一线程的重入（VPN onStartCommand -> recover -> startTunnel）允许。
 */
final class BackupLock {
    private static final ReentrantLock LOCK = new ReentrantLock();

    private BackupLock() {}

    static void lockForBackup() {
        LOCK.lock();
    }

    static void unlockForBackup() {
        if (LOCK.isHeldByCurrentThread()) LOCK.unlock();
    }

    static boolean tryLockForVpnStart() {
        return LOCK.tryLock();
    }

    static void unlockForVpnStart() {
        if (LOCK.isHeldByCurrentThread()) LOCK.unlock();
    }

    static boolean isHeldByCurrentThread() {
        return LOCK.isHeldByCurrentThread();
    }
}
