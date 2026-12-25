package link.bewith.nexus;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

// covers: R299 F299-4
public final class BackupLockTest {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    public static void main(String[] args) throws Exception {
        backupAndVpnStartAreMutuallyExclusive();
        concurrentBackupOperationsSerialize();
        reentrantSameThreadRelease();
        wiringInManagerAndService();
        System.out.println("BackupLockTest OK");
    }

    private static void backupAndVpnStartAreMutuallyExclusive() throws Exception {
        BackupLock.lockForBackup();
        try {
            final AtomicBoolean vpnAcquired = new AtomicBoolean(true);
            Thread vpnThread = new Thread(new Runnable() {
                @Override public void run() {
                    if (BackupLock.tryLockForVpnStart()) {
                        try {
                            BackupLock.unlockForVpnStart();
                        } catch (RuntimeException ignored) { }
                        vpnAcquired.set(true);
                    } else {
                        vpnAcquired.set(false);
                    }
                }
            });
            vpnThread.start();
            vpnThread.join(5000);
            check(!vpnAcquired.get(), "备份持锁期间其他线程 VPN 启动必须 tryLock 失败");
        } finally {
            BackupLock.unlockForBackup();
        }
        check(BackupLock.tryLockForVpnStart(), "备份释放后 VPN 可启动");
        try {
            check(BackupLock.isHeldByCurrentThread(), "VPN 启动持锁");
        } finally {
            BackupLock.unlockForVpnStart();
        }
    }

    private static void concurrentBackupOperationsSerialize() throws Exception {
        final CountDownLatch firstHeld = new CountDownLatch(1);
        final CountDownLatch releaseFirst = new CountDownLatch(1);
        final AtomicBoolean secondEnteredBeforeRelease = new AtomicBoolean(false);
        final CountDownLatch secondDone = new CountDownLatch(1);
        Thread first = new Thread(new Runnable() {
            @Override public void run() {
                BackupLock.lockForBackup();
                try {
                    firstHeld.countDown();
                    releaseFirst.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                } finally {
                    BackupLock.unlockForBackup();
                }
            }
        });
        final AtomicBoolean secondEntered = new AtomicBoolean(false);
        Thread second = new Thread(new Runnable() {
            @Override public void run() {
                try {
                    firstHeld.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {
                }
                BackupLock.lockForBackup();
                try {
                    secondEntered.set(true);
                    secondEnteredBeforeRelease.set(releaseFirst.getCount() > 0);
                } finally {
                    BackupLock.unlockForBackup();
                    secondDone.countDown();
                }
            }
        });
        first.start();
        second.start();
        check(firstHeld.await(5, TimeUnit.SECONDS), "第一备份已持锁");
        Thread.sleep(120);
        check(!secondEntered.get(), "第二备份必须等待第一备份释放");
        releaseFirst.countDown();
        check(secondDone.await(5, TimeUnit.SECONDS), "第二备份最终执行");
        check(!secondEnteredBeforeRelease.get(), "并发备份串行化");
        first.join(5000);
        second.join(5000);
        // 失败/异常路径释放后可再次获取
        check(BackupLock.tryLockForVpnStart(), "初始无锁");
        BackupLock.unlockForVpnStart();
    }

    private static void reentrantSameThreadRelease() {
        check(BackupLock.tryLockForVpnStart(), "首次获取");
        check(BackupLock.tryLockForVpnStart(), "同线程重入（onStartCommand -> startTunnel）");
        BackupLock.unlockForVpnStart();
        check(BackupLock.isHeldByCurrentThread(), "重入后仍持锁");
        BackupLock.unlockForVpnStart();
        check(!BackupLock.isHeldByCurrentThread(), "全部释放");
        // 恢复入口也可在备份持锁线程内重入
        BackupLock.lockForBackup();
        check(BackupLock.tryLockForVpnStart(), "备份线程内重入");
        BackupLock.unlockForVpnStart();
        BackupLock.unlockForBackup();
        check(!BackupLock.isHeldByCurrentThread(), "重入恢复后释放");
    }

    private static void wiringInManagerAndService() throws Exception {
        String manager = read("android/src/link/bewith/nexus/BackupManager.java");
        check(manager.contains("BackupLock.lockForBackup()"), "BackupManager 获取备份锁");
        check(manager.contains("BackupLock.unlockForBackup()"), "BackupManager 释放备份锁");
        check(!manager.contains("cleanupWork(context)"), "BackupManager 不得清理整个共享工作目录");
        check(!manager.contains("cleanupWork("), "移除全局工作目录清理");
        for (String method : new String[] {"static BackupInspection inspect(", "static void exportTo(", "static void applyImport("}) {
            int start = manager.indexOf(method);
            check(start >= 0, "存在方法：" + method);
            int next = manager.indexOf("    static ", start + 10);
            if (next < 0) next = manager.length();
            int doc = manager.lastIndexOf("    static ", start);
            String body = manager.substring(start, next);
            check(body.contains("BackupLock.lockForBackup()"), method + " 持锁");
            check(body.contains("BackupLock.unlockForBackup()"), method + " 释放锁");
        }
        String service = read("android/src/link/bewith/nexus/NexusVpnService.java");
        check(service.contains("BackupLock.tryLockForVpnStart()"), "VPN 启动尝试互斥锁");
        check(service.contains("BackupLock.unlockForVpnStart()"), "VPN 启动释放锁");
        check(service.contains("备份操作进行中"), "备份中拒绝 VPN 启动错误文案");
        check(service.contains("请稍后再切换网络"), "备份中拒绝切换 active 网络");
        String android = read("android/src/link/bewith/nexus/BackupAndroid.java");
        check(android.contains("BackupLock.lockForBackup()"), "恢复入口持锁避免清理并发备份工作目录");
    }

    private static String read(String path) throws Exception {
        return new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8);
    }
}
