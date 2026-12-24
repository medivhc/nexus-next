package link.bewith.nexus;

import android.app.Application;

/** 进程入口（R286 S18）：任何界面/VPN 前先幂等恢复未完成导入事务。 */
public final class NexusApplication extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        BackupAndroid.recover(this);
    }
}
