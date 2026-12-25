package link.bewith.nexus;

import java.io.IOException;
import java.util.Map;

/** 备份事务的 SharedPreferences/files 适配接缝（JDK 测试传 fake）。 */
interface BackupPrefs {
    Map<String, String> snapshotManaged();
    void restoreManaged(Map<String, String> values) throws IOException;
    String connectionJson();
    void setConnectionJson(String json) throws IOException;
    String powerMode();
    void setPowerMode(String value) throws IOException;
    boolean policyNoticeOff();
    void setPolicyNoticeOff(boolean off) throws IOException;
}
