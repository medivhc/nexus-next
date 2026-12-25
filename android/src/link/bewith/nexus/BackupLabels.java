package link.bewith.nexus;

import java.io.IOException;
import java.nio.file.Path;

interface BackupLabels {
    void restoreActiveLabels(Path filesDir, String expectedProfileId, String networkName, String deviceName)
        throws IOException;
}
