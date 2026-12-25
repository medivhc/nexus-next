package link.bewith.nexus;

import java.io.IOException;

interface BackupHooks {
    void beforeStep(String step) throws IOException;
}
