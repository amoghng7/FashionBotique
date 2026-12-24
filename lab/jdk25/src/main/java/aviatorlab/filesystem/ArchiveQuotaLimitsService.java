package aviatorlab.filesystem;

import java.io.ByteArrayInputStream;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/** PATH-027 (vulnerable + safe twin): archive links, duplicates, entry count, ratio, and nesting caps. */
public class ArchiveQuotaLimitsService {
    public int countEntriesUnbounded(byte[] zipBytes) throws Exception {
        int count = 0;
        try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
            while (zis.getNextEntry() != null) count++;
        }
        return count;
    }

    public static final class SafeControl {
        private final int maxEntries;
        private final long maxTotalBytes;
        private final double maxRatio;

        public SafeControl(int maxEntries, long maxTotalBytes, double maxRatio) {
            this.maxEntries = maxEntries;
            this.maxTotalBytes = maxTotalBytes;
            this.maxRatio = maxRatio;
        }

        public int inspectSafely(byte[] zipBytes) throws Exception {
            int count = 0;
            long total = 0;
            Set<String> seen = new HashSet<>();
            byte[] buf = new byte[1024];
            try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(zipBytes))) {
                ZipEntry entry;
                while ((entry = zis.getNextEntry()) != null) {
                    count++;
                    if (count > maxEntries) throw new SecurityException("Archive entry count exceeded");
                    if (!seen.add(entry.getName())) throw new SecurityException("Duplicate archive entry: " + entry.getName());
                    if (entry.getName().toLowerCase().endsWith(".zip")) throw new SecurityException("Nested archive rejected");
                    long entryBytes = 0;
                    int n;
                    while ((n = zis.read(buf)) != -1) {
                        entryBytes += n;
                        total += n;
                        if (total > maxTotalBytes) throw new SecurityException("Archive total bytes exceeded");
                    }
                    long comp = entry.getCompressedSize();
                    if (comp > 0 && ((double) entryBytes / comp) > maxRatio) {
                        throw new SecurityException("Archive compression ratio exceeded");
                    }
                }
            }
            return count;
        }
    }
}
