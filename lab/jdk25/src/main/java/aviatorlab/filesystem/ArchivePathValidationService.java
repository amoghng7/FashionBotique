package aviatorlab.filesystem;

import java.nio.file.Path;

/** PATH-026 (vulnerable + safe twin): archive entry absolute/drive/backslash/control/escape validation. */
public class ArchivePathValidationService {
    public boolean isEntrySafeNaive(String entryName) {
        return entryName != null && !entryName.startsWith("../");
    }

    public static final class SafeControl {
        public Path resolveEntrySafe(Path realRoot, String entryName) {
            if (entryName == null || entryName.isBlank()) throw new IllegalArgumentException("Blank entry");
            if (entryName.startsWith("/") || entryName.startsWith("\\") || entryName.contains("\\")
                    || entryName.matches("^[A-Za-z]:.*") || entryName.chars().anyMatch(c -> c < 0x20 || c == 0x7F)) {
                throw new SecurityException("Dangerous archive entry: " + entryName);
            }
            Path resolved = realRoot.resolve(entryName).normalize();
            if (!resolved.startsWith(realRoot)) {
                throw new SecurityException("Archive entry escapes root: " + entryName);
            }
            return resolved;
        }
    }
}
