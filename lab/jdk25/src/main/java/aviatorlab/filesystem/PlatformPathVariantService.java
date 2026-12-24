package aviatorlab.filesystem;

/** PATH-021 (vulnerable + safe twin): Windows drive/UNC/ADS/trailing-dot/backslash variants. */
public class PlatformPathVariantService {
    public boolean isAllowedUnixOnly(String filename) {
        return filename != null && !filename.contains("../");
    }

    public static final class SafeControl {
        public String validatePortableName(String filename) {
            if (filename == null || filename.isBlank()) throw new IllegalArgumentException("Blank filename");
            if (filename.contains("/") || filename.contains("\\") || filename.contains(":") || filename.contains("\0")) {
                throw new IllegalArgumentException("Forbidden platform path character in filename");
            }
            if (filename.endsWith(".") || filename.endsWith(" ") || filename.contains("..")) {
                throw new IllegalArgumentException("Forbidden trailing dot/space or traversal");
            }
            if (!filename.matches("[A-Za-z0-9._-]{1,64}")) {
                throw new IllegalArgumentException("Filename fails portable allowlist");
            }
            return filename;
        }
    }
}
