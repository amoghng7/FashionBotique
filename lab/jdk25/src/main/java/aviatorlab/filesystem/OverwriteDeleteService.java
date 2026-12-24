package aviatorlab.filesystem;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Map;

/** PATH-025 (vulnerable + safe twin): arbitrary overwrite (REPLACE_EXISTING) and root deletion. */
public class OverwriteDeleteService {
    public void copyOverwrite(Path src, Path dst) throws IOException {
        Files.copy(src, dst, StandardCopyOption.REPLACE_EXISTING);
    }

    public static final class SafeControl {
        public void copyByIdNoReplace(Path src, String fileId, Map<String, Path> allowlistedTargets) throws IOException {
            Path dst = allowlistedTargets.get(fileId);
            if (dst == null) throw new SecurityException("Unknown file ID: " + fileId);
            if (Files.isSymbolicLink(dst)) throw new SecurityException("Symlink destination rejected");
            Files.copy(src, dst); // Fails if target exists (no REPLACE_EXISTING).
        }
    }
}
