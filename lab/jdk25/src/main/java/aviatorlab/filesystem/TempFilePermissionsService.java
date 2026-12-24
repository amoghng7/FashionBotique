package aviatorlab.filesystem;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

/** PATH-024 (vulnerable + safe twin): predictable shared temp file & overly broad perms. */
public class TempFilePermissionsService {
    public Path createPredictableTemp(Path sharedDir, String name) throws IOException {
        Path p = sharedDir.resolve("tmp-" + name + ".dat");
        if (!Files.exists(p)) Files.createFile(p);
        return p;
    }

    public static final class SafeControl {
        public Path createPrivateTempFile(Path privateDir) throws IOException {
            Set<PosixFilePermission> perms = PosixFilePermissions.fromString("rw-------");
            return Files.createTempFile(privateDir, "fb-", ".tmp", PosixFilePermissions.asFileAttribute(perms));
        }
    }
}
