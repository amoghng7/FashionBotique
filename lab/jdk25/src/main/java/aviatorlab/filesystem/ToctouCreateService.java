package aviatorlab.filesystem;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** PATH-023 (vulnerable + safe twin): canonical-check-to-file-use race (TOCTOU). */
public class ToctouCreateService {
    public void writeNonAtomic(Path target, String content) throws IOException {
        if (!Files.exists(target)) {
            Files.writeString(target, content, StandardCharsets.UTF_8); // Vulnerable: non-atomic check-then-write.
        }
    }

    public static final class SafeControl {
        public void writeAtomicCreateNew(Path target, String content) throws IOException {
            if (Files.isSymbolicLink(target)) {
                throw new SecurityException("Symlink target forbidden");
            }
            Files.write(target, content.getBytes(StandardCharsets.UTF_8),
                    StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
        }
    }
}
