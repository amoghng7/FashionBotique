package aviatorlab.filesystem;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;

/** PATH-022 (vulnerable + safe twin): symlink escape inside allowed root. */
public class SymlinkEscapeService {
    public String readFollowingLinks(Path baseDir, String relativeName) throws IOException {
        Path p = baseDir.resolve(relativeName).normalize();
        if (!p.startsWith(baseDir.normalize())) throw new SecurityException("Escape");
        return Files.readString(p, StandardCharsets.UTF_8); // Vulnerable: follows symlink outside root!
    }

    public static final class SafeControl {
        public String readRejectingSymlinks(Path baseDir, String relativeName) throws IOException {
            Path realRoot = baseDir.toRealPath();
            Path candidate = realRoot.resolve(relativeName).normalize();
            if (!candidate.startsWith(realRoot)) throw new SecurityException("Escape");
            Path cur = realRoot;
            for (Path part : realRoot.relativize(candidate)) {
                cur = cur.resolve(part);
                if (Files.isSymbolicLink(cur)) {
                    throw new SecurityException("Symbolic links forbidden: " + part);
                }
            }
            if (!Files.isRegularFile(candidate, LinkOption.NOFOLLOW_LINKS)) {
                throw new SecurityException("Target is not a regular file");
            }
            return Files.readString(candidate, StandardCharsets.UTF_8);
        }
    }
}
