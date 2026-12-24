package aviatorlab.filesystem;

import java.io.IOException;
import java.nio.file.LinkOption;
import java.nio.file.Path;

/** PATH-020 (vulnerable + safe twin): NIO relative normalize()/startsWith sibling prefix bypass. */
public class NioPathNormalizationService {
    public boolean isAllowedNaive(Path baseDir, Path target) {
        return target.normalize().toString().startsWith(baseDir.normalize().toString());
    }

    public static final class SafeControl {
        public Path resolveSafe(Path baseDir, String relativeEntry) throws IOException {
            Path realRoot = baseDir.toRealPath();
            Path candidate = realRoot.resolve(relativeEntry).normalize();
            if (!candidate.startsWith(realRoot)) {
                throw new SecurityException("Path escapes root: " + relativeEntry);
            }
            if (java.nio.file.Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) {
                Path realTarget = candidate.toRealPath();
                if (!realTarget.startsWith(realRoot)) {
                    throw new SecurityException("Resolved real path escapes root: " + relativeEntry);
                }
                return realTarget;
            }
            return candidate;
        }
    }
}
