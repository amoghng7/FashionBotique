package aviatorlab.harness.doubles;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;

/**
 * Isolated temporary filesystem fixture supporting sibling-prefix directories,
 * OS-gated symlink creation, and deterministic cleanup (FND-006).
 */
public final class TempFilesystemFixture implements AutoCloseable {
    private final Path root;
    private final Path baseDir;
    private final Path siblingDir;

    public TempFilesystemFixture(String prefix) throws IOException {
        this.root = Files.createTempDirectory(prefix == null ? "fb-lab-" : prefix);
        this.baseDir = Files.createDirectories(root.resolve("exports"));
        this.siblingDir = Files.createDirectories(root.resolve("exports-evil"));
    }

    public Path root() { return root; }
    public Path baseDir() { return baseDir; }
    public Path siblingDir() { return siblingDir; }

    public Path writeUtf8(Path relativeOrAbsolute, String content) throws IOException {
        Path target = relativeOrAbsolute.isAbsolute() ? relativeOrAbsolute : root.resolve(relativeOrAbsolute);
        if (target.getParent() != null) {
            Files.createDirectories(target.getParent());
        }
        Files.write(target, content.getBytes(StandardCharsets.UTF_8));
        return target;
    }

    /**
     * Attempts to create a symlink; returns false when the platform denies symlink creation
     * so callers can record an explicit OS skip rather than falsely reporting pass.
     */
    public boolean tryCreateSymlink(Path link, Path target) {
        try {
            if (link.getParent() != null) {
                Files.createDirectories(link.getParent());
            }
            Files.createSymbolicLink(link, target);
            return true;
        } catch (UnsupportedOperationException | IOException | SecurityException ignored) {
            return false;
        }
    }

    @Override
    public void close() throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        Files.walkFileTree(root, new SimpleFileVisitor<Path>() {
            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                Files.deleteIfExists(file);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult postVisitDirectory(Path dir, IOException exc) throws IOException {
                Files.deleteIfExists(dir);
                return FileVisitResult.CONTINUE;
            }
        });
    }
}
