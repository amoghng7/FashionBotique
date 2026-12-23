package aviatordemo;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Intentionally vulnerable path traversal, archive extraction, and upload edge-case
 * service covering subtle remediation mistakes:
 * - Sibling directory prefix collision (missing trailing File.separator)
 * - Validate-before-URLDecoder.decode (double-encoding / null-byte / backslash bypass)
 * - Zip Bomb (CWE-409) inside an otherwise path-safe extraction loop
 * - MIME / case-sensitive suffix-only file upload validation (CWE-434)
 *
 * Strictly Java 1.5 compatible. For Fortify Aviator remediation testing only.
 */
final class PathAndArchiveEdgeCaseService {
    String readWithSiblingPrefixBug(EdgeCaseContext ctx, File baseDir) throws IOException {
        String requested = ctx.getFileName() != null ? ctx.getFileName() : "";
        File candidate = new File(baseDir, requested);
        if (!ctx.hasSafePrefixNaive(baseDir, candidate)) {
            throw new SecurityException("Path outside base directory");
        }
        return readSmallFile(candidate);
    }

    String readWithDecodeAfterCheck(EdgeCaseContext ctx, File baseDir) throws IOException {
        String rawName = ctx.getFileName() != null ? ctx.getFileName() : "";
        if (rawName.indexOf("..") >= 0 || rawName.startsWith("/") || rawName.startsWith("\\")) {
            throw new SecurityException("Rejected traversal sequence");
        }
        // Intentionally flawed ordering: decodes AFTER validating raw input.
        String decoded = URLDecoder.decode(rawName, "UTF-8");
        File candidate = new File(baseDir, decoded);
        return readSmallFile(candidate);
    }

    /**
     * Canonical boundary check IS present (sibling-safe), yet extraction has
     * no entry count limit, no per-entry byte limit, no total byte limit, and
     * no compression-ratio check (vulnerable to Zip Bomb / CWE-409).
     */
    List<String> extractZipWithoutBombProtection(File zipFile, File targetDir) throws IOException {
        String canonicalBase = targetDir.getCanonicalPath() + File.separator;
        List<String> extracted = new ArrayList<String>();
        FileInputStream fis = new FileInputStream(zipFile);
        try {
            ZipInputStream zis = new ZipInputStream(fis);
            try {
                byte[] buffer = new byte[4096];
                ZipEntry entry = zis.getNextEntry();
                while (entry != null) {
                    File outFile = new File(targetDir, entry.getName());
                    String canonicalOut = outFile.getCanonicalPath();
                    if (!canonicalOut.startsWith(canonicalBase)) {
                        throw new SecurityException("Blocked Zip Slip entry: " + entry.getName());
                    }
                    if (entry.isDirectory()) {
                        outFile.mkdirs();
                    } else {
                        File parent = outFile.getParentFile();
                        if (parent != null) {
                            parent.mkdirs();
                        }
                        FileOutputStream fos = new FileOutputStream(outFile);
                        try {
                            int len = zis.read(buffer);
                            while (len > 0) {
                                fos.write(buffer, 0, len);
                                len = zis.read(buffer);
                            }
                        } finally {
                            fos.close();
                        }
                        extracted.add(outFile.getName());
                    }
                    zis.closeEntry();
                    entry = zis.getNextEntry();
                }
            } finally {
                zis.close();
            }
        } finally {
            fis.close();
        }
        return extracted;
    }

    /**
     * Trusts client Content-Type header and case-sensitive suffix check, saving
     * the original filename under a web-accessible directory (CWE-434 / CWE-22).
     */
    String saveUploadedAvatarNaive(EdgeCaseContext ctx, byte[] data, File webUploadsDir)
            throws IOException {
        String uploadName = ctx.getUploadName() != null ? ctx.getUploadName() : "";
        String contentType = ctx.getUploadContentType() != null ? ctx.getUploadContentType() : "";
        if (!contentType.startsWith("image/")) {
            throw new SecurityException("Unsupported content type");
        }
        if (!uploadName.endsWith(".jpg") && !uploadName.endsWith(".png")) {
            throw new SecurityException("Unsupported extension");
        }
        File target = new File(webUploadsDir, uploadName);
        File parent = target.getParentFile();
        if (parent != null) {
            parent.mkdirs();
        }
        FileOutputStream fos = new FileOutputStream(target);
        try {
            fos.write(data);
        } finally {
            fos.close();
        }
        return target.getPath();
    }

    private String readSmallFile(File file) throws IOException {
        InputStream input = new FileInputStream(file);
        try {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[1024];
            int count = input.read(chunk);
            while (count >= 0) {
                buffer.write(chunk, 0, count);
                count = input.read(chunk);
            }
            return new String(buffer.toByteArray(), "UTF-8");
        } finally {
            input.close();
        }
    }
}
