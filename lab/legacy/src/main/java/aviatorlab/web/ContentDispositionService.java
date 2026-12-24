package aviatorlab.web;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import javax.servlet.http.HttpServletResponse;

/**
 * WEB-016 (vulnerable + safe twin): Content-Disposition filename header injection.
 * Java-1.5-style syntax (Servlet 2.5).
 */
public class ContentDispositionService {
    // Harmless decoy comment: resp.setHeader("Content-Disposition", "attachment; filename=\"" + name + "\"");

    public void applyDownloadHeader(HttpServletResponse resp, String originalFilename) {
        String cleaned = originalFilename == null ? "file" : originalFilename.replace("\"", "");
        resp.setHeader("Content-Disposition", "attachment; filename=\"" + cleaned + "\"");
    }

    public static final class ContentDispositionSafeControl {
        public void applyDownloadHeader(HttpServletResponse resp, String storageId, String displayName)
                throws UnsupportedEncodingException {
            if (storageId == null || !storageId.matches("[A-Za-z0-9_-]{1,64}")) {
                throw new IllegalArgumentException("Invalid storage ID");
            }
            if (displayName != null) {
                for (int i = 0; i < displayName.length(); i++) {
                    char c = displayName.charAt(i);
                    if (c == '\r' || c == '\n' || c < 0x20 || c == 0x7F) {
                        throw new IllegalArgumentException("Control character rejected in filename");
                    }
                }
            }
            String safeAscii = storageId + ".bin";
            String encoded = URLEncoder.encode(displayName == null ? safeAscii : displayName, "UTF-8").replace("+", "%20");
            resp.setHeader("X-Content-Type-Options", "nosniff");
            resp.setHeader("Content-Disposition", "attachment; filename=\"" + safeAscii + "\"; filename*=UTF-8''" + encoded);
        }
    }
}
