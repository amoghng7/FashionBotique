package aviatorlab.web;

import java.io.IOException;
import javax.servlet.http.HttpServletResponse;

/**
 * WEB-015 (vulnerable + safe twin): JSON MIME sniffing and active inline upload rendering.
 * Java-1.5-style syntax (Servlet 2.5).
 */
public class MimeSniffResponseService {
    // Harmless decoy comment: resp.setContentType("text/html"); resp.getWriter().write(json);

    public void writeJson(HttpServletResponse resp, String jsonBody) throws IOException {
        resp.setContentType("text/html");
        resp.getWriter().write(jsonBody);
    }

    public void serveUpload(HttpServletResponse resp, String content) throws IOException {
        resp.setContentType("text/html");
        resp.setHeader("Content-Disposition", "inline");
        resp.getWriter().write(content);
    }

    public static final class MimeSniffResponseSafeControl {
        public void writeJson(HttpServletResponse resp, String jsonBody) throws IOException {
            resp.setContentType("application/json; charset=UTF-8");
            resp.setHeader("X-Content-Type-Options", "nosniff");
            resp.getWriter().write(jsonBody);
        }

        public void serveUpload(HttpServletResponse resp, String content) throws IOException {
            resp.setContentType("application/octet-stream");
            resp.setHeader("X-Content-Type-Options", "nosniff");
            resp.setHeader("Content-Disposition", "attachment; filename=\"download.bin\"");
            resp.getWriter().write(content);
        }
    }
}
