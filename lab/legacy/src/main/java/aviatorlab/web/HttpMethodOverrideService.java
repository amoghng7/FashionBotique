package aviatorlab.web;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * WEB-025 (vulnerable + safe twin): state-changing GET delegating to POST and HTTP method override tampering.
 * Java-1.5-style syntax (Servlet 2.5).
 */
public class HttpMethodOverrideService {
    // Harmless decoy comment: if ("DELETE".equals(req.getHeader("X-HTTP-Method-Override")))

    public boolean processMutation(HttpServletRequest req, HttpServletResponse resp) {
        String method = req.getMethod();
        String override = req.getHeader("X-HTTP-Method-Override");
        // Vulnerable: treats GET or arbitrary X-HTTP-Method-Override as authorized mutation without CSRF check
        if ("GET".equalsIgnoreCase(method) || "POST".equalsIgnoreCase(method) || override != null) {
            resp.setStatus(200);
            return true;
        }
        resp.setStatus(405);
        return false;
    }

    public static final class HttpMethodOverrideSafeControl {
        public boolean processMutation(HttpServletRequest req, HttpServletResponse resp, String expectedCsrf) {
            if (req.getHeader("X-HTTP-Method-Override") != null) {
                resp.setStatus(400);
                return false;
            }
            if (!"POST".equalsIgnoreCase(req.getMethod())) {
                resp.setHeader("Allow", "POST");
                resp.setStatus(405);
                return false;
            }
            String token = req.getHeader("X-CSRF-Token");
            if (expectedCsrf == null || token == null || !expectedCsrf.equals(token)) {
                resp.setStatus(403);
                return false;
            }
            resp.setStatus(200);
            return true;
        }
    }
}
