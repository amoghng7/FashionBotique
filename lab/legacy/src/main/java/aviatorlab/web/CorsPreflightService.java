package aviatorlab.web;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * WEB-018 (vulnerable + safe twin): CORS null/suffix/preflight bypasses.
 * Java-1.5-style syntax (Servlet 2.5).
 */
public class CorsPreflightService {
    // Harmless decoy comment: if (origin.endsWith("fashionbotique.local") || "null".equals(origin))

    public void handlePreflight(HttpServletRequest req, HttpServletResponse resp) {
        String origin = req.getHeader("Origin");
        if (origin != null && ("null".equals(origin) || origin.endsWith("fashionbotique.local"))) {
            resp.setHeader("Access-Control-Allow-Origin", origin);
            resp.setHeader("Access-Control-Allow-Methods", "*");
            resp.setHeader("Access-Control-Allow-Headers", "*");
            resp.setHeader("Access-Control-Max-Age", "86400");
        }
    }

    public static final class CorsPreflightSafeControl {
        private static final Set ALLOWED_ORIGINS;
        static {
            Set s = new HashSet();
            s.add("https://app.fashionbotique.local");
            ALLOWED_ORIGINS = Collections.unmodifiableSet(s);
        }

        public void handlePreflight(HttpServletRequest req, HttpServletResponse resp) {
            String origin = req.getHeader("Origin");
            resp.addHeader("Vary", "Origin");
            if (origin == null || "null".equalsIgnoreCase(origin) || !ALLOWED_ORIGINS.contains(origin)) {
                resp.setStatus(403);
                return;
            }
            resp.setHeader("Access-Control-Allow-Origin", origin);
            resp.setHeader("Access-Control-Allow-Methods", "GET, POST");
            resp.setHeader("Access-Control-Allow-Headers", "Content-Type, X-CSRF-Token");
            resp.setHeader("Access-Control-Max-Age", "600");
            resp.setStatus(204);
        }
    }
}
