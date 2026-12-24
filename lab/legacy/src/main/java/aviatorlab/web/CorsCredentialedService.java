package aviatorlab.web;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

/**
 * WEB-017 (vulnerable + safe twin): credentialed CORS origin reflection.
 * Java-1.5-style syntax (Servlet 2.5).
 */
public class CorsCredentialedService {
    // Harmless decoy comment: resp.setHeader("Access-Control-Allow-Origin", origin);

    public void applyCors(HttpServletRequest req, HttpServletResponse resp) {
        String origin = req.getHeader("Origin");
        if (origin != null) {
            resp.setHeader("Access-Control-Allow-Origin", origin);
            resp.setHeader("Access-Control-Allow-Credentials", "true");
        }
    }

    public static final class CorsCredentialedSafeControl {
        private static final Set ALLOWED_ORIGINS;
        static {
            Set s = new HashSet();
            s.add("https://app.fashionbotique.local");
            s.add("https://shop.fashionbotique.local");
            ALLOWED_ORIGINS = Collections.unmodifiableSet(s);
        }

        public void applyCors(HttpServletRequest req, HttpServletResponse resp) {
            String origin = req.getHeader("Origin");
            resp.addHeader("Vary", "Origin");
            if (origin != null && ALLOWED_ORIGINS.contains(origin)) {
                resp.setHeader("Access-Control-Allow-Origin", origin);
                resp.setHeader("Access-Control-Allow-Credentials", "true");
            }
        }
    }
}
