package aviatorlab.web;

import javax.servlet.http.HttpServletResponse;

/**
 * WEB-023 (vulnerable + safe twin): sensitive caching and Referrer-Policy leakage.
 * Java-1.5-style syntax (Servlet 2.5).
 */
public class CacheReferrerPolicyService {
    // Harmless decoy comment: resp.setHeader("Cache-Control", "public, max-age=3600");

    public void applySensitiveResponseHeaders(HttpServletResponse resp) {
        resp.setHeader("Cache-Control", "public, max-age=3600");
    }

    public static final class CacheReferrerPolicySafeControl {
        public void applySensitiveResponseHeaders(HttpServletResponse resp) {
            resp.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, private");
            resp.setHeader("Pragma", "no-cache");
            resp.setHeader("Expires", "0");
            resp.setHeader("Referrer-Policy", "no-referrer");
        }

        public void applyPublicAssetHeaders(HttpServletResponse resp) {
            resp.setHeader("Cache-Control", "public, max-age=86400");
        }
    }
}
