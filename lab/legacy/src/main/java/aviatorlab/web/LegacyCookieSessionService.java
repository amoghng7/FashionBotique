package aviatorlab.web;

import javax.servlet.http.HttpServletResponse;

/**
 * WEB-024 (vulnerable + safe twin): Servlet 2.5 cookie attributes (SameSite=None without Secure,
 * broad Domain) and session ID encodeURL rewriting leakage.
 * Java-1.5-style syntax (Servlet 2.5 — no Cookie.setHttpOnly API).
 */
public class LegacyCookieSessionService {
    // Harmless decoy comment: resp.addHeader("Set-Cookie", "SID=" + sid + "; Domain=.example.local; SameSite=None");

    public String issueSessionAndLink(HttpServletResponse resp, String sessionId, String path) {
        resp.addHeader("Set-Cookie", "SID=" + sessionId + "; Domain=.fashionbotique.local; Path=/; SameSite=None");
        return resp.encodeURL(path);
    }

    public static final class LegacyCookieSessionSafeControl {
        public String issueSessionAndLink(HttpServletResponse resp, String sessionId, String path) {
            if (sessionId == null || !sessionId.matches("[A-Za-z0-9_-]{16,128}")) {
                throw new IllegalArgumentException("Invalid session identifier format");
            }
            // Manual Servlet 2.5 header: host-only (no Domain), HttpOnly, Secure, SameSite=Lax
            resp.addHeader("Set-Cookie", "SID=" + sessionId + "; Path=/app; HttpOnly; Secure; SameSite=Lax");
            if (path == null || !path.startsWith("/") || path.startsWith("//") || path.indexOf(';') >= 0) {
                throw new IllegalArgumentException("Invalid application path");
            }
            // Refuse encodeURL session-ID rewriting in URLs
            return path;
        }
    }
}
