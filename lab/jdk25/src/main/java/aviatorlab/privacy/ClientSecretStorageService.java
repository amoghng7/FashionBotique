package aviatorlab.privacy;

import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/** PRIV-016 (vulnerable + safe twin): Sensitive token stored in HTML/localStorage/cacheable response. */
public class ClientSecretStorageService {
    public record RenderedResponse(String html, Map<String, String> headers, Map<String, String> localStorage) {}

    public RenderedResponse renderVulnerable(String userId, String syntheticToken) {
        String encoded = Base64.getEncoder().encodeToString(syntheticToken.getBytes());
        String html = "<!-- token=" + syntheticToken + " -->"
                + "<input type=\"hidden\" name=\"auth\" value=\"" + encoded + "\">"
                + "<script>localStorage.setItem('session_token','" + syntheticToken + "');</script>";
        return new RenderedResponse(
                html,
                Map.of("Cache-Control", "public, max-age=3600"),
                Map.of("session_token", syntheticToken)
        );
    }

    public static final class SafeControl {
        public RenderedResponse renderMinimalNoStore(String userId, String serverSessionRef, String publicTheme) {
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("Cache-Control", "no-store, private");
            headers.put("Pragma", "no-cache");
            String safeHtml = "<div data-user=\"" + escape(userId) + "\" data-theme=\"" + escape(publicTheme) + "\">ok</div>";
            // Only non-sensitive UI preference retained client-side.
            return new RenderedResponse(safeHtml, headers, Map.of("ui_theme", publicTheme));
        }

        private static String escape(String s) {
            if (s == null) return "";
            return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
        }
    }
}
