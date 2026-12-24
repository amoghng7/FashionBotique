package aviatorlab.identity;

/** AUTH-005 (vulnerable + safe twin): Host/X-Forwarded-Host reset-link poisoning. */
public class ResetLinkHostService {
    public String buildResetUrl(String hostHeader, String forwardedHost, String token) {
        String host = (forwardedHost != null && !forwardedHost.isBlank()) ? forwardedHost : hostHeader;
        return "https://" + host + "/reset?token=" + token;
    }

    public static final class SafeControl {
        private final String fixedBaseUrl;

        public SafeControl(String fixedBaseUrl) {
            if (!fixedBaseUrl.startsWith("https://")) {
                throw new IllegalArgumentException("Public base URL must use HTTPS");
            }
            this.fixedBaseUrl = fixedBaseUrl.endsWith("/")
                    ? fixedBaseUrl.substring(0, fixedBaseUrl.length() - 1)
                    : fixedBaseUrl;
        }

        public String buildResetUrl(String hostHeader, String forwardedHost, String token) {
            if (token == null || !token.matches("[A-Za-z0-9_-]{16,128}")) {
                throw new IllegalArgumentException("Invalid token format");
            }
            return fixedBaseUrl + "/reset?token=" + token;
        }
    }
}
