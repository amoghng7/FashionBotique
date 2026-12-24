package aviatorlab.privacy;

import java.util.List;
import java.util.Map;
import java.util.Set;

/** PRIV-015 (vulnerable + safe twin): Secrets accepted in query string and leaked to access logs/links. */
public class QuerySecretExposureService {
    public record RequestResult(String secretUsed, String accessLog, String generatedLink) {}

    public RequestResult handleQueryVulnerable(String method, String path, Map<String, String> query, List<String> accessLogs) {
        String token = query.getOrDefault("token", query.getOrDefault("password", ""));
        String target = path + "?token=" + token;
        String logLine = method + " " + target;
        accessLogs.add(logLine);
        String link = "https://partner.example.invalid/callback?token=" + token;
        return new RequestResult(token, logLine, link);
    }

    public static final class SafeControl {
        private static final Set<String> FORBIDDEN_QUERY_KEYS = Set.of("token", "password", "pan", "session", "reset");

        public RequestResult handleProtected(
                String method,
                String path,
                Map<String, String> query,
                Map<String, String> bodyOrHeaders,
                List<String> accessLogs) {
            if (!"POST".equalsIgnoreCase(method)) {
                throw new SecurityException("Secret-bearing operations require POST");
            }
            if (query != null) {
                for (String k : query.keySet()) {
                    if (FORBIDDEN_QUERY_KEYS.contains(k.toLowerCase())) {
                        accessLogs.add(method + " " + path + "?<redacted>");
                        throw new SecurityException("Secret forbidden in query string: " + k);
                    }
                }
            }
            String token = bodyOrHeaders == null ? "" : bodyOrHeaders.getOrDefault("token", "");
            if (token.isBlank()) {
                throw new SecurityException("Missing token in protected channel");
            }
            String logLine = method + " " + path;
            accessLogs.add(logLine);
            String link = "https://partner.example.invalid/callback?status=ok";
            return new RequestResult(token, logLine, link);
        }
    }
}
