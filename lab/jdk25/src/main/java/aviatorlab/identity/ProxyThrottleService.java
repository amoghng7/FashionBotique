package aviatorlab.identity;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** AUTH-003 (vulnerable + safe twin): spoofable X-Forwarded-For throttling. */
public class ProxyThrottleService {
    private final Map<String, Integer> counters = new ConcurrentHashMap<>();

    public boolean allowAttempt(String remoteAddr, String xForwardedFor, String account, int limit) {
        String clientIp = (xForwardedFor != null && !xForwardedFor.isBlank())
                ? xForwardedFor.split(",")[0].trim()
                : remoteAddr;
        int count = counters.merge(clientIp, 1, Integer::sum);
        return count <= limit;
    }

    public static final class SafeControl {
        private final Set<String> trustedProxies;
        private final Map<String, Integer> combinedCounters = new ConcurrentHashMap<>();

        public SafeControl(Set<String> trustedProxies) {
            this.trustedProxies = trustedProxies;
        }

        public boolean allowAttempt(String remoteAddr, String xForwardedFor, String account, int limit) {
            String effectiveIp = remoteAddr;
            if (trustedProxies.contains(remoteAddr) && xForwardedFor != null && !xForwardedFor.isBlank()) {
                String[] parts = xForwardedFor.split(",");
                effectiveIp = parts[parts.length - 1].trim();
            }
            String key = effectiveIp + "|" + (account == null ? "" : account.toLowerCase());
            int count = combinedCounters.merge(key, 1, Integer::sum);
            return count <= limit;
        }
    }
}
