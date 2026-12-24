package aviatorlab.network;

import java.net.URI;
import java.util.Set;

/** SSRF-029 (vulnerable + safe twin): HttpClient redirect target bypass (sync & async policy). */
public class HttpClientRedirectService {
    @FunctionalInterface public interface Fetcher { Hop fetch(String url); }
    public record Hop(int status, String location, String body) {}

    public Hop fetchFollowingRedirects(String initialUrl, Fetcher fetcher) {
        String cur = initialUrl;
        for (int i = 0; i < 5; i++) {
            Hop h = fetcher.fetch(cur);
            if (h.status() >= 300 && h.status() < 400 && h.location() != null) {
                cur = h.location(); // Vulnerable: follows redirects without revalidating hop!
                continue;
            }
            return h;
        }
        throw new IllegalStateException("Too many redirects");
    }

    public static final class SafeControl {
        private final Set<String> allowedHosts;
        public SafeControl(Set<String> allowedHosts) { this.allowedHosts = allowedHosts; }

        public Hop fetchWithPerHopPolicy(String initialUrl, Fetcher fetcher) {
            String cur = initialUrl;
            for (int i = 0; i < 3; i++) {
                URI uri = URI.create(cur);
                if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || !allowedHosts.contains(uri.getHost().toLowerCase())) {
                    throw new SecurityException("Blocked egress target: " + cur);
                }
                Hop h = fetcher.fetch(cur);
                if (h.status() >= 300 && h.status() < 400 && h.location() != null) {
                    cur = uri.resolve(h.location()).toString();
                    continue;
                }
                return h;
            }
            throw new SecurityException("Redirect cap exceeded");
        }
    }
}
