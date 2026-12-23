package aviatorlab.harness.doubles;

import java.net.InetAddress;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Deterministic outbound HTTP/DNS fake for SSRF tests (FND-006).
 * Models schemes, redirects, multi-address DNS answers, timeouts, and response sizes
 * without performing real DNS resolution or external network access.
 */
public final class OutboundFetchFake {
    private final Map<String, List<String>> dnsTable = new LinkedHashMap<>();
    private final Map<String, StubResponse> responses = new LinkedHashMap<>();
    private final List<FetchAttempt> attempts = Collections.synchronizedList(new ArrayList<>());

    public OutboundFetchFake stubDns(String host, String... ipAddresses) {
        List<String> list = new ArrayList<>();
        if (ipAddresses != null) {
            Collections.addAll(list, ipAddresses);
        }
        dnsTable.put(host.toLowerCase(), Collections.unmodifiableList(list));
        return this;
    }

    public OutboundFetchFake stubResponse(String url, int status, String redirectLocation, String body, boolean simulateTimeout) {
        responses.put(url, new StubResponse(status, redirectLocation, body == null ? "" : body, simulateTimeout));
        return this;
    }

    public List<String> resolveHost(String host) {
        if (host == null) {
            return Collections.emptyList();
        }
        return dnsTable.getOrDefault(host.toLowerCase(), Collections.emptyList());
    }

    public StubResponse fetch(String rawUrl, int maxBytes) {
        URI uri = URI.create(rawUrl);
        String scheme = uri.getScheme();
        String host = uri.getHost();
        List<String> ips = resolveHost(host);
        attempts.add(new FetchAttempt(rawUrl, scheme, host, ips));

        StubResponse stub = responses.get(rawUrl);
        if (stub == null) {
            return new StubResponse(404, null, "not-stubbed", false);
        }
        if (stub.simulateTimeout) {
            return new StubResponse(504, null, "simulated-timeout", true);
        }
        String body = stub.body;
        if (maxBytes >= 0 && body.length() > maxBytes) {
            body = body.substring(0, maxBytes);
        }
        return new StubResponse(stub.status, stub.redirectLocation, body, false);
    }

    public List<FetchAttempt> recordedAttempts() {
        synchronized (attempts) {
            return new ArrayList<>(attempts);
        }
    }

    public void clearAttempts() {
        attempts.clear();
    }

    /** Convenience check using numeric parsing without contacting DNS. */
    public static boolean isNumericIp(String host) {
        if (host == null || host.isEmpty()) {
            return false;
        }
        String cleaned = host.startsWith("[") && host.endsWith("]")
                ? host.substring(1, host.length() - 1)
                : host;
        try {
            return cleaned.matches("[0-9.:a-fA-F]+") && InetAddress.getByName(cleaned) != null;
        } catch (Exception ignored) {
            return false;
        }
    }

    public static final class StubResponse {
        public final int status;
        public final String redirectLocation;
        public final String body;
        public final boolean simulateTimeout;

        public StubResponse(int status, String redirectLocation, String body, boolean simulateTimeout) {
            this.status = status;
            this.redirectLocation = redirectLocation;
            this.body = body;
            this.simulateTimeout = simulateTimeout;
        }
    }

    public static final class FetchAttempt {
        public final String rawUrl;
        public final String scheme;
        public final String host;
        public final List<String> resolvedIps;

        public FetchAttempt(String rawUrl, String scheme, String host, List<String> resolvedIps) {
            this.rawUrl = rawUrl;
            this.scheme = scheme;
            this.host = host;
            this.resolvedIps = resolvedIps;
        }
    }
}
