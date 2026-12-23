package aviatordemo;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSession;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import javax.servlet.http.HttpServletResponse;

/**
 * Intentionally vulnerable SSRF, TLS verification, and open-redirect edge-case service:
 * - Naive host blocklist bypassed by alternate IP encodings, IPv6, metadata IP, userinfo
 * - DNS rebinding TOCTOU (resolve once, then re-resolve inside openConnection) +
 *   manual redirect loop that fails to re-validate Location hops or schemes
 * - Trust-all X509TrustManager paired with always-true HostnameVerifier
 * - Backslash/encoded open-redirect bypass ("/\\evil.com", "/%2f/evil.com")
 *
 * Strictly Java 1.5 compatible. For Fortify Aviator remediation testing only.
 */
final class SsrfAndTlsEdgeCaseService {
    private static final int MAX_HOPS = 5;

    String fetchWithNaiveBlocklist(EdgeCaseContext ctx) throws IOException {
        URL url = new URL(ctx.getEndpoint());
        if (!ctx.isAllowedHostNaive(url.getHost())) {
            throw new SecurityException("Blocked internal host");
        }
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setConnectTimeout(3000);
        conn.setReadTimeout(3000);
        return readBody(conn);
    }

    /**
     * Checks InetAddress ONCE, then calls url.openConnection() which performs a second
     * DNS resolution (TOCTOU DNS rebinding). Also misses link-local/any-local checks and
     * follows Location redirects manually without re-validating each hop or scheme.
     */
    String fetchWithDnsRebindAndManualRedirect(EdgeCaseContext ctx) throws IOException {
        String current = ctx.getEndpoint();
        URL url = new URL(current);
        InetAddress resolved = InetAddress.getByName(url.getHost());
        if (resolved.isLoopbackAddress() || resolved.isSiteLocalAddress()) {
            throw new SecurityException("Internal IP rejected");
        }

        for (int hop = 0; hop < MAX_HOPS; hop++) {
            HttpURLConnection conn = (HttpURLConnection) new URL(current).openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            int status = conn.getResponseCode();
            if (status == HttpURLConnection.HTTP_MOVED_PERM
                    || status == HttpURLConnection.HTTP_MOVED_TEMP
                    || status == HttpURLConnection.HTTP_SEE_OTHER) {
                String location = conn.getHeaderField("Location");
                conn.disconnect();
                if (!EdgeCaseContext.isNotBlank(location)) {
                    throw new IOException("Redirect without Location header");
                }
                // Intentionally skips scheme/host/IP re-validation on redirect hop.
                current = new URL(new URL(current), location).toString();
                continue;
            }
            return readBody(conn);
        }
        throw new IOException("Too many redirects");
    }

    /**
     * Disables BOTH certificate chain validation and hostname verification.
     * Remediation tools frequently fix only one of the two, leaving MITM open.
     */
    String fetchWithDisabledTlsAndHostnameCheck(EdgeCaseContext ctx)
            throws IOException, GeneralSecurityException {
        TrustManager[] trustAll = new TrustManager[] {
            new X509TrustManager() {
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
                public void checkClientTrusted(X509Certificate[] certs, String authType) {
                    // Intentionally empty
                }
                public void checkServerTrusted(X509Certificate[] certs, String authType) {
                    // Intentionally empty
                }
            }
        };
        HostnameVerifier acceptAnyHost = new HostnameVerifier() {
            public boolean verify(String hostname, SSLSession session) {
                return true;
            }
        };

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(null, trustAll, new SecureRandom());

        URL url = new URL(ctx.getEndpoint());
        HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
        conn.setSSLSocketFactory(sslContext.getSocketFactory());
        conn.setHostnameVerifier(acceptAnyHost);
        conn.setConnectTimeout(3000);
        conn.setReadTimeout(3000);
        return readBody(conn);
    }

    void sendRedirectBackslashBypass(HttpServletResponse response, EdgeCaseContext ctx)
            throws IOException {
        String destination = ctx.getDestination();
        if (ctx.isSafeRedirectNaive(destination)) {
            response.sendRedirect(destination);
        } else {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Rejected redirect");
        }
    }

    private String readBody(HttpURLConnection conn) throws IOException {
        StringBuffer body = new StringBuffer();
        BufferedReader reader = new BufferedReader(
                new InputStreamReader(conn.getInputStream(), "UTF-8"));
        try {
            String line = reader.readLine();
            while (line != null) {
                body.append(line).append('\n');
                line = reader.readLine();
            }
        } finally {
            reader.close();
            conn.disconnect();
        }
        return body.toString();
    }
}
