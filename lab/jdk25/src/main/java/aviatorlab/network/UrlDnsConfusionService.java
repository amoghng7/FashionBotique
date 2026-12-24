package aviatorlab.network;

import java.net.InetAddress;
import java.net.URI;
import java.util.List;

/** SSRF-030 (vulnerable + safe twin): URL parser confusion, multi-address DNS, and rebinding. */
public class UrlDnsConfusionService {
    public boolean isAllowedFirstIpOnly(String rawUrl, List<String> resolvedIps) {
        return !resolvedIps.isEmpty() && !resolvedIps.get(0).startsWith("127.");
    }

    public static final class SafeControl {
        public void validateAllResolvedAddresses(String rawUrl, List<String> resolvedIps) throws Exception {
            URI uri = URI.create(rawUrl);
            if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getUserInfo() != null || uri.getHost() == null) {
                throw new SecurityException("Unsafe or ambiguous URI: " + rawUrl);
            }
            String host = uri.getHost();
            if (host.endsWith(".") || host.contains("%")) {
                throw new SecurityException("Trailing dot or IPv6 zone rejected: " + host);
            }
            if (resolvedIps == null || resolvedIps.isEmpty()) {
                throw new SecurityException("No DNS resolution available");
            }
            for (String ip : resolvedIps) {
                InetAddress addr = InetAddress.getByName(ip);
                if (addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isSiteLocalAddress()
                        || addr.isAnyLocalAddress() || addr.isMulticastAddress()) {
                    throw new SecurityException("Blocked non-public resolved address: " + ip);
                }
            }
        }
    }
}
