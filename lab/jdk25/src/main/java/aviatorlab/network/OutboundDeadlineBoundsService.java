package aviatorlab.network;

/** SSRF-032 (vulnerable + safe twin): missing outbound deadlines and response byte caps. */
public class OutboundDeadlineBoundsService {
    public String readFullBodyUnbounded(String body) {
        return body; // Vulnerable: buffers full response without byte/deadline caps.
    }

    public static final class SafeControl {
        private final int maxBytes;
        private final long maxLatencyMs;

        public SafeControl(int maxBytes, long maxLatencyMs) {
            this.maxBytes = maxBytes;
            this.maxLatencyMs = maxLatencyMs;
        }

        public String readBounded(String body, long simulatedLatencyMs) {
            if (simulatedLatencyMs > maxLatencyMs) {
                throw new IllegalStateException("Outbound deadline exceeded: " + simulatedLatencyMs + "ms");
            }
            if (body != null && body.length() > maxBytes) {
                throw new SecurityException("Outbound response exceeded max bytes: " + maxBytes);
            }
            return body == null ? "" : body;
        }
    }
}
