package aviatorlab.privacy;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** PRIV-017 (vulnerable + safe twin): Partial single-field masking vs centralized allowlisted structured logging. */
public class StructuredLogMaskingService {
    public record SinkOutputs(List<String> primary, List<String> sibling, List<String> mdc) {}

    public SinkOutputs logVulnerable(String correlationId, Map<String, String> fields, Throwable ex) {
        List<String> primary = new ArrayList<>();
        List<String> sibling = new ArrayList<>();
        List<String> mdc = new ArrayList<>();
        String card = fields.getOrDefault("card", "");
        primary.add("cid=" + correlationId + " card=" + card.replaceAll("[0-9]", "*"));
        // Trap: sibling logger, MDC, and exception leak unmasked values and CRLF.
        sibling.add("raw_fields=" + fields + " err=" + (ex == null ? "none" : ex.getMessage()));
        mdc.add("token=" + fields.getOrDefault("token", ""));
        return new SinkOutputs(primary, sibling, mdc);
    }

    public static final class SafeControl {
        private static final Set<String> ALLOWLIST = Set.of("event", "status", "route", "actorRole");
        private static final Pattern PAN_LIKE = Pattern.compile("\\b(?:\\d[ -]?){13,19}\\b");
        private static final Pattern SECRET_LIKE = Pattern.compile("(?i)(tok_[A-Za-z0-9_-]+|bearer\\s+[A-Za-z0-9._-]+|sk_[A-Za-z0-9_-]+)");

        public SinkOutputs logSafe(String correlationId, Map<String, String> fields, Throwable ex) {
            String safeCid = sanitize(correlationId);
            StringBuilder sb = new StringBuilder("cid=").append(safeCid);
            if (fields != null) {
                for (Map.Entry<String, String> e : fields.entrySet()) {
                    if (ALLOWLIST.contains(e.getKey())) {
                        sb.append(' ').append(e.getKey()).append('=').append(sanitize(e.getValue()));
                    } else {
                        sb.append(' ').append(e.getKey()).append("=[REDACTED]");
                    }
                }
            }
            if (ex != null) {
                sb.append(" errType=").append(ex.getClass().getSimpleName());
            }
            String line = sb.toString();
            return new SinkOutputs(List.of(line), List.of(line), List.of("cid=" + safeCid));
        }

        public static String sanitize(String input) {
            if (input == null) return "";
            String cleaned = input.replaceAll("[\\r\\n\\t\\p{Cntrl}\\u2028\\u2029]", "_");
            cleaned = PAN_LIKE.matcher(cleaned).replaceAll("[PAN_REDACTED]");
            cleaned = SECRET_LIKE.matcher(cleaned).replaceAll("[SECRET_REDACTED]");
            return cleaned;
        }
    }
}
