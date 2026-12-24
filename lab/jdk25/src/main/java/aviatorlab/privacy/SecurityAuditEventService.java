package aviatorlab.privacy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** PRIV-019 (vulnerable + safe twin): Missing/secret-leaking audit trail vs tamper-evident structured security events. */
public class SecurityAuditEventService {
    public final List<String> rawLogs = new ArrayList<>();

    public void recordSilent(String actor, String action, String target, String secret) {
        // Vulnerable: emits nothing for security-sensitive actions.
    }

    public void recordVerboseLeak(String actor, String action, String target, String secret) {
        rawLogs.add("actor=" + actor + " action=" + action + " target=" + target + " secret=" + secret);
    }

    public static final class SafeControl {
        public record AuditEvent(
                String timestamp,
                String actor,
                String action,
                String target,
                String result,
                String correlationId,
                String prevHash,
                String eventHash) {}

        private final List<AuditEvent> chain = new ArrayList<>();
        private String lastHash = "0".repeat(64);

        public synchronized AuditEvent emit(
                Instant now, String actor, String action, String target, String result, String correlationId)
                throws Exception {
            String ts = now.toString();
            String safeActor = clean(actor);
            String safeAction = clean(action);
            String safeTarget = clean(target);
            String safeResult = clean(result);
            String safeCid = clean(correlationId);
            String payload = lastHash + "|" + ts + "|" + safeActor + "|" + safeAction + "|"
                    + safeTarget + "|" + safeResult + "|" + safeCid;
            String hash = HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(payload.getBytes(StandardCharsets.UTF_8)));
            AuditEvent ev = new AuditEvent(ts, safeActor, safeAction, safeTarget, safeResult, safeCid, lastHash, hash);
            chain.add(ev);
            lastHash = hash;
            return ev;
        }

        public synchronized List<AuditEvent> events() {
            return List.copyOf(chain);
        }

        public synchronized boolean verifyChain() throws Exception {
            String expectedPrev = "0".repeat(64);
            for (AuditEvent ev : chain) {
                if (!expectedPrev.equals(ev.prevHash())) return false;
                String payload = ev.prevHash() + "|" + ev.timestamp() + "|" + ev.actor() + "|" + ev.action()
                        + "|" + ev.target() + "|" + ev.result() + "|" + ev.correlationId();
                String recomputed = HexFormat.of().formatHex(
                        MessageDigest.getInstance("SHA-256").digest(payload.getBytes(StandardCharsets.UTF_8)));
                if (!recomputed.equals(ev.eventHash())) return false;
                expectedPrev = ev.eventHash();
            }
            return true;
        }

        private static String clean(String v) {
            return StructuredLogMaskingService.SafeControl.sanitize(v);
        }
    }
}
