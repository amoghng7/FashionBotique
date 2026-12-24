package aviatorlab.commerce;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** BIZ-030 (vulnerable + safe twin): payment callback substitution and replay. */
public class PaymentCallbackService {
    public boolean acceptCallback(String orderId, long amountCents, String eventId, String signature) {
        // Vulnerable: accepts callback without verifying full HMAC, expected order/amount, or event replay.
        return signature != null && !signature.isBlank();
    }

    public static final class SafeControl {
        private final byte[] secret;
        private final Set<String> seenEvents = ConcurrentHashMap.newKeySet();

        public SafeControl(byte[] secret) {
            this.secret = secret.clone();
        }

        public String sign(String eventId, String orderId, long amountCents, String currency) throws Exception {
            String canonical = eventId + "|" + orderId + "|" + amountCents + "|" + currency;
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8)));
        }

        public boolean acceptCallback(
                String eventId, String orderId, long amountCents, String currency,
                String expectedOrderId, long expectedAmountCents, String expectedCurrency,
                String providedSig) throws Exception {
            if (!orderId.equals(expectedOrderId) || amountCents != expectedAmountCents || !currency.equals(expectedCurrency)) {
                return false;
            }
            String expectedSig = sign(eventId, orderId, amountCents, currency);
            boolean sigOk = MessageDigest.isEqual(
                    expectedSig.getBytes(StandardCharsets.UTF_8),
                    (providedSig == null ? "" : providedSig).getBytes(StandardCharsets.UTF_8));
            if (!sigOk) {
                return false;
            }
            return seenEvents.add(eventId); // Atomic dedup against replay.
        }
    }
}
