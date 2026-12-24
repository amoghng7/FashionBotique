package aviatorlab.identity;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** AUTH-006 (vulnerable + safe twin): reset-token replay and expiry. */
public class ResetTokenLifecycleService {
    private final Map<String, String> tokens = new ConcurrentHashMap<>();

    public void issue(String token, String userId) {
        tokens.put(token, userId);
    }

    public String redeem(String token, Instant now) {
        // Vulnerable: never checks expiry or consumes token (allows unlimited replay).
        return tokens.get(token);
    }

    public static final class SafeControl {
        private record TokenRecord(String userId, Instant expiresAt, boolean used) {}
        private final Map<String, TokenRecord> records = new ConcurrentHashMap<>();

        public void issue(String tokenHash, String userId, Instant expiresAt) {
            records.put(tokenHash, new TokenRecord(userId, expiresAt, false));
        }

        public String redeemAtomically(String tokenHash, Instant now) {
            final String[] redeemedUser = {null};
            records.computeIfPresent(tokenHash, (k, rec) -> {
                if (rec.used() || !now.isBefore(rec.expiresAt())) {
                    return rec;
                }
                redeemedUser[0] = rec.userId();
                return new TokenRecord(rec.userId(), rec.expiresAt(), true);
            });
            if (redeemedUser[0] != null) {
                String uid = redeemedUser[0];
                records.entrySet().removeIf(e -> uid.equals(e.getValue().userId()));
            }
            return redeemedUser[0];
        }
    }
}
