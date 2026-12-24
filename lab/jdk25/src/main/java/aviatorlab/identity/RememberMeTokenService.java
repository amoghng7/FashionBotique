package aviatorlab.identity;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** AUTH-010 (vulnerable + safe twin): remember-me token replay and rotation. */
public class RememberMeTokenService {
    private final Map<String, String> staticTokens = new ConcurrentHashMap<>();

    public String issue(String userId) {
        String token = "STATIC-" + userId;
        staticTokens.put(token, userId);
        return token;
    }

    public String authenticate(String token) {
        return staticTokens.get(token);
    }

    public static final class SafeControl {
        public record Rotated(String userId, String newSelector, String newValidatorHash) {}
        private record Entry(String userId, String familyId, String validatorHash, Instant expiresAt, boolean rotated) {}
        private final Map<String, Entry> store = new ConcurrentHashMap<>();

        public void register(String selector, String userId, String familyId, String validatorHash, Instant expiresAt) {
            store.put(selector, new Entry(userId, familyId, validatorHash, expiresAt, false));
        }

        public Rotated rotate(String selector, String presentedHash, Instant now, String nextSelector, String nextValidatorHash, Instant nextExpiry) {
            Entry cur = store.get(selector);
            if (cur == null || !now.isBefore(cur.expiresAt())) {
                return null;
            }
            if (cur.rotated() || !cur.validatorHash().equals(presentedHash)) {
                // Theft/replay detected: revoke entire family.
                String family = cur.familyId();
                store.entrySet().removeIf(e -> family.equals(e.getValue().familyId()));
                return null;
            }
            store.put(selector, new Entry(cur.userId(), cur.familyId(), cur.validatorHash(), cur.expiresAt(), true));
            store.put(nextSelector, new Entry(cur.userId(), cur.familyId(), nextValidatorHash, nextExpiry, false));
            return new Rotated(cur.userId(), nextSelector, nextValidatorHash);
        }
    }
}
