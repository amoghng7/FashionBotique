package aviatorlab.identity;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** AUTH-007 (vulnerable + safe twin): reset token not bound to user/purpose. */
public class ResetTokenBindingService {
    private final Map<String, String> validTokens = new ConcurrentHashMap<>();

    public void issue(String token, String userId, String purpose) {
        validTokens.put(token, userId + "|" + purpose);
    }

    public boolean verifyForReset(String token, String requestedUser) {
        // Vulnerable: ignores bound userId and purpose.
        return validTokens.containsKey(token);
    }

    public static final class SafeControl {
        private record BoundToken(String userId, String purpose) {}
        private final Map<String, BoundToken> bound = new ConcurrentHashMap<>();

        public void issue(String tokenHash, String userId, String purpose) {
            bound.put(tokenHash, new BoundToken(userId, purpose));
        }

        public boolean consumeForPurpose(String tokenHash, String expectedUser, String expectedPurpose) {
            final boolean[] ok = {false};
            bound.computeIfPresent(tokenHash, (k, rec) -> {
                if (rec.userId().equals(expectedUser) && rec.purpose().equals(expectedPurpose)) {
                    ok[0] = true;
                    return null;
                }
                return rec;
            });
            return ok[0];
        }
    }
}
