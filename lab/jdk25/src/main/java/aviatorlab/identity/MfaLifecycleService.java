package aviatorlab.identity;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** AUTH-014 (vulnerable + safe twin): MFA brute force, expiry, and supersession. */
public class MfaLifecycleService {
    private final Map<String, String> userCode = new ConcurrentHashMap<>();

    public void issue(String userId, String code) {
        userCode.put(userId, code);
    }

    public boolean verify(String userId, String code, Instant now) {
        // Vulnerable: no attempt limit, no expiry, never consumes.
        return code.equals(userCode.get(userId));
    }

    public static final class SafeControl {
        private record Challenge(String codeHash, Instant expiresAt, int attempts, int maxAttempts, boolean consumed) {}
        private final Map<String, Challenge> challenges = new ConcurrentHashMap<>();

        public void issue(String userId, String codeHash, Instant expiresAt, int maxAttempts) {
            // Supersedes any previously issued code immediately.
            challenges.put(userId, new Challenge(codeHash, expiresAt, 0, maxAttempts, false));
        }

        public boolean verify(String userId, String presentedHash, Instant now) {
            final boolean[] ok = {false};
            challenges.computeIfPresent(userId, (k, c) -> {
                if (c.consumed() || !now.isBefore(c.expiresAt()) || c.attempts() >= c.maxAttempts()) {
                    return c;
                }
                if (c.codeHash().equals(presentedHash)) {
                    ok[0] = true;
                    return new Challenge(c.codeHash(), c.expiresAt(), c.attempts() + 1, c.maxAttempts(), true);
                }
                return new Challenge(c.codeHash(), c.expiresAt(), c.attempts() + 1, c.maxAttempts(), false);
            });
            return ok[0];
        }
    }
}
