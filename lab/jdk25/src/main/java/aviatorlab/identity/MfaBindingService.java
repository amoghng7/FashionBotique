package aviatorlab.identity;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** AUTH-013 (vulnerable + safe twin): MFA code not bound to principal/session/action. */
public class MfaBindingService {
    private final Map<String, String> codes = new ConcurrentHashMap<>();

    public void issue(String userId, String sessionId, String action, String code) {
        codes.put(code, userId);
    }

    public boolean verify(String userId, String sessionId, String action, String code) {
        return codes.containsKey(code);
    }

    public static final class SafeControl {
        private record Pending(String userId, String sessionId, String action, String codeHash) {}
        private final Map<String, Pending> pending = new ConcurrentHashMap<>();

        public void issue(String txKey, String userId, String sessionId, String action, String codeHash) {
            pending.put(txKey, new Pending(userId, sessionId, action, codeHash));
        }

        public boolean verifyAndConsume(String txKey, String userId, String sessionId, String action, String presentedHash) {
            final boolean[] ok = {false};
            pending.computeIfPresent(txKey, (k, rec) -> {
                if (rec.userId().equals(userId)
                        && rec.sessionId().equals(sessionId)
                        && rec.action().equals(action)
                        && rec.codeHash().equals(presentedHash)) {
                    ok[0] = true;
                    return null;
                }
                return rec;
            });
            return ok[0];
        }
    }
}
