package aviatorlab.identity;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** AUTH-009 (vulnerable + safe twin): existing sessions survive password reset. */
public class PasswordResetRevocationService {
    public void resetPassword(Map<String, Set<String>> userSessions, String userId, String currentSession) {
        // Vulnerable: revokes only current session, leaving other devices authenticated.
        Set<String> sessions = userSessions.get(userId);
        if (sessions != null) {
            sessions.remove(currentSession);
        }
    }

    public static final class SafeControl {
        public void resetPassword(Map<String, Set<String>> userSessions, Map<String, Set<String>> recoveryTokens, String userId) {
            Set<String> sessions = userSessions.get(userId);
            if (sessions != null) {
                sessions.clear();
            }
            Set<String> tokens = recoveryTokens.get(userId);
            if (tokens != null) {
                tokens.clear();
            }
        }
    }
}
