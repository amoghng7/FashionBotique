package aviatorlab.identity;

import java.util.HashMap;
import java.util.Map;

/** AUTH-012 (vulnerable + safe twin): privilege change without session rotation. */
public class SessionRotationService {
    public record SessionView(String id, Map<String, Object> attrs) {}

    public SessionView elevateToAdmin(SessionView current, String newSessionId) {
        // Vulnerable: keeps pre-auth session ID on privilege elevation.
        current.attrs().put("role", "ADMIN");
        return current;
    }

    public static final class SafeControl {
        public SessionView elevateToAdmin(SessionView current, String newSessionId) {
            Map<String, Object> migrated = new HashMap<>();
            if (current.attrs().containsKey("theme")) {
                migrated.put("theme", current.attrs().get("theme"));
            }
            migrated.put("role", "ADMIN");
            current.attrs().clear();
            return new SessionView(newSessionId, migrated);
        }
    }
}
