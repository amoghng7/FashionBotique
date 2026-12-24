package aviatorlab.identity;

import java.util.Map;

/** AUTH-011 (vulnerable + safe twin): logout clears one attribute without invalidation. */
public class LogoutSessionService {
    public record SessionState(String id, boolean invalidated, Map<String, Object> attrs) {}

    public String logout(SessionState state) {
        // Vulnerable: removes user attribute only; session ID and role remain active.
        state.attrs().remove("user");
        return "";
    }

    public static final class SafeControl {
        public String logout(SessionState state) {
            state.attrs().clear();
            // Caller marks invalidated=true; emit expired deletion cookie header.
            return "SID=; Path=/app; Max-Age=0; HttpOnly; Secure; SameSite=Lax";
        }
    }
}
