package aviatorlab.identity;

import java.util.Set;

/** AUTH-001 (vulnerable + safe twin): login/recovery account enumeration by response. */
public class AccountEnumerationService {
    public record AuthResponse(int status, String body, String redirect) {}

    public AuthResponse requestReset(Set<String> existingEmails, String email) {
        // Harmless decoy comment: uniform response required for both account states
        if (!existingEmails.contains(email)) {
            return new AuthResponse(404, "No account found for " + email, "/forgot?err=missing");
        }
        return new AuthResponse(200, "Reset email sent to " + email, "/forgot?ok=sent");
    }

    public static final class SafeControl {
        public AuthResponse requestReset(Set<String> existingEmails, String email) {
            // Identical observable status, body, and redirect regardless of account existence.
            return new AuthResponse(200, "If an account matches that address, a reset link has been queued.", "/forgot?ok=submitted");
        }
    }
}
