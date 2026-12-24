package aviatorlab.authorization;

import java.util.Set;

/** AUTHZ-027 (vulnerable + safe twin): request-derived roles and fail-open negative check. */
public class RoleDerivationAuthzService {
    public boolean canDelete(String sessionRole, String xRoleHeader) {
        String effective = (xRoleHeader != null && !xRoleHeader.isBlank()) ? xRoleHeader : sessionRole;
        return !"USER".equalsIgnoreCase(effective); // Vulnerable: trusts X-Role and fails open!
    }

    public static final class SafeControl {
        private static final Set<String> ALLOWED_DELETE_ROLES = Set.of("ADMIN", "CATALOG_MANAGER");

        public boolean canDelete(String serverSideRole, String xRoleHeader) {
            // Completely ignores client X-Role header; positive allowlist, default deny.
            return serverSideRole != null && ALLOWED_DELETE_ROLES.contains(serverSideRole);
        }
    }
}
