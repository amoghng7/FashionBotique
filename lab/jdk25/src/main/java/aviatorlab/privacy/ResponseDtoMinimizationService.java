package aviatorlab.privacy;

import java.util.LinkedHashMap;
import java.util.Map;

/** PRIV-018 (vulnerable + safe twin): Over-exposing internal entity fields vs explicit role-scoped DTO projection. */
public class ResponseDtoMinimizationService {
    public record AccountEntity(
            String userId,
            String displayName,
            String role,
            String status,
            String passwordHash,
            String ssnLast4,
            int tokenVersion,
            String internalFlags) {}

    public Map<String, Object> serializeEntityVulnerable(AccountEntity entity) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("userId", entity.userId());
        m.put("displayName", entity.displayName());
        m.put("role", entity.role());
        m.put("status", entity.status());
        m.put("passwordHash", entity.passwordHash());
        m.put("ssnLast4", entity.ssnLast4());
        m.put("tokenVersion", entity.tokenVersion());
        m.put("internalFlags", entity.internalFlags());
        return m;
    }

    public static final class SafeControl {
        public Map<String, Object> publicProfileDto(AccountEntity entity) {
            return Map.of(
                    "userId", entity.userId(),
                    "displayName", entity.displayName()
            );
        }

        public Map<String, Object> adminSummaryDto(AccountEntity entity) {
            return Map.of(
                    "userId", entity.userId(),
                    "displayName", entity.displayName(),
                    "role", entity.role(),
                    "status", entity.status()
            );
        }
    }
}
