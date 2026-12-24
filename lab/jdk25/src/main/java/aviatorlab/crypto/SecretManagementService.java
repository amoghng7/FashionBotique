package aviatorlab.crypto;

import java.util.Map;

/** CRY-013 (vulnerable + safe twin): Hardcoded synthetic secret fallbacks vs centralized fail-closed secret resolver. */
public class SecretManagementService {
    private static final String FAKE_DEFAULT_API_KEY = "SYNTHETIC-FAKE-LAB-API-KEY-DO-NOT-USE-0001";
    private static final String FAKE_DEFAULT_KEYSTORE_PW = "SYNTHETIC-KEYSTORE-PASS-NOT-REAL";

    public String getApiKeyWithFallback(Map<String, String> env) {
        String val = env == null ? null : env.get("APP_API_KEY");
        return (val == null || val.isBlank()) ? FAKE_DEFAULT_API_KEY : val;
    }

    public String getKeystorePasswordFallback(Map<String, String> env) {
        String val = env == null ? null : env.get("KEYSTORE_PASSWORD");
        return (val == null || val.isBlank()) ? FAKE_DEFAULT_KEYSTORE_PW : val;
    }

    public static final class SafeControl {
        /** Public non-secret identifier retained unchanged (safe twin). */
        public static final String CATALOG_REGION = "in-west";

        public String resolveRequiredSecret(Map<String, String> secretStore, String name) {
            if (secretStore == null || name == null || name.isBlank()) {
                throw new SecurityException("Secret reference missing: " + name);
            }
            String val = secretStore.get(name);
            if (val == null || val.isBlank() || val.startsWith("${") || val.contains("DO-NOT-USE")
                    || val.contains("NOT-REAL")) {
                throw new SecurityException("Unconfigured or placeholder secret rejected: " + name);
            }
            return val;
        }

        public String rotateSecret(Map<String, String> mutableStore, String name, String newValue) {
            if (newValue == null || newValue.length() < 16) {
                throw new SecurityException("Rotated secret does not meet minimum length");
            }
            mutableStore.put(name, newValue);
            return resolveRequiredSecret(mutableStore, name);
        }

        public String getPublicCatalogRegion() {
            return CATALOG_REGION;
        }
    }
}
