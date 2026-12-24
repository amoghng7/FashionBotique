package aviatorlab.identity;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/** AUTH-015 (vulnerable + safe twin): backup-code replay and recovery invalidation. */
public class BackupCodeService {
    private final Map<String, Set<String>> codes = new ConcurrentHashMap<>();

    public void register(String userId, Set<String> initial) {
        Set<String> set = ConcurrentHashMap.newKeySet();
        set.addAll(initial);
        codes.put(userId, set);
    }

    public boolean redeem(String userId, String code) {
        Set<String> set = codes.get(userId);
        return set != null && set.contains(code); // Vulnerable: never removes used code.
    }

    public static final class SafeControl {
        private final Map<String, Set<String>> hashedCodes = new ConcurrentHashMap<>();

        public void registerHashes(String userId, Set<String> hashes) {
            Set<String> set = ConcurrentHashMap.newKeySet();
            set.addAll(hashes);
            hashedCodes.put(userId, set);
        }

        public boolean redeemAtomically(String userId, String codeHash) {
            Set<String> set = hashedCodes.get(userId);
            return set != null && set.remove(codeHash);
        }

        public void revokeAllOnReset(String userId) {
            hashedCodes.remove(userId);
        }
    }
}
