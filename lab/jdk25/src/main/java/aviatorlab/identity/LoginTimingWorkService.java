package aviatorlab.identity;

import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/** AUTH-002 (vulnerable + safe twin): missing-user password verification timing/work gap. */
public class LoginTimingWorkService {
    public boolean verify(Map<String, String> userHashes, String user, String candidate, AtomicInteger workCounter) {
        String stored = userHashes.get(user);
        if (stored == null) {
            return false;
        }
        workCounter.incrementAndGet();
        return stored.equals("HASH:" + candidate);
    }

    public static final class SafeControl {
        private static final String DUMMY_HASH = "HASH:dummy-never-matches-000000";

        public boolean verify(Map<String, String> userHashes, String user, String candidate, AtomicInteger workCounter) {
            String stored = userHashes.get(user);
            boolean exists = stored != null;
            String target = exists ? stored : DUMMY_HASH;
            // Comparable verification work executes regardless of account presence.
            workCounter.incrementAndGet();
            String computed = "HASH:" + (candidate == null ? "" : candidate);
            return constantTimeEquals(target, computed) && exists;
        }

        private static boolean constantTimeEquals(String a, String b) {
            byte[] x = a.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            byte[] y = b.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            return java.security.MessageDigest.isEqual(x, y);
        }
    }
}
