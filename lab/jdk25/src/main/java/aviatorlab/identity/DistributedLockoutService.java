package aviatorlab.identity;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** AUTH-004 (vulnerable + safe twin): permanent lockout and node-local counter. */
public class DistributedLockoutService {
    private final Map<String, Integer> localFailures = new ConcurrentHashMap<>();

    public boolean isLocked(String account, int maxFailures) {
        return localFailures.getOrDefault(account, 0) >= maxFailures;
    }

    public void recordFailure(String account) {
        localFailures.merge(account, 1, Integer::sum);
    }

    public static final class SharedExpiringStore {
        private record Bucket(int count, Instant expiresAt) {}
        private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();

        public void recordFailure(String key, Instant now, Duration window) {
            buckets.compute(key, (k, cur) -> {
                if (cur == null || !now.isBefore(cur.expiresAt())) {
                    return new Bucket(1, now.plus(window));
                }
                return new Bucket(cur.count() + 1, cur.expiresAt());
            });
        }

        public boolean isThrottled(String key, Instant now, int maxFailures) {
            Bucket cur = buckets.get(key);
            if (cur == null || !now.isBefore(cur.expiresAt())) {
                return false;
            }
            return cur.count() >= maxFailures;
        }

        public void reset(String key) {
            buckets.remove(key);
        }
    }
}
