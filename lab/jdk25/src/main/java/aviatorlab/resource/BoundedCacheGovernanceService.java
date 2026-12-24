package aviatorlab.resource;

import aviatorlab.harness.doubles.FakeClock;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** DOS-025 (vulnerable + safe twin): Unbounded ConcurrentHashMap vs LRU bounded TTL cache with per-principal quota. */
public class BoundedCacheGovernanceService {
    public final Map<String, String> unboundedCache = new ConcurrentHashMap<>();

    public void putUnbounded(String principal, String key, String value) {
        unboundedCache.put(principal + ":" + key, value);
    }

    public static final class SafeControl {
        private record CacheEntry(String principal, String value, long expiresAtMs) {}

        private final int maxEntries;
        private final int perPrincipalMax;
        private final long ttlMillis;
        private final FakeClock clock;
        private final LinkedHashMap<String, CacheEntry> lru = new LinkedHashMap<>(16, 0.75f, true);

        public SafeControl(int maxEntries, int perPrincipalMax, long ttlMillis, FakeClock clock) {
            this.maxEntries = maxEntries;
            this.perPrincipalMax = perPrincipalMax;
            this.ttlMillis = ttlMillis;
            this.clock = clock;
        }

        public synchronized void put(String principal, String key, String value) {
            if (principal == null || key == null || value == null) {
                throw new IllegalArgumentException("Null cache field rejected");
            }
            evictExpired();
            String compositeKey = principal + ":" + key;
            if (!lru.containsKey(compositeKey)) {
                long principalCount = lru.values().stream().filter(e -> e.principal().equals(principal)).count();
                if (principalCount >= perPrincipalMax) {
                    evictOldestForPrincipal(principal);
                }
                while (lru.size() >= maxEntries) {
                    Iterator<String> it = lru.keySet().iterator();
                    if (it.hasNext()) {
                        it.next();
                        it.remove();
                    }
                }
            }
            long nowMs = clock.now().toEpochMilli();
            lru.put(compositeKey, new CacheEntry(principal, value, nowMs + ttlMillis));
        }

        public synchronized String get(String principal, String key) {
            evictExpired();
            CacheEntry e = lru.get(principal + ":" + key);
            return e == null ? null : e.value();
        }

        public synchronized int size() {
            evictExpired();
            return lru.size();
        }

        private void evictExpired() {
            long nowMs = clock.now().toEpochMilli();
            lru.entrySet().removeIf(en -> en.getValue().expiresAtMs() <= nowMs);
        }

        private void evictOldestForPrincipal(String principal) {
            Iterator<Map.Entry<String, CacheEntry>> it = lru.entrySet().iterator();
            while (it.hasNext()) {
                if (it.next().getValue().principal().equals(principal)) {
                    it.remove();
                    return;
                }
            }
        }
    }
}
