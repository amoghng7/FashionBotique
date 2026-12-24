package aviatorlab.commerce;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/** BIZ-032 (vulnerable + safe twin): idempotency key scope and unbounded batch work. */
public class IdempotencyBatchService {
    private final Map<String, String> globalKeys = new ConcurrentHashMap<>();

    public String executeUnsafe(String principal, String key, String payloadHash, List<String> items, Supplier<String> effect) {
        if (globalKeys.containsKey(key)) {
            return globalKeys.get(key);
        }
        String result = effect.get(); // Vulnerable: global key stored AFTER effect; ignores principal, fingerprint, and batch cap.
        globalKeys.put(key, result);
        return result;
    }

    public static final class SafeControl {
        private static final int MAX_BATCH = 25;
        private record Slot(String fingerprint, String result, boolean completed) {}
        private final Map<String, Slot> scoped = new ConcurrentHashMap<>();

        public String execute(String principal, String key, String payloadHash, List<String> items, Supplier<String> effect) {
            if (items == null || items.size() > MAX_BATCH) {
                throw new IllegalArgumentException("Batch exceeds cap of " + MAX_BATCH);
            }
            String scopedKey = principal + "|" + key;
            Slot reserved = new Slot(payloadHash, null, false);
            Slot existing = scoped.putIfAbsent(scopedKey, reserved);
            if (existing != null) {
                if (!existing.fingerprint().equals(payloadHash)) {
                    throw new IllegalStateException("Idempotency key reused with different payload");
                }
                return existing.completed() ? existing.result() : "IN_PROGRESS";
            }
            String out = effect.get();
            scoped.put(scopedKey, new Slot(payloadHash, out, true));
            return out;
        }
    }
}
