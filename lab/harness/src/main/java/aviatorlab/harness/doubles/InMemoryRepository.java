package aviatorlab.harness.doubles;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/**
 * Generic thread-safe in-memory repository with snapshot/rollback helpers
 * for deterministic user, order, and token state tests (FND-006).
 */
public final class InMemoryRepository<K, V> {
    private final Map<K, V> store = new LinkedHashMap<>();

    public synchronized void put(K key, V value) {
        store.put(key, value);
    }

    public synchronized Optional<V> get(K key) {
        return Optional.ofNullable(store.get(key));
    }

    public synchronized boolean exists(K key) {
        return store.containsKey(key);
    }

    public synchronized Optional<V> remove(K key) {
        return Optional.ofNullable(store.remove(key));
    }

    public synchronized V computeIfPresent(K key, Function<V, V> updater) {
        V current = store.get(key);
        if (current == null) {
            return null;
        }
        V updated = updater.apply(current);
        store.put(key, updated);
        return updated;
    }

    public synchronized List<V> values() {
        return Collections.unmodifiableList(new ArrayList<>(store.values()));
    }

    public synchronized int size() {
        return store.size();
    }

    public synchronized Map<K, V> snapshot() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(store));
    }

    public synchronized void restore(Map<K, V> snapshot) {
        store.clear();
        store.putAll(snapshot);
    }

    public synchronized void clear() {
        store.clear();
    }
}
