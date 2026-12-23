package aviatorlab.harness.doubles;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Deterministic sequence generator for repeatable IDs and tokens in lab tests (FND-006).
 */
public final class DeterministicIdGenerator {
    private final String prefix;
    private final AtomicLong counter;

    public DeterministicIdGenerator(String prefix) {
        this(prefix, 1L);
    }

    public DeterministicIdGenerator(String prefix, long start) {
        this.prefix = prefix == null ? "id" : prefix;
        this.counter = new AtomicLong(start);
    }

    public String nextId() {
        return prefix + "-" + counter.getAndIncrement();
    }

    public void reset(long start) {
        counter.set(start);
    }
}
