package aviatorlab.harness.doubles;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Deterministic controllable clock for token expiry, replay, and rate-limit tests (FND-006).
 */
public final class FakeClock {
    private final AtomicReference<Instant> current;

    public FakeClock(Instant initial) {
        if (initial == null) {
            throw new IllegalArgumentException("Initial instant must not be null");
        }
        this.current = new AtomicReference<>(initial);
    }

    public static FakeClock defaultEpoch() {
        return new FakeClock(Instant.parse("2026-01-01T00:00:00Z"));
    }

    public Instant now() {
        return current.get();
    }

    public long currentTimeMillis() {
        return current.get().toEpochMilli();
    }

    public void advance(Duration duration) {
        current.updateAndGet(now -> now.plus(duration));
    }

    public void set(Instant instant) {
        current.set(instant);
    }
}
