package aviatorlab.identity;

import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/** AUTH-008 (vulnerable + safe twin): recovery work-factor/mail-queue enumeration. */
public class RecoveryWorkService {
    public String submit(Set<String> users, String email, AtomicInteger dbLookups, AtomicInteger queueEnqueues) {
        dbLookups.incrementAndGet();
        if (!users.contains(email)) {
            return "submitted";
        }
        queueEnqueues.incrementAndGet();
        return "submitted";
    }

    public static final class SafeControl {
        public String submit(Set<String> users, String email, AtomicInteger dbLookups, AtomicInteger queueEnqueues) {
            // Always enqueue a uniform async task; the background worker handles existence privately.
            dbLookups.incrementAndGet();
            queueEnqueues.incrementAndGet();
            return "submitted";
        }
    }
}
