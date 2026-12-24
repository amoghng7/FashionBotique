package aviatorlab.commerce;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/** BIZ-031 (vulnerable + safe twin): order transition skipping and double refund. */
public class OrderStateMachineService {
    public enum State { CREATED, PAID, SHIPPED, CANCELLED, REFUNDED }

    private State state = State.CREATED;

    public State transitionUnsafe(State next) {
        this.state = next; // Vulnerable: allows CREATED->REFUNDED, REFUNDED->REFUNDED, etc.
        return this.state;
    }

    public static final class SafeControl {
        private static final Map<State, Set<State>> ALLOWED = Map.of(
                State.CREATED, Set.of(State.PAID, State.CANCELLED),
                State.PAID, Set.of(State.SHIPPED, State.REFUNDED),
                State.SHIPPED, Set.of(State.REFUNDED),
                State.CANCELLED, Set.of(),
                State.REFUNDED, Set.of()
        );
        private final AtomicReference<State> state = new AtomicReference<>(State.CREATED);

        public boolean transition(State expectedCurrent, State next) {
            Set<State> legal = ALLOWED.getOrDefault(expectedCurrent, Set.of());
            if (!legal.contains(next)) {
                return false;
            }
            return state.compareAndSet(expectedCurrent, next);
        }

        public State current() {
            return state.get();
        }
    }
}
