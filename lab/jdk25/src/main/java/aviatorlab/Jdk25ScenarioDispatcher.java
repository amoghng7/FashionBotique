package aviatorlab;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/**
 * Unmapped, fail-closed, allowlisted entry point for the modern JDK lab module (FND-004).
 * Populated by Plans 02–06.
 */
public final class Jdk25ScenarioDispatcher {
    public static final Set<String> REGISTERED_IDS = Collections.unmodifiableSet(new TreeSet<>());

    public Object dispatch(String scenarioId) {
        if (scenarioId == null || !REGISTERED_IDS.contains(scenarioId)) {
            throw new IllegalArgumentException("Unknown jdk25 scenario ID: " + scenarioId);
        }
        throw new IllegalArgumentException("Unhandled jdk25 scenario ID: " + scenarioId);
    }
}
