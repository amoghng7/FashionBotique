package aviatorlab;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/**
 * Unmapped, fail-closed, allowlisted entry point for the modern JDK lab module (FND-004).
 */
public final class Jdk25ScenarioDispatcher {
    public static final Set<String> REGISTERED_IDS;

    static {
        Set<String> ids = new TreeSet<>();
        ids.add("INJ-004");
        ids.add("INJ-009");
        ids.add("INJ-010");
        ids.add("INJ-011");
        ids.add("INJ-017");
        ids.add("INJ-018");
        ids.add("INJ-021");
        ids.add("INJ-022");
        ids.add("INJ-023");
        ids.add("INJ-024");
        REGISTERED_IDS = Collections.unmodifiableSet(ids);
    }

    public String describe(String scenarioId) {
        if (scenarioId == null || !REGISTERED_IDS.contains(scenarioId)) {
            throw new IllegalArgumentException("Unknown jdk25 scenario ID: " + scenarioId);
        }
        return "jdk25:" + scenarioId;
    }
}
