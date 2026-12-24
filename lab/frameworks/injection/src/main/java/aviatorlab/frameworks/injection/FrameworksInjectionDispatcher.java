package aviatorlab.frameworks.injection;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/**
 * Unmapped, fail-closed allowlisted dispatcher for optional framework injection scenarios.
 */
public final class FrameworksInjectionDispatcher {
    public static final Set<String> REGISTERED_IDS;

    static {
        Set<String> ids = new TreeSet<>();
        ids.add("INJ-005");
        ids.add("INJ-006");
        ids.add("INJ-007");
        ids.add("INJ-012");
        ids.add("INJ-013");
        ids.add("INJ-014");
        ids.add("INJ-015");
        ids.add("INJ-016");
        ids.add("INJ-020");
        REGISTERED_IDS = Collections.unmodifiableSet(ids);
    }

    public String describe(String scenarioId) {
        if (scenarioId == null || !REGISTERED_IDS.contains(scenarioId)) {
            throw new IllegalArgumentException("Unknown frameworks scenario ID: " + scenarioId);
        }
        return "frameworks:" + scenarioId;
    }
}
