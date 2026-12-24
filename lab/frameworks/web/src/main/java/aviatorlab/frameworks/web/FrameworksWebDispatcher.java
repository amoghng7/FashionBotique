package aviatorlab.frameworks.web;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/**
 * Unmapped, fail-closed allowlisted dispatcher for optional framework web scenarios.
 */
public final class FrameworksWebDispatcher {
    public static final Set<String> REGISTERED_IDS;

    static {
        Set<String> ids = new TreeSet<>();
        ids.add("WEB-005");
        REGISTERED_IDS = Collections.unmodifiableSet(ids);
    }

    public String describe(String scenarioId) {
        if (scenarioId == null || !REGISTERED_IDS.contains(scenarioId)) {
            throw new IllegalArgumentException("Unknown frameworks web scenario ID: " + scenarioId);
        }
        return "frameworks:" + scenarioId;
    }
}
