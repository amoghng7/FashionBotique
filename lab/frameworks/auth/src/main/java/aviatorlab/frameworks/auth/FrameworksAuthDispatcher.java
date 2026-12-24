package aviatorlab.frameworks.auth;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/** Unmapped, fail-closed allowlisted dispatcher for optional framework auth scenarios. */
public final class FrameworksAuthDispatcher {
    public static final Set<String> REGISTERED_IDS;

    static {
        Set<String> ids = new TreeSet<>();
        ids.add("AUTH-016"); ids.add("AUTH-017"); ids.add("AUTH-018");
        ids.add("AUTH-019"); ids.add("AUTH-020"); ids.add("AUTH-021");
        ids.add("AUTH-022"); ids.add("AUTH-023"); ids.add("AUTH-024");
        REGISTERED_IDS = Collections.unmodifiableSet(ids);
    }

    public String describe(String scenarioId) {
        if (scenarioId == null || !REGISTERED_IDS.contains(scenarioId)) {
            throw new IllegalArgumentException("Unknown frameworks auth scenario ID: " + scenarioId);
        }
        return "frameworks:" + scenarioId;
    }
}
