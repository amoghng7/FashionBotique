package aviatorlab.frameworks.parsers;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/** Unmapped, fail-closed allowlisted dispatcher for optional framework parser/serializer scenarios. */
public final class FrameworksParsersDispatcher {
    public static final Set<String> REGISTERED_IDS;

    static {
        Set<String> ids = new TreeSet<>();
        ids.add("XML-003");
        ids.add("DESER-016");
        ids.add("DESER-017");
        ids.add("DESER-018");
        REGISTERED_IDS = Collections.unmodifiableSet(ids);
    }

    public String describe(String scenarioId) {
        if (scenarioId == null || !REGISTERED_IDS.contains(scenarioId)) {
            throw new IllegalArgumentException("Unknown frameworks parsers scenario ID: " + scenarioId);
        }
        return "frameworks:" + scenarioId;
    }
}
