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
        ids.add("INJ-004"); ids.add("INJ-009"); ids.add("INJ-010"); ids.add("INJ-011");
        ids.add("INJ-017"); ids.add("INJ-018"); ids.add("INJ-021"); ids.add("INJ-022");
        ids.add("INJ-023"); ids.add("INJ-024");
        ids.add("AUTH-001"); ids.add("AUTH-002"); ids.add("AUTH-003"); ids.add("AUTH-004");
        ids.add("AUTH-005"); ids.add("AUTH-006"); ids.add("AUTH-007"); ids.add("AUTH-008");
        ids.add("AUTH-009"); ids.add("AUTH-010"); ids.add("AUTH-011"); ids.add("AUTH-012");
        ids.add("AUTH-013"); ids.add("AUTH-014"); ids.add("AUTH-015");
        ids.add("AUTHZ-025"); ids.add("AUTHZ-026"); ids.add("AUTHZ-027");
        ids.add("BIZ-028"); ids.add("BIZ-029"); ids.add("BIZ-030"); ids.add("BIZ-031");
        ids.add("BIZ-032");
        REGISTERED_IDS = Collections.unmodifiableSet(ids);
    }

    public String describe(String scenarioId) {
        if (scenarioId == null || !REGISTERED_IDS.contains(scenarioId)) {
            throw new IllegalArgumentException("Unknown jdk25 scenario ID: " + scenarioId);
        }
        return "jdk25:" + scenarioId;
    }
}
