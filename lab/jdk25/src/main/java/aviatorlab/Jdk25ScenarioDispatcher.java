package aviatorlab;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/**
 * Unmapped, fail-closed, allowlisted entry point for the modern JDK lab module (FND-004).
 * Total: 86 scenarios (10 INJ + 23 AUTH/AUTHZ/BIZ + 28 XML/DESER/PATH/SSRF + 25 CRY/PRIV/DOS).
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
        ids.add("XML-001"); ids.add("XML-002"); ids.add("XML-004"); ids.add("XML-005");
        ids.add("XML-006"); ids.add("XML-007"); ids.add("XML-008"); ids.add("XML-009");
        ids.add("XML-010");
        ids.add("DESER-011"); ids.add("DESER-012"); ids.add("DESER-013"); ids.add("DESER-014");
        ids.add("DESER-015"); ids.add("DESER-019");
        ids.add("PATH-020"); ids.add("PATH-021"); ids.add("PATH-022"); ids.add("PATH-023");
        ids.add("PATH-024"); ids.add("PATH-025"); ids.add("PATH-026"); ids.add("PATH-027");
        ids.add("PATH-028");
        ids.add("SSRF-029"); ids.add("SSRF-030"); ids.add("SSRF-031"); ids.add("SSRF-032");
        ids.add("CRY-001"); ids.add("CRY-002"); ids.add("CRY-003"); ids.add("CRY-004");
        ids.add("CRY-005"); ids.add("CRY-006"); ids.add("CRY-007"); ids.add("CRY-008");
        ids.add("CRY-009"); ids.add("CRY-010"); ids.add("CRY-011"); ids.add("CRY-012");
        ids.add("CRY-013"); ids.add("CRY-014");
        ids.add("PRIV-015"); ids.add("PRIV-016"); ids.add("PRIV-017"); ids.add("PRIV-018");
        ids.add("PRIV-019");
        ids.add("DOS-020"); ids.add("DOS-021"); ids.add("DOS-022"); ids.add("DOS-023");
        ids.add("DOS-024"); ids.add("DOS-025");
        REGISTERED_IDS = Collections.unmodifiableSet(ids);
    }

    public String describe(String scenarioId) {
        if (scenarioId == null || !REGISTERED_IDS.contains(scenarioId)) {
            throw new IllegalArgumentException("Unknown jdk25 scenario ID: " + scenarioId);
        }
        return "jdk25:" + scenarioId;
    }
}
