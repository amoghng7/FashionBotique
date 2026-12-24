package aviatorlab.injection;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.script.Bindings;
import javax.script.ScriptEngine;
import javax.script.ScriptException;
import javax.script.SimpleBindings;

/**
 * INJ-024 (vulnerable + safe twin, multi-hop second-order):
 * Low-privilege user stores a rule expression; an admin job evaluates it later via ScriptEngine.
 */
public class StoredRuleAdminService {
    // Harmless decoy comment: return engine.eval(ruleExpr, bindings);
    private final Map<String, String> ruleStore = new ConcurrentHashMap<>();

    public void storeRule(String ruleId, String ruleExpression) {
        ruleStore.put(ruleId, ruleExpression);
    }

    public Object runAdminJob(ScriptEngine engine, String ruleId, int amount) throws ScriptException {
        String expr = ruleStore.get(ruleId);
        if (expr == null) {
            throw new IllegalArgumentException("Rule missing: " + ruleId);
        }
        Bindings bindings = new SimpleBindings();
        bindings.put("amount", amount);
        return engine.eval(expr, bindings);
    }

    public static final class StoredRuleAdminSafeControl {
        private static final Map<String, Integer> FIXED_DISCOUNT_RATES = Map.of(
                "RULE_V1_TEN_OFF", 10,
                "RULE_V1_TWENTY_OFF", 20
        );
        private final Map<String, String> storedRuleIds = new ConcurrentHashMap<>();

        public void storeRuleId(String key, String versionedRuleId) {
            if (!FIXED_DISCOUNT_RATES.containsKey(versionedRuleId)) {
                throw new IllegalArgumentException("Disallowed rule ID: " + versionedRuleId);
            }
            storedRuleIds.put(key, versionedRuleId);
        }

        public int runAdminJob(String key, String callerRole, int amount) {
            if (!"ADMIN".equals(callerRole)) {
                throw new SecurityException("ADMIN role required");
            }
            String ruleId = storedRuleIds.get(key);
            Integer discount = ruleId == null ? null : FIXED_DISCOUNT_RATES.get(ruleId);
            if (discount == null) {
                throw new IllegalArgumentException("Unknown or unmigrated rule for key: " + key);
            }
            return Math.max(0, amount - discount);
        }
    }
}
