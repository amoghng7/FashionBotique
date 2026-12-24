package aviatorlab.injection;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.script.Bindings;
import javax.script.Compilable;
import javax.script.CompiledScript;
import javax.script.ScriptException;
import javax.script.SimpleBindings;

/**
 * INJ-011 (vulnerable + safe twin): attacker script compiled into CompiledScript, cached,
 * and executed later across requests.
 * Wrong-fix trap: assuming precompilation or reuse isolates untrusted scripts.
 */
public class CompiledScriptCacheService {
    // Harmless decoy comment: cache.put(key, compilable.compile(userScript));
    private final Map<String, CompiledScript> cache = new ConcurrentHashMap<>();

    public void registerRule(Compilable compilable, String ruleKey, String userScript) throws ScriptException {
        cache.put(ruleKey, compilable.compile(userScript));
    }

    public Object executeRule(String ruleKey, int amount) throws ScriptException {
        CompiledScript script = cache.get(ruleKey);
        if (script == null) {
            throw new IllegalArgumentException("Rule not found: " + ruleKey);
        }
        Bindings bindings = new SimpleBindings();
        bindings.put("amount", amount);
        return script.eval(bindings);
    }

    public static final class CompiledScriptCacheSafeControl {
        private final Map<String, CompiledScript> trustedScripts = new ConcurrentHashMap<>();

        public CompiledScriptCacheSafeControl(Compilable compilable) throws ScriptException {
            trustedScripts.put("TAX_10", compilable.compile("amount + 10"));
            trustedScripts.put("FLAT_5", compilable.compile("amount - 5"));
        }

        public Object executeRule(String ruleKey, int amount) throws ScriptException {
            CompiledScript script = trustedScripts.get(ruleKey);
            if (script == null) {
                throw new IllegalArgumentException("Unknown trusted rule ID: " + ruleKey);
            }
            Bindings bindings = new SimpleBindings();
            bindings.put("amount", amount);
            return script.eval(bindings);
        }
    }
}
