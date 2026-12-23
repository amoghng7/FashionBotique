package aviatorlab.harness;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Fail-closed, explicitly allowlisted scenario dispatcher (FND-004).
 * Uses zero reflection, ScriptEngine, or dynamic expression evaluation.
 */
public final class ScenarioDispatcher {
    private final String moduleName;
    private final Map<String, ScenarioCase> entries = new LinkedHashMap<>();

    public ScenarioDispatcher(String moduleName) {
        this.moduleName = moduleName;
    }

    public ScenarioDispatcher register(ScenarioCase scenarioCase) {
        if (scenarioCase == null) {
            throw new IllegalArgumentException("ScenarioCase must not be null");
        }
        String id = scenarioCase.id();
        if (id == null || id.trim().isEmpty()) {
            throw new IllegalArgumentException("Scenario ID must not be blank");
        }
        if (entries.containsKey(id)) {
            throw new IllegalStateException("Duplicate scenario ID registered in " + moduleName + ": " + id);
        }
        entries.put(id, scenarioCase);
        return this;
    }

    public ScenarioCase resolve(String scenarioId) {
        if (scenarioId == null || !entries.containsKey(scenarioId)) {
            throw new IllegalArgumentException("Unknown scenario ID for module '" + moduleName + "': " + scenarioId);
        }
        return entries.get(scenarioId);
    }

    public Set<String> registeredIds() {
        return Collections.unmodifiableSet(new TreeSet<>(entries.keySet()));
    }

    public Map<String, ScenarioCase> all() {
        return Collections.unmodifiableMap(entries);
    }

    public String moduleName() {
        return moduleName;
    }
}
