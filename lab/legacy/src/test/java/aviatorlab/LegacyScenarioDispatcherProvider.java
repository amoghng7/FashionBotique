package aviatorlab;

import aviatorlab.harness.ScenarioDispatcher;
import aviatorlab.harness.ScenarioDispatcherProvider;
import aviatorlab.injection.PreparedSqlScenarioCase;

/**
 * Exposes the legacy module's ScenarioDispatcher to HarnessCli via ServiceLoader.
 */
public final class LegacyScenarioDispatcherProvider implements ScenarioDispatcherProvider {
    @Override
    public ScenarioDispatcher create() {
        return new ScenarioDispatcher("legacy")
                .register(new PreparedSqlScenarioCase());
    }
}
