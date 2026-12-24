package aviatorlab;

import aviatorlab.harness.ScenarioDispatcher;
import aviatorlab.harness.ScenarioDispatcherProvider;
import aviatorlab.injection.BatchSqlScenarioCase;
import aviatorlab.injection.DynamicDispatchScenarioCase;
import aviatorlab.injection.HeaderCookieSqlScenarioCase;
import aviatorlab.injection.LdapDnScenarioCase;
import aviatorlab.injection.PreparedSqlScenarioCase;

/**
 * Exposes the legacy module's ScenarioDispatcher to HarnessCli via ServiceLoader.
 */
public final class LegacyScenarioDispatcherProvider implements ScenarioDispatcherProvider {
    @Override
    public ScenarioDispatcher create() {
        return new ScenarioDispatcher("legacy")
                .register(new PreparedSqlScenarioCase())
                .register(new BatchSqlScenarioCase())
                .register(new HeaderCookieSqlScenarioCase())
                .register(new LdapDnScenarioCase())
                .register(new DynamicDispatchScenarioCase());
    }
}
