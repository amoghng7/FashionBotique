package aviatorlab;

import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.ScenarioDispatcher;
import aviatorlab.harness.ScenarioDispatcherProvider;
import aviatorlab.injection.BatchSqlScenarioCase;
import aviatorlab.injection.DynamicDispatchScenarioCase;
import aviatorlab.injection.HeaderCookieSqlScenarioCase;
import aviatorlab.injection.LdapDnScenarioCase;
import aviatorlab.injection.PreparedSqlScenarioCase;
import aviatorlab.web.LegacyWebScenarioCases;

/**
 * Exposes all legacy module scenarios (INJ-001..003, 008, 019 and WEB-014..019, 023..025) to HarnessCli.
 */
public final class LegacyScenarioDispatcherProvider implements ScenarioDispatcherProvider {
    @Override
    public ScenarioDispatcher create() {
        ScenarioDispatcher dispatcher = new ScenarioDispatcher("legacy")
                .register(new PreparedSqlScenarioCase())
                .register(new BatchSqlScenarioCase())
                .register(new HeaderCookieSqlScenarioCase())
                .register(new LdapDnScenarioCase())
                .register(new DynamicDispatchScenarioCase());
        for (ScenarioCase sc : LegacyWebScenarioCases.all()) {
            dispatcher.register(sc);
        }
        return dispatcher;
    }
}
