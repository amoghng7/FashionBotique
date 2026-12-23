package aviatorlab;

import aviatorlab.harness.ScenarioDispatcher;
import aviatorlab.harness.ScenarioDispatcherProvider;

/**
 * Exposes the jdk25 module's ScenarioDispatcher to HarnessCli via ServiceLoader.
 */
public final class Jdk25ScenarioDispatcherProvider implements ScenarioDispatcherProvider {
    @Override
    public ScenarioDispatcher create() {
        return new ScenarioDispatcher("jdk25");
    }
}
