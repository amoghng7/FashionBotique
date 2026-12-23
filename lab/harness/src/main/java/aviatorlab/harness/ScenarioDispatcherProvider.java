package aviatorlab.harness;

/**
 * ServiceLoader contract allowing each lab module to expose its allowlisted dispatcher cleanly.
 */
public interface ScenarioDispatcherProvider {
    ScenarioDispatcher create();
}
