package aviatorlab;

import aviatorlab.harness.ScenarioDispatcher;
import aviatorlab.harness.ScenarioDispatcherProvider;
import aviatorlab.injection.Jdk25InjectionFormatLogRuleCases;
import aviatorlab.injection.Jdk25InjectionSqlXmlReflectCases;

/**
 * Exposes all 10 modern JDK injection scenarios to HarnessCli via ServiceLoader.
 */
public final class Jdk25ScenarioDispatcherProvider implements ScenarioDispatcherProvider {
    @Override
    public ScenarioDispatcher create() {
        return new ScenarioDispatcher("jdk25")
                .register(Jdk25InjectionSqlXmlReflectCases.inj004QueuedSql())
                .register(Jdk25InjectionSqlXmlReflectCases.inj009XPath())
                .register(Jdk25InjectionSqlXmlReflectCases.inj010ScriptEval())
                .register(Jdk25InjectionSqlXmlReflectCases.inj011CompiledScript())
                .register(Jdk25InjectionSqlXmlReflectCases.inj017ReflectiveInvoke())
                .register(Jdk25InjectionSqlXmlReflectCases.inj018PluginLoader())
                .register(Jdk25InjectionFormatLogRuleCases.inj021ManualJson())
                .register(Jdk25InjectionFormatLogRuleCases.inj022ManualXml())
                .register(Jdk25InjectionFormatLogRuleCases.inj023LogMdc())
                .register(Jdk25InjectionFormatLogRuleCases.inj024StoredRuleAdmin());
    }
}
