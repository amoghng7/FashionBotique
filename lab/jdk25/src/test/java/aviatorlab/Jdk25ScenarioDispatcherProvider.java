package aviatorlab;

import aviatorlab.crypto.CryptoPrivacyResourceCases;
import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.ScenarioDispatcher;
import aviatorlab.harness.ScenarioDispatcherProvider;
import aviatorlab.identity.IdentityAuthzCommerceCases;
import aviatorlab.injection.Jdk25InjectionFormatLogRuleCases;
import aviatorlab.injection.Jdk25InjectionSqlXmlReflectCases;
import aviatorlab.xml.XmlDeserPathSsrfCases;

/** Exposes all 86 jdk25 scenarios to HarnessCli via ServiceLoader. */
public final class Jdk25ScenarioDispatcherProvider implements ScenarioDispatcherProvider {
    @Override
    public ScenarioDispatcher create() {
        ScenarioDispatcher d = new ScenarioDispatcher("jdk25")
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
        for (ScenarioCase sc : IdentityAuthzCommerceCases.all()) d.register(sc);
        for (ScenarioCase sc : XmlDeserPathSsrfCases.all()) d.register(sc);
        for (ScenarioCase sc : CryptoPrivacyResourceCases.all()) d.register(sc);
        return d;
    }
}
