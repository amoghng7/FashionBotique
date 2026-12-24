package aviatorlab.frameworks.parsers;

import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.ScenarioDispatcher;
import aviatorlab.harness.ScenarioDispatcherProvider;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/** Registers XML-003, DESER-016, DESER-017, DESER-018 four-mode tests. */
public final class FrameworksParsersDispatcherProvider implements ScenarioDispatcherProvider {
    @Override
    public ScenarioDispatcher create() {
        return new ScenarioDispatcher("frameworks")
                .register(xml003())
                .register(deser016())
                .register(deser017())
                .register(deser018());
    }

    private static ScenarioCase xml003() {
        String dtdXml = "<!DOCTYPE item [<!ENTITY e 'EXPANDED'>]><item><name>&e;</name></item>";
        String benign = "<item><name>Silk</name></item>";
        JaxbStaxService vuln = new JaxbStaxService();
        JaxbStaxService.SafeControl safe = new JaxbStaxService.SafeControl();
        return c("XML-003",
                () -> {
                    var item = vuln.unmarshalRaw(dtdXml);
                    req("EXPANDED".equals(item.name), "expected DTD entity expansion, got " + item.name);
                    return "raw JAXB unmarshal expanded DTD entity";
                },
                () -> { req("Silk".equals(vuln.unmarshalRaw(benign).name), "benign failed"); return "ok"; },
                () -> {
                    try {
                        var item = vuln.unmarshalRaw(dtdXml);
                        req(!"EXPANDED".equals(item.name), "DTD expanded");
                        return "safe";
                    } catch (Exception expected) { return "blocked"; }
                },
                () -> {
                    req("Silk".equals(safe.unmarshalHardened(benign).name), "safe benign failed");
                    boolean blocked = false;
                    try { safe.unmarshalHardened(dtdXml); } catch (Exception expected) { blocked = true; }
                    req(blocked, "safe JAXB allowed DTD");
                    return "hardened StAX+JAXB blocked DTD and parsed benign XML";
                });
    }

    private static ScenarioCase deser016() {
        String polyJson = "[\"aviatorlab.frameworks.parsers.JacksonTypingService$UnexpectedDto\",{\"marker\":\"hit\"}]";
        JacksonTypingService vuln = new JacksonTypingService();
        JacksonTypingService.SafeControl safe = new JacksonTypingService.SafeControl();
        return c("DESER-016",
                () -> {
                    Object o = vuln.readPolymorphicUnsafe(polyJson);
                    req(o instanceof JacksonTypingService.UnexpectedDto, "expected polymorphic class");
                    return "enableDefaultTyping instantiated UnexpectedDto";
                },
                () -> { req("ok".equals(safe.readExplicitDto("{\"name\":\"ok\"}").name), "benign failed"); return "ok"; },
                () -> {
                    try {
                        Object o = vuln.readPolymorphicUnsafe(polyJson);
                        req(!(o instanceof JacksonTypingService.UnexpectedDto), "polymorphic class instantiated");
                        return "blocked";
                    } catch (Exception expected) { return "blocked"; }
                },
                () -> {
                    req("dress".equals(safe.readExplicitDto("{\"name\":\"dress\"}").name), "safe DTO failed");
                    boolean blocked = false;
                    try { safe.readExplicitDto(polyJson); } catch (Exception expected) { blocked = true; }
                    req(blocked, "safe Jackson accepted polymorphic array");
                    return "explicit DTO rejected polymorphic typing metadata";
                });
    }

    private static ScenarioCase deser017() {
        String aliasBomb = "a: &a [x, x]\nb: &b [*a, *a]\nc: &c [*b, *b]\nd: &d [*c, *c]\ne: &e [*d, *d]\nf: &f [*e, *e]\ng: [*f, *f]\n";
        String tagged = "!!java.lang.String hello";
        String benign = "env: lab\nmode: test\n";
        SnakeYamlEngineService vuln = new SnakeYamlEngineService();
        SnakeYamlEngineService.SafeControl safe = new SnakeYamlEngineService.SafeControl();
        return c("DESER-017",
                () -> {
                    Object o = vuln.loadUnbounded(aliasBomb);
                    req(o instanceof Map, "expected unbounded alias expansion");
                    return "unbounded YAML Engine expanded 6-level alias graph";
                },
                () -> { req(vuln.loadUnbounded(benign) instanceof Map, "benign map failed"); return "ok"; },
                () -> {
                    try { vuln.loadUnbounded(aliasBomb); throw new AssertionError("unbounded alias graph accepted"); }
                    catch (RuntimeException expected) { return "blocked"; }
                },
                () -> {
                    req(safe.loadBounded(benign) instanceof Map, "safe benign failed");
                    boolean tagBlocked = false;
                    try { safe.loadBounded(tagged); } catch (SecurityException expected) { tagBlocked = true; }
                    req(tagBlocked, "safe YAML allowed global tag");
                    boolean aliasBlocked = false;
                    try { safe.loadBounded(aliasBomb); } catch (RuntimeException expected) { aliasBlocked = true; }
                    req(aliasBlocked, "safe YAML allowed alias expansion beyond max=5");
                    return "bounded YAML Engine rejected alias bomb and global tag while preserving map";
                });
    }

    private static ScenarioCase deser018() {
        String unlistedXml = "<aviatorlab.frameworks.parsers.XStreamPermissionsService_-UnlistedRecord><marker>hit</marker></aviatorlab.frameworks.parsers.XStreamPermissionsService_-UnlistedRecord>";
        String benignXml = "<safe><label>ok</label></safe>";
        XStreamPermissionsService vuln = new XStreamPermissionsService();
        XStreamPermissionsService.SafeControl safe = new XStreamPermissionsService.SafeControl();
        return c("DESER-018",
                () -> {
                    Object o = vuln.fromXmlUnsafe(unlistedXml);
                    req(o instanceof XStreamPermissionsService.UnlistedRecord, "expected UnlistedRecord");
                    return "XStream AnyTypePermission instantiated UnlistedRecord";
                },
                () -> { req("ok".equals(safe.fromXmlSafe(benignXml).label), "benign failed"); return "ok"; },
                () -> {
                    try {
                        Object o = vuln.fromXmlUnsafe(unlistedXml);
                        req(!(o instanceof XStreamPermissionsService.UnlistedRecord), "unlisted type instantiated");
                        return "blocked";
                    } catch (Exception expected) { return "blocked"; }
                },
                () -> {
                    req("ok".equals(safe.fromXmlSafe(benignXml).label), "safe DTO failed");
                    boolean blocked = false;
                    try { safe.fromXmlSafe(unlistedXml); } catch (Exception expected) { blocked = true; }
                    req(blocked, "safe XStream accepted unlisted type");
                    return "XStream NoTypePermission + allowTypes blocked unlisted class";
                });
    }

    private static void req(boolean ok, String msg) { if (!ok) throw new AssertionError(msg); }

    private static ScenarioCase c(String id, ScenarioCase.CheckAction b, ScenarioCase.CheckAction g, ScenarioCase.CheckAction s, ScenarioCase.CheckAction k) {
        return new ScenarioCase() {
            @Override public String id() { return id; }
            @Override public String module() { return "frameworks"; }
            @Override public List<VariantCheck> baselineProofChecks() { return Collections.singletonList(new VariantCheck("baseline", b)); }
            @Override public List<VariantCheck> benignRegressionChecks() { return Collections.singletonList(new VariantCheck("benign", g)); }
            @Override public List<VariantCheck> securityVerifyChecks() { return Collections.singletonList(new VariantCheck("security", s)); }
            @Override public List<VariantCheck> safeControlChecks() { return Collections.singletonList(new VariantCheck("safe-twin", k)); }
        };
    }
}
