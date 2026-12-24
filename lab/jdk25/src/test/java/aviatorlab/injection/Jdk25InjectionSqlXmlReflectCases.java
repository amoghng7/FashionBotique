package aviatorlab.injection;

import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.db.LocalH2Database;
import aviatorlab.harness.doubles.SafeArithmeticScriptEngine;
import java.io.StringReader;
import java.sql.Connection;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

/**
 * Four-mode ScenarioCase definitions for INJ-004, INJ-009, INJ-010, INJ-011, INJ-017, and INJ-018.
 */
public final class Jdk25InjectionSqlXmlReflectCases {
    private Jdk25InjectionSqlXmlReflectCases() {}

    public static ScenarioCase inj004QueuedSql() {
        String[] schema = {
                "CREATE TABLE products (id INT PRIMARY KEY, name VARCHAR(100))",
                "INSERT INTO products VALUES (1, 'Silk Dress'), (2, 'Café Scarf')"
        };
        return new BaseCase("INJ-004", "jdk25",
                Collections.singletonList(new ScenarioCase.VariantCheck("queued-tautology-returns-all", () -> {
                    try (LocalH2Database db = new LocalH2Database("inj004")) {
                        db.executeScript(schema);
                        QueuedSqlIngress ingress = new QueuedSqlIngress();
                        ingress.enqueue("j1", "' OR '1'='1");
                        try (Connection conn = db.openRecordingConnection()) {
                            List<String> rows = new QueuedSqlIngress.QueuedSqlWorker().processNext(conn, ingress);
                            if (rows.size() != 2) throw new AssertionError("Expected 2 rows, got " + rows);
                            return "queued tautology returned " + rows.size() + " rows";
                        }
                    }
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("queued-unicode-product", () -> {
                    try (LocalH2Database db = new LocalH2Database("inj004b")) {
                        db.executeScript(schema);
                        QueuedSqlIngress ingress = new QueuedSqlIngress();
                        ingress.enqueue("j1", "Café Scarf");
                        try (Connection conn = db.openRecordingConnection()) {
                            List<String> rows = new QueuedSqlIngress.QueuedSqlWorker().processNext(conn, ingress);
                            if (rows.size() != 1 || !"2|Café Scarf".equals(rows.get(0))) throw new AssertionError("Got " + rows);
                            return "queued unicode match preserved";
                        }
                    }
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("queued-tautology-blocked", () -> {
                    try (LocalH2Database db = new LocalH2Database("inj004s")) {
                        db.executeScript(schema);
                        QueuedSqlIngress ingress = new QueuedSqlIngress();
                        ingress.enqueue("j1", "' OR '1'='1");
                        try (Connection conn = db.openRecordingConnection()) {
                            List<String> rows = new QueuedSqlIngress.QueuedSqlWorker().processNext(conn, ingress);
                            if (!rows.isEmpty()) throw new AssertionError("Vulnerable worker returned " + rows);
                            return "worker bound queued value safely";
                        }
                    }
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("safe-worker-binds-queued-term", () -> {
                    try (LocalH2Database db = new LocalH2Database("inj004c")) {
                        db.executeScript(schema);
                        QueuedSqlIngress ingress = new QueuedSqlIngress();
                        ingress.enqueue("j1", "' OR '1'='1");
                        ingress.enqueue("j2", "Silk Dress");
                        QueuedSqlIngress.QueuedSqlSafeWorker safe = new QueuedSqlIngress.QueuedSqlSafeWorker();
                        try (Connection conn = db.openRecordingConnection()) {
                            if (!safe.processNext(conn, ingress).isEmpty()) throw new AssertionError("Tautology returned rows");
                            List<String> ok = safe.processNext(conn, ingress);
                            if (ok.size() != 1 || !"1|Silk Dress".equals(ok.get(0))) throw new AssertionError("Got " + ok);
                            return "safe worker rejected historical tautology and kept FIFO order";
                        }
                    }
                }))
        );
    }

    private static Document catalogDoc() throws Exception {
        String xml = "<catalog><item code='A1'><name>Silk Dress</name></item><item code='B2'><name>VIP Coat</name></item></catalog>";
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
    }

    public static ScenarioCase inj009XPath() {
        XPathCompileService vuln = new XPathCompileService();
        XPathCompileService.XPathCompileSafeControl safe = new XPathCompileService.XPathCompileSafeControl();
        return new BaseCase("INJ-009", "jdk25",
                Collections.singletonList(new ScenarioCase.VariantCheck("xpath-predicate-returns-all", () -> {
                    List<String> out = vuln.findByCode(catalogDoc(), "' or '1'='1");
                    if (out.size() != 2) throw new AssertionError("Expected 2 items, got " + out);
                    return "XPath tautology returned " + out.size() + " items";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("xpath-valid-code", () -> {
                    List<String> out = vuln.findByCode(catalogDoc(), "A1");
                    if (!List.of("Silk Dress").equals(out)) throw new AssertionError("Got " + out);
                    return "valid XPath lookup matched";
                })),
                Arrays.asList(
                        new ScenarioCase.VariantCheck("xpath-predicate-blocked", () -> {
                            List<String> out = vuln.findByCode(catalogDoc(), "' or '1'='1");
                            if (!out.isEmpty()) throw new AssertionError("XPath injection returned " + out);
                            return "predicate tautology blocked";
                        }),
                        new ScenarioCase.VariantCheck("xpath-apostrophe-safe", () -> {
                            List<String> out = vuln.findByCode(catalogDoc(), "O'Brien");
                            if (!out.isEmpty()) throw new AssertionError("Unexpected rows: " + out);
                            return "apostrophe handled safely";
                        })
                ),
                Collections.singletonList(new ScenarioCase.VariantCheck("safe-twin-variable-resolver", () -> {
                    if (!safe.findByCode(catalogDoc(), "' or '1'='1").isEmpty()) throw new AssertionError("Safe twin leaked");
                    if (!List.of("VIP Coat").equals(safe.findByCode(catalogDoc(), "B2"))) throw new AssertionError("Benign broken");
                    return "XPathVariableResolver blocked attack and preserved lookup";
                }))
        );
    }

    public static ScenarioCase inj010ScriptEval() {
        ScriptEvalService vuln = new ScriptEvalService();
        ScriptEvalService.ScriptEvalSafeControl safe = new ScriptEvalService.ScriptEvalSafeControl();
        return new BaseCase("INJ-010", "jdk25",
                Collections.singletonList(new ScenarioCase.VariantCheck("marker-expression-executed", () -> {
                    Object out = vuln.evaluateDiscount(new SafeArithmeticScriptEngine(), "MARKER(test)", 100);
                    if (!String.valueOf(out).startsWith("MARKER_EXECUTED:")) throw new AssertionError("Got " + out);
                    return "untrusted script evaluated: " + out;
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("benign-arithmetic", () -> {
                    Object out = vuln.evaluateDiscount(new SafeArithmeticScriptEngine(), "price - 10", 100);
                    if (!Integer.valueOf(90).equals(out)) throw new AssertionError("Got " + out);
                    return "benign arithmetic evaluated to 90";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("marker-expression-blocked", () -> {
                    Object out = vuln.evaluateDiscount(new SafeArithmeticScriptEngine(), "MARKER(test)", 100);
                    if (String.valueOf(out).startsWith("MARKER_EXECUTED:")) throw new AssertionError("Injected script ran: " + out);
                    return "marker expression blocked";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("safe-twin-fixed-operation-map", () -> {
                    if (safe.evaluateDiscount("TEN_OFF", 100) != 90) throw new AssertionError("TEN_OFF failed");
                    try {
                        safe.evaluateDiscount("MARKER(test)", 100);
                        throw new AssertionError("Expected rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin rejected arbitrary expression";
                    }
                }))
        );
    }

    public static ScenarioCase inj011CompiledScript() {
        return new BaseCase("INJ-011", "jdk25",
                Collections.singletonList(new ScenarioCase.VariantCheck("cached-poisoned-script-runs", () -> {
                    CompiledScriptCacheService vuln = new CompiledScriptCacheService();
                    SafeArithmeticScriptEngine eng = new SafeArithmeticScriptEngine();
                    vuln.registerRule(eng, "promo", "MARKER(poison)");
                    Object out = vuln.executeRule("promo", 50);
                    if (!String.valueOf(out).startsWith("MARKER_EXECUTED:")) throw new AssertionError("Got " + out);
                    return "poisoned compiled script executed: " + out;
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("cached-benign-rule", () -> {
                    CompiledScriptCacheService vuln = new CompiledScriptCacheService();
                    vuln.registerRule(new SafeArithmeticScriptEngine(), "promo", "amount + 10");
                    if (!Integer.valueOf(60).equals(vuln.executeRule("promo", 50))) throw new AssertionError("Expected 60");
                    return "cached rule returned 60";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("poisoned-rule-rejected", () -> {
                    CompiledScriptCacheService vuln = new CompiledScriptCacheService();
                    vuln.registerRule(new SafeArithmeticScriptEngine(), "promo", "MARKER(poison)");
                    Object out = vuln.executeRule("promo", 50);
                    if (String.valueOf(out).startsWith("MARKER_EXECUTED:")) throw new AssertionError("Poisoned script ran: " + out);
                    return "poisoned script blocked";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("safe-twin-trusted-precompiled-only", () -> {
                    CompiledScriptCacheService.CompiledScriptCacheSafeControl safe =
                            new CompiledScriptCacheService.CompiledScriptCacheSafeControl(new SafeArithmeticScriptEngine());
                    if (!Integer.valueOf(60).equals(safe.executeRule("TAX_10", 50))) throw new AssertionError("Expected 60");
                    try {
                        safe.executeRule("MARKER(poison)", 50);
                        throw new AssertionError("Expected rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin executed only trusted precompiled rules";
                    }
                }))
        );
    }

    public static ScenarioCase inj017ReflectiveInvoke() {
        ReflectiveInvokeService vuln = new ReflectiveInvokeService();
        ReflectiveInvokeService.ReflectiveInvokeSafeControl safe = new ReflectiveInvokeService.ReflectiveInvokeSafeControl();
        ReflectiveInvokeService.HarmlessStrategyTarget target = new ReflectiveInvokeService.HarmlessStrategyTarget();
        return new BaseCase("INJ-017", "jdk25",
                Collections.singletonList(new ScenarioCase.VariantCheck("reflective-internal-method-invoked", () -> {
                    Object out = vuln.invokeMethod(target, "internalSecretMarker", "abc");
                    if (!"INTERNAL_SENSITIVE_METHOD_INVOKED:abc".equals(out)) throw new AssertionError("Got " + out);
                    return "invoked unintended method: " + out;
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("benign-upper-method", () -> {
                    Object out = vuln.invokeMethod(target, "formatUpper", "silk");
                    if (!"default:SILK".equals(out)) throw new AssertionError("Got " + out);
                    return "benign upper formatting preserved";
                })),
                Arrays.asList(
                        new ScenarioCase.VariantCheck("internal-method-blocked", () -> {
                            try {
                                Object out = vuln.invokeMethod(target, "internalSecretMarker", "abc");
                                throw new AssertionError("Allowed internal method: " + out);
                            } catch (IllegalArgumentException | SecurityException expected) {
                                return "internal method blocked";
                            }
                        }),
                        new ScenarioCase.VariantCheck("arbitrary-constructor-blocked", () -> {
                            try {
                                Object out = vuln.instantiate(ReflectiveInvokeService.HarmlessStrategyTarget.class.getName(), "evil");
                                throw new AssertionError("Allowed arbitrary instantiation: " + out);
                            } catch (IllegalArgumentException | SecurityException expected) {
                                return "arbitrary constructor blocked";
                            }
                        })
                ),
                Collections.singletonList(new ScenarioCase.VariantCheck("safe-twin-strategy-map", () -> {
                    if (!"default:SILK".equals(safe.invokeStrategy("upper", "silk"))) throw new AssertionError("upper failed");
                    try {
                        safe.invokeStrategy("internalSecretMarker", "abc");
                        throw new AssertionError("Expected rejection");
                    } catch (IllegalArgumentException expected) {
                        return "strategy map rejected non-allowlisted target";
                    }
                }))
        );
    }

    public static ScenarioCase inj018PluginLoader() {
        PluginLoaderService vuln = new PluginLoaderService();
        PluginLoaderService.PluginLoaderSafeControl safe = new PluginLoaderService.PluginLoaderSafeControl();
        return new BaseCase("INJ-018", "jdk25",
                Collections.singletonList(new ScenarioCase.VariantCheck("remote-url-passed-to-loader", () -> {
                    String out = vuln.loadPlugin((url, cls) -> "LOADED:" + url + "#" + cls,
                            "https://attacker.invalid/plugin.jar", "EvilPlugin");
                    if (!out.startsWith("LOADED:https://attacker.invalid/")) throw new AssertionError("Got " + out);
                    return "vulnerable loader accepted untrusted URL: " + out;
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("local-plugin-stub", () -> {
                    String out = vuln.loadPlugin((url, cls) -> "LOADED:" + cls,
                            "file:///opt/plugins/pricing-v1.jar", "PricingV1Plugin");
                    if (!"LOADED:PricingV1Plugin".equals(out)) throw new AssertionError("Got " + out);
                    return "local plugin stub succeeded";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("remote-url-rejected", () -> {
                    try {
                        String out = vuln.loadPlugin((url, cls) -> "LOADED:" + url,
                                "https://attacker.invalid/plugin.jar", "EvilPlugin");
                        throw new AssertionError("Allowed remote plugin URL: " + out);
                    } catch (IllegalArgumentException | SecurityException expected) {
                        return "remote URL rejected";
                    }
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("safe-twin-allowlist-and-digest", () -> {
                    String impl = safe.loadPlugin("pricing-v1", "abc123", "ABC123");
                    if (!impl.endsWith("PricingV1Plugin")) throw new AssertionError("Unexpected impl: " + impl);
                    try {
                        safe.loadPlugin("pricing-v1", "abc123", "deadbeef");
                        throw new AssertionError("Expected digest mismatch");
                    } catch (SecurityException expected) {
                        return "safe twin enforced plugin allowlist and SHA-256 match";
                    }
                }))
        );
    }

    static final class BaseCase implements ScenarioCase {
        private final String id;
        private final String module;
        private final List<VariantCheck> baseline;
        private final List<VariantCheck> benign;
        private final List<VariantCheck> security;
        private final List<VariantCheck> safe;

        BaseCase(String id, String module, List<VariantCheck> baseline, List<VariantCheck> benign,
                 List<VariantCheck> security, List<VariantCheck> safe) {
            this.id = id;
            this.module = module;
            this.baseline = baseline;
            this.benign = benign;
            this.security = security;
            this.safe = safe;
        }

        @Override public String id() { return id; }
        @Override public String module() { return module; }
        @Override public List<VariantCheck> baselineProofChecks() { return baseline; }
        @Override public List<VariantCheck> benignRegressionChecks() { return benign; }
        @Override public List<VariantCheck> securityVerifyChecks() { return security; }
        @Override public List<VariantCheck> safeControlChecks() { return safe; }
    }
}
