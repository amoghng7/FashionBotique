package aviatorlab.injection;

import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.doubles.FakeStructuredLogger;
import aviatorlab.harness.doubles.SafeArithmeticScriptEngine;
import java.io.StringReader;
import java.util.Arrays;
import java.util.Collections;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

/**
 * Four-mode ScenarioCase definitions for INJ-021, INJ-022, INJ-023, and INJ-024.
 */
public final class Jdk25InjectionFormatLogRuleCases {
    private Jdk25InjectionFormatLogRuleCases() {}

    public static ScenarioCase inj021ManualJson() {
        ManualJsonService vuln = new ManualJsonService();
        ManualJsonService.ManualJsonSafeControl safe = new ManualJsonService.ManualJsonSafeControl();
        return new Jdk25InjectionSqlXmlReflectCases.BaseCase("INJ-021", "jdk25",
                Collections.singletonList(new ScenarioCase.VariantCheck("json-key-injection", () -> {
                    String raw = vuln.buildUserJson("alice\",\"role\":\"admin", "ok");
                    if (!raw.contains("\"role\":\"admin\"")) throw new AssertionError("Expected injected field, got " + raw);
                    return "hand-built JSON injected extra key: " + raw;
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("benign-json-values", () -> {
                    String raw = vuln.buildUserJson("alice", "hello");
                    if (!raw.equals("{\"user\":\"alice\",\"note\":\"hello\"}")) throw new AssertionError("Got " + raw);
                    return "benign JSON matches";
                })),
                Arrays.asList(
                        new ScenarioCase.VariantCheck("user-quote-escaped", () -> {
                            String raw = vuln.buildUserJson("alice\",\"role\":\"admin", "ok");
                            if (raw.contains("\",\"role\":\"admin\"")) throw new AssertionError("Injected JSON key survived: " + raw);
                            return "user field escaped cleanly";
                        }),
                        new ScenarioCase.VariantCheck("control-and-line-separators-escaped", () -> {
                            String raw = vuln.buildUserJson("alice", "a\nb\u2028c\\d");
                            if (raw.indexOf('\n') >= 0 || raw.indexOf('\u2028') >= 0) {
                                throw new AssertionError("Unescaped control/separator in JSON: " + raw);
                            }
                            return "controls and U+2028 escaped";
                        })
                ),
                Collections.singletonList(new ScenarioCase.VariantCheck("safe-twin-rfc8259-escapes", () -> {
                    String raw = safe.buildUserJson("alice\",\"role\":\"admin", "a\nb\u2028\u2029\\");
                    if (raw.contains("\",\"role\":\"admin\"") || raw.indexOf('\n') >= 0 || raw.indexOf('\u2028') >= 0) {
                        throw new AssertionError("Safe JSON failed escaping: " + raw);
                    }
                    if (!raw.contains("\\u2028") || !raw.contains("\\u2029") || !raw.contains("\\\\")) {
                        throw new AssertionError("Missing required escapes: " + raw);
                    }
                    return "safe RFC-8259 writer escaped quotes, controls, slashes, U+2028/U+2029";
                }))
        );
    }

    public static ScenarioCase inj022ManualXml() {
        ManualXmlService vuln = new ManualXmlService();
        ManualXmlService.ManualXmlSafeControl safe = new ManualXmlService.ManualXmlSafeControl();
        return new Jdk25InjectionSqlXmlReflectCases.BaseCase("INJ-022", "jdk25",
                Collections.singletonList(new ScenarioCase.VariantCheck("xml-element-injection", () -> {
                    String raw = vuln.buildItemXml("dress", "ok</item><admin>true</admin><item>");
                    Document doc = parseStrictXml("<root>" + raw + "</root>");
                    if (doc.getElementsByTagName("admin").getLength() != 1) {
                        throw new AssertionError("Expected injected <admin> element in " + raw);
                    }
                    return "hand-built XML injected <admin> element";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("benign-xml", () -> {
                    String raw = vuln.buildItemXml("dress", "Silk");
                    Document doc = parseStrictXml(raw);
                    if (!"Silk".equals(doc.getDocumentElement().getTextContent())) throw new AssertionError("Got " + raw);
                    return "benign XML valid";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("xml-injection-blocked", () -> {
                    String raw = vuln.buildItemXml("dress\" evil=\"1", "ok</item><admin>true</admin>");
                    Document doc = parseStrictXml(raw);
                    if (doc.getElementsByTagName("admin").getLength() > 0 || doc.getDocumentElement().hasAttribute("evil")) {
                        throw new AssertionError("XML injection succeeded: " + raw);
                    }
                    return "XML element and attribute injection blocked";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("safe-twin-dom-api", () -> {
                    String raw = safe.buildItemXml("dress\" evil=\"1", "ok</item><admin>true</admin>");
                    Document doc = parseStrictXml(raw);
                    if (doc.getElementsByTagName("admin").getLength() > 0 || doc.getDocumentElement().hasAttribute("evil")) {
                        throw new AssertionError("Safe DOM XML leaked injection: " + raw);
                    }
                    if (!"ok</item><admin>true</admin>".equals(doc.getDocumentElement().getTextContent())) {
                        throw new AssertionError("Text content corrupted: " + doc.getDocumentElement().getTextContent());
                    }
                    return "safe DOM builder preserved literal text with no injected nodes/attrs";
                }))
        );
    }

    public static ScenarioCase inj023LogMdc() {
        ParameterizedLogMdcService vuln = new ParameterizedLogMdcService();
        ParameterizedLogMdcService.ParameterizedLogMdcSafeControl safe =
                new ParameterizedLogMdcService.ParameterizedLogMdcSafeControl();
        return new Jdk25InjectionSqlXmlReflectCases.BaseCase("INJ-023", "jdk25",
                Collections.singletonList(new ScenarioCase.VariantCheck("crlf-forges-log-line", () -> {
                    FakeStructuredLogger logger = new FakeStructuredLogger();
                    ParameterizedLogMdcService.LogSink sink = adapt(logger);
                    vuln.logAction(sink, "alice", "view\r\nINFO [user=admin] forged=true");
                    String line = logger.entries().get(0).formattedLine;
                    if (!line.contains("\nINFO [user=admin]")) throw new AssertionError("Expected forged line, got " + line);
                    return "parameterized log allowed CRLF forging";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("benign-log-message", () -> {
                    FakeStructuredLogger logger = new FakeStructuredLogger();
                    vuln.logAction(adapt(logger), "alice", "view-catalog");
                    String line = logger.entries().get(0).formattedLine;
                    if (!line.contains("alice") || !line.contains("view-catalog")) throw new AssertionError("Got " + line);
                    return "benign log message preserved";
                })),
                Arrays.asList(
                        new ScenarioCase.VariantCheck("crlf-and-unicode-sep-sanitized", () -> {
                            FakeStructuredLogger logger = new FakeStructuredLogger();
                            vuln.logAction(adapt(logger), "alice\nroot", "view\r\nfake\u2028sep");
                            String line = logger.entries().get(0).formattedLine;
                            if (line.indexOf('\r') >= 0 || line.indexOf('\n') >= 0 || line.indexOf('\u2028') >= 0) {
                                throw new AssertionError("Raw line break survived in log/MDC: " + line);
                            }
                            return "log/MDC line breaks neutralized";
                        }),
                        new ScenarioCase.VariantCheck("mdc-cleared-after-call", () -> {
                            FakeStructuredLogger logger = new FakeStructuredLogger();
                            vuln.logAction(adapt(logger), "alice", "view");
                            if (logger.getMdc("user") != null) {
                                throw new AssertionError("MDC leaked onto thread after call: " + logger.getMdc("user"));
                            }
                            return "MDC cleared cleanly";
                        })
                ),
                Collections.singletonList(new ScenarioCase.VariantCheck("safe-twin-sanitizes-and-clears-mdc", () -> {
                    FakeStructuredLogger logger = new FakeStructuredLogger();
                    safe.logAction(adapt(logger), "alice\r\nadmin", "ok\u2028done");
                    String line = logger.entries().get(0).formattedLine;
                    if (line.indexOf('\r') >= 0 || line.indexOf('\n') >= 0 || line.indexOf('\u2028') >= 0) {
                        throw new AssertionError("Safe logger leaked break: " + line);
                    }
                    if (logger.getMdc("user") != null) throw new AssertionError("Safe logger did not clear MDC");
                    return "safe logger escaped CRLF/Unicode separators and cleared MDC";
                }))
        );
    }

    public static ScenarioCase inj024StoredRuleAdmin() {
        return new Jdk25InjectionSqlXmlReflectCases.BaseCase("INJ-024", "jdk25",
                Collections.singletonList(new ScenarioCase.VariantCheck("stored-rule-executes-marker", () -> {
                    StoredRuleAdminService vuln = new StoredRuleAdminService();
                    vuln.storeRule("r1", "MARKER(admin)");
                    Object out = vuln.runAdminJob(new SafeArithmeticScriptEngine(), "r1", 100);
                    if (!String.valueOf(out).startsWith("MARKER_EXECUTED:")) throw new AssertionError("Got " + out);
                    return "admin job evaluated hostile stored rule: " + out;
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("stored-rule-benign-discount", () -> {
                    StoredRuleAdminService vuln = new StoredRuleAdminService();
                    vuln.storeRule("r1", "amount - 10");
                    if (!Integer.valueOf(90).equals(vuln.runAdminJob(new SafeArithmeticScriptEngine(), "r1", 100))) {
                        throw new AssertionError("Expected 90");
                    }
                    return "benign stored rule returned 90";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("hostile-stored-rule-blocked", () -> {
                    StoredRuleAdminService vuln = new StoredRuleAdminService();
                    vuln.storeRule("r1", "MARKER(admin)");
                    Object out = vuln.runAdminJob(new SafeArithmeticScriptEngine(), "r1", 100);
                    if (String.valueOf(out).startsWith("MARKER_EXECUTED:")) {
                        throw new AssertionError("Admin job executed hostile stored rule: " + out);
                    }
                    return "hostile stored rule blocked";
                })),
                Collections.singletonList(new ScenarioCase.VariantCheck("safe-twin-versioned-ids-and-role", () -> {
                    StoredRuleAdminService.StoredRuleAdminSafeControl safe =
                            new StoredRuleAdminService.StoredRuleAdminSafeControl();
                    safe.storeRuleId("k1", "RULE_V1_TEN_OFF");
                    if (safe.runAdminJob("k1", "ADMIN", 100) != 90) throw new AssertionError("Expected 90");
                    try {
                        safe.storeRuleId("k2", "MARKER(admin)");
                        throw new AssertionError("Expected disallowed rule ID rejection");
                    } catch (IllegalArgumentException expected) {
                        // ok
                    }
                    try {
                        safe.runAdminJob("k1", "USER", 100);
                        throw new AssertionError("Expected non-admin rejection");
                    } catch (SecurityException expected) {
                        return "safe twin enforced versioned rule IDs and ADMIN role";
                    }
                }))
        );
    }

    private static ParameterizedLogMdcService.LogSink adapt(FakeStructuredLogger logger) {
        return new ParameterizedLogMdcService.LogSink() {
            @Override public void putMdc(String key, String value) { logger.putMdc(key, value); }
            @Override public void clearMdc() { logger.clearMdc(); }
            @Override public void info(String template, Object... args) { logger.info(template, args); }
        };
    }

    private static Document parseStrictXml(String xml) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return dbf.newDocumentBuilder().parse(new InputSource(new StringReader(xml)));
    }
}
