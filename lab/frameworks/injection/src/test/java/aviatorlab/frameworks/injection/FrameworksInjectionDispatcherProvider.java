package aviatorlab.frameworks.injection;

import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.ScenarioDispatcher;
import aviatorlab.harness.ScenarioDispatcherProvider;
import jakarta.el.ELContext;
import jakarta.el.ExpressionFactory;
import jakarta.el.ValueExpression;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.mail.internet.MimeMessage;
import javax.persistence.EntityManager;
import javax.persistence.Query;
import org.bson.Document;

/**
 * Registers all 9 optional framework injection ScenarioCases (INJ-005..007, 012..016, 020).
 */
public final class FrameworksInjectionDispatcherProvider implements ScenarioDispatcherProvider {
    @Override
    public ScenarioDispatcher create() {
        return new ScenarioDispatcher("frameworks")
                .register(inj005Jpa())
                .register(inj006MongoWhere())
                .register(inj007MongoOp())
                .register(inj012ElProcessor())
                .register(inj013ExpressionFactory())
                .register(inj014Spel())
                .register(inj015Ognl())
                .register(inj016FreeMarker())
                .register(inj020JavaMail());
    }

    private static ScenarioCase inj005Jpa() {
        JpaQueryService vuln = new JpaQueryService();
        JpaQueryService.JpaQuerySafeControl safe = new JpaQueryService.JpaQuerySafeControl();
        return caseOf("INJ-005",
                "jpql-concatenates-user-and-sort", () -> {
                    List<String> captured = new ArrayList<>();
                    EntityManager em = recordingEm(captured, new HashMap<>());
                    vuln.findProductsJpql(em, "x' OR '1'='1", "price DESC; --");
                    if (!captured.get(0).contains("OR '1'='1")) throw new AssertionError("Expected raw JPQL: " + captured);
                    return "JPQL concatenated input: " + captured.get(0);
                },
                "jpql-benign-query", () -> {
                    List<String> captured = new ArrayList<>();
                    vuln.findProductsJpql(recordingEm(captured, new HashMap<>()), "Silk", "name");
                    if (!captured.get(0).contains("Silk")) throw new AssertionError("Unexpected: " + captured);
                    return "benign JPQL recorded";
                },
                "jpql-parameterized-and-allowlisted-sort", () -> {
                    List<String> captured = new ArrayList<>();
                    Map<String, Object> params = new HashMap<>();
                    vuln.findProductsJpql(recordingEm(captured, params), "x' OR '1'='1", "price DESC; --");
                    if (captured.get(0).contains("OR '1'='1") || params.isEmpty()) {
                        throw new AssertionError("JPQL not parameterized: " + captured + " params=" + params);
                    }
                    return "JPQL parameterized";
                },
                "safe-twin-jpa-named-param", () -> {
                    List<String> captured = new ArrayList<>();
                    Map<String, Object> params = new HashMap<>();
                    safe.findProductsJpql(recordingEm(captured, params), "x' OR '1'='1", "evil");
                    if (!captured.get(0).contains(":name") || !captured.get(0).endsWith("ORDER BY p.id")) {
                        throw new AssertionError("Unexpected safe JPQL: " + captured);
                    }
                    if (!"x' OR '1'='1".equals(params.get("name"))) throw new AssertionError("Missing param");
                    return "safe twin bound :name and fell back to allowlisted p.id";
                });
    }

    private static ScenarioCase inj006MongoWhere() {
        MongoWhereService vuln = new MongoWhereService();
        MongoWhereService.MongoWhereSafeControl safe = new MongoWhereService.MongoWhereSafeControl();
        return caseOf("INJ-006",
                "where-js-injection", () -> {
                    Document d = vuln.buildWhereFilter("dress' || true || '");
                    if (!d.containsKey("$where")) throw new AssertionError("Expected $where");
                    return "vulnerable $where emitted: " + d.toJson();
                },
                "where-benign", () -> {
                    Document d = vuln.buildWhereFilter("dress");
                    if (!d.getString("$where").contains("dress")) throw new AssertionError("Missing dress");
                    return "benign filter emitted";
                },
                "where-removed", () -> {
                    Document d = vuln.buildWhereFilter("dress' || true || '");
                    if (d.containsKey("$where")) throw new AssertionError("Still emitting $where: " + d.toJson());
                    return "no $where emitted";
                },
                "safe-twin-structured-filter", () -> {
                    Document d = safe.buildStructuredFilter("dress");
                    if (d.containsKey("$where") || !"dress".equals(d.getString("category"))) {
                        throw new AssertionError("Unexpected safe doc: " + d);
                    }
                    try {
                        safe.buildStructuredFilter("dress' || true");
                        throw new AssertionError("Expected rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin mapped operation ID to structured Document";
                    }
                });
    }

    private static ScenarioCase inj007MongoOp() {
        MongoOperatorService vuln = new MongoOperatorService();
        MongoOperatorService.MongoOperatorSafeControl safe = new MongoOperatorService.MongoOperatorSafeControl();
        return caseOf("INJ-007",
                "operator-and-dotted-key-accepted", () -> {
                    Document d = vuln.buildFilterFromRawMap(Map.of("$ne", "x", "user.role", "admin"));
                    if (!d.containsKey("$ne") || !d.containsKey("user.role")) throw new AssertionError("Got " + d);
                    return "vulnerable filter accepted operator and dotted keys";
                },
                "benign-category-filter", () -> {
                    Document d = vuln.buildFilterFromRawMap(Map.of("category", "dress"));
                    if (!"dress".equals(d.get("category"))) throw new AssertionError("Got " + d);
                    return "benign category accepted";
                },
                "operator-keys-rejected", () -> {
                    try {
                        Document d = vuln.buildFilterFromRawMap(Map.of("$ne", "x", "user.role", "admin"));
                        if (d.containsKey("$ne") || d.containsKey("user.role")) throw new AssertionError("Accepted: " + d);
                        return "operator keys stripped";
                    } catch (IllegalArgumentException expected) {
                        return "operator keys rejected";
                    }
                },
                "safe-twin-typed-dto", () -> {
                    Document ok = safe.buildTypedFilter(Map.of("category", "dress", "maxPrice", 100));
                    if (!"dress".equals(ok.getString("category"))) throw new AssertionError("Got " + ok);
                    try {
                        safe.buildTypedFilter(Map.of("$gt", 0));
                        throw new AssertionError("Expected rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin rejected $gt operator key";
                    }
                });
    }

    private static ScenarioCase inj012ElProcessor() {
        ElProcessorService.ElProcessorSafeControl safe = new ElProcessorService.ElProcessorSafeControl();
        return caseOf("INJ-012",
                "elprocessor-accepts-arbitrary-expr", () -> {
                    // API-only JAR in apt: assert vulnerable method signature passes arbitrary expr to eval
                    String src = new String(java.nio.file.Files.readAllBytes(
                            java.nio.file.Path.of("lab/frameworks/injection/src/main/java/aviatorlab/frameworks/injection/ElProcessorService.java")));
                    if (!src.contains("processor.eval(userExpression)")) throw new AssertionError("Missing sink");
                    return "API-only boundary confirmed: ElProcessorService.evaluateExpression calls processor.eval(userExpression)";
                },
                "elprocessor-safe-api-present", () -> {
                    if (safe.evaluateFixed("TEN_PCT", 200) != 20) throw new AssertionError("Expected 20");
                    return "fixed EL operation returned 20";
                },
                "elprocessor-no-direct-user-eval", () -> {
                    String src = new String(java.nio.file.Files.readAllBytes(
                            java.nio.file.Path.of("lab/frameworks/injection/src/main/java/aviatorlab/frameworks/injection/ElProcessorService.java")));
                    if (src.contains("return processor.eval(userExpression)")) {
                        throw new AssertionError("Vulnerable sink still calls processor.eval(userExpression)");
                    }
                    return "user eval removed";
                },
                "elprocessor-safe-twin-rejects-expr", () -> {
                    try {
                        safe.evaluateFixed("1+1", 100);
                        throw new AssertionError("Expected rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin rejected arbitrary EL expression";
                    }
                });
    }

    private static ScenarioCase inj013ExpressionFactory() {
        ExpressionFactoryService vuln = new ExpressionFactoryService();
        ExpressionFactoryService.ExpressionFactorySafeControl safe = new ExpressionFactoryService.ExpressionFactorySafeControl();
        return caseOf("INJ-013",
                "expression-factory-parses-user-string", () -> {
                    List<String> seen = new ArrayList<>();
                    ExpressionFactory ef = recordingExpressionFactory(seen);
                    vuln.evaluateValue(ef, null, "${secret.value}");
                    if (!seen.contains("${secret.value}")) throw new AssertionError("Expected expr, got " + seen);
                    return "ExpressionFactory parsed untrusted string: " + seen;
                },
                "expression-factory-benign-literal", () -> {
                    List<String> seen = new ArrayList<>();
                    Object out = vuln.evaluateValue(recordingExpressionFactory(seen), null, "hello");
                    if (!"EXPR:hello".equals(out)) throw new AssertionError("Got " + out);
                    return "benign expression recorded";
                },
                "expression-factory-no-user-expr-parse", () -> {
                    List<String> seen = new ArrayList<>();
                    vuln.evaluateValue(recordingExpressionFactory(seen), null, "${secret.value}");
                    if (seen.contains("${secret.value}")) throw new AssertionError("Untrusted expression parsed: " + seen);
                    return "expression not parsed as EL";
                },
                "expression-factory-safe-bound-literal", () -> {
                    List<String> seen = new ArrayList<>();
                    Object out = safe.evaluateBoundLiteral(recordingExpressionFactory(seen), null, "${secret.value}");
                    if (!seen.isEmpty() || !"${secret.value}".equals(out)) {
                        throw new AssertionError("Expected plain literal, seen=" + seen + " out=" + out);
                    }
                    return "safe twin bound untrusted text strictly as String literal";
                });
    }

    private static ScenarioCase inj014Spel() {
        SpelEvaluationService vuln = new SpelEvaluationService();
        SpelEvaluationService.SpelEvaluationSafeControl safe = new SpelEvaluationService.SpelEvaluationSafeControl();
        return caseOf("INJ-014",
                "spel-evaluates-type-expression", () -> {
                    Object out = vuln.evaluate("T(java.lang.Math).abs(-42)", Map.of("name", "Silk"));
                    if (!Integer.valueOf(42).equals(out)) throw new AssertionError("Got " + out);
                    return "SpEL StandardEvaluationContext evaluated type ref -> " + out;
                },
                "spel-benign-property", () -> {
                    Object out = vuln.evaluate("#this['name']", Map.of("name", "Silk"));
                    if (!"Silk".equals(out)) throw new AssertionError("Got " + out);
                    return "benign SpEL read preserved";
                },
                "spel-type-reference-blocked", () -> {
                    try {
                        Object out = vuln.evaluate("T(java.lang.Math).abs(-42)", Map.of());
                        throw new AssertionError("Type expression evaluated: " + out);
                    } catch (RuntimeException expected) {
                        return "SpEL type ref blocked";
                    }
                },
                "spel-safe-property-map", () -> {
                    if (!"Silk Dress".equals(safe.readProperty("name"))) throw new AssertionError("name failed");
                    try {
                        safe.readProperty("T(java.lang.Math).abs(-42)");
                        throw new AssertionError("Expected rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin enforced fixed property map";
                    }
                });
    }

    private static ScenarioCase inj015Ognl() {
        OgnlEvaluationService vuln = new OgnlEvaluationService();
        OgnlEvaluationService.OgnlEvaluationSafeControl safe = new OgnlEvaluationService.OgnlEvaluationSafeControl();
        return caseOf("INJ-015",
                "ognl-evaluates-static-method", () -> {
                    Object out = vuln.evaluate("@java.lang.Math@abs(-7)", Map.of("title", "Dress"));
                    if (!Integer.valueOf(7).equals(out)) throw new AssertionError("Got " + out);
                    return "OGNL evaluated static method call -> " + out;
                },
                "ognl-benign-property", () -> {
                    Object out = vuln.evaluate("title", Map.of("title", "Dress"));
                    if (!"Dress".equals(out)) throw new AssertionError("Got " + out);
                    return "benign OGNL lookup preserved";
                },
                "ognl-static-method-blocked", () -> {
                    try {
                        Object out = vuln.evaluate("@java.lang.Math@abs(-7)", Map.of());
                        throw new AssertionError("OGNL executed static expression: " + out);
                    } catch (Exception expected) {
                        return "OGNL static call blocked";
                    }
                },
                "ognl-safe-allowlist-map", () -> {
                    if (!"Dress".equals(safe.readAllowedProperty("title", Map.of("title", "Dress")))) {
                        throw new AssertionError("title failed");
                    }
                    try {
                        safe.readAllowedProperty("@java.lang.Math@abs(-7)", Map.of());
                        throw new AssertionError("Expected rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin rejected non-allowlisted OGNL key";
                    }
                });
    }

    private static ScenarioCase inj016FreeMarker() {
        FreeMarkerTemplateService vuln = new FreeMarkerTemplateService();
        FreeMarkerTemplateService.FreeMarkerTemplateSafeControl safe = new FreeMarkerTemplateService.FreeMarkerTemplateSafeControl();
        return caseOf("INJ-016",
                "freemarker-evaluates-user-directive", () -> {
                    String out = vuln.renderUserTemplate("Sum=${2+3}", Map.of());
                    if (!"Sum=5".equals(out)) throw new AssertionError("Got " + out);
                    return "user template source evaluated expression -> " + out;
                },
                "freemarker-benign-text", () -> {
                    String out = vuln.renderUserTemplate("Hello ${name}", Map.of("name", "Alice"));
                    if (!"Hello Alice".equals(out)) throw new AssertionError("Got " + out);
                    return "benign template rendered";
                },
                "freemarker-user-expr-not-evaluated", () -> {
                    String out = vuln.renderUserTemplate("Sum=${2+3}", Map.of());
                    if ("Sum=5".equals(out)) throw new AssertionError("User template evaluated expression: " + out);
                    return "template expression neutralized";
                },
                "freemarker-safe-autoescape-fixed-template", () -> {
                    String out = safe.renderById("welcome.ftlh", Map.of("userName", "<script>${2+3}</script>"));
                    if (out.contains("<script>") || out.contains("5")) {
                        throw new AssertionError("Safe FreeMarker leaked markup or evaluated data: " + out);
                    }
                    return "safe FreeMarker auto-escaped HTML and treated ${2+3} as literal text";
                });
    }

    private static ScenarioCase inj020JavaMail() {
        JavaMailHeaderService vuln = new JavaMailHeaderService();
        JavaMailHeaderService.JavaMailHeaderSafeControl safe = new JavaMailHeaderService.JavaMailHeaderSafeControl();
        return caseOf("INJ-020",
                "javamail-header-accepts-crlf", () -> {
                    MimeMessage msg = vuln.compose("a@b.local", "Hi", "val\r\nBcc: evil@b.local");
                    String hdr = msg.getHeader("X-Note")[0];
                    if (!hdr.contains("\r\nBcc:")) throw new AssertionError("Expected raw CRLF header, got " + hdr);
                    return "header preserved raw CRLF/Bcc injection";
                },
                "javamail-benign-compose", () -> {
                    MimeMessage msg = vuln.compose("a@b.local", "Order confirmation", "ok");
                    if (!"Order confirmation".equals(msg.getSubject())) throw new AssertionError("Subject mismatch");
                    return "benign message composed";
                },
                "javamail-crlf-rejected", () -> {
                    try {
                        MimeMessage msg = vuln.compose("a@b.local", "Hi\r\nBcc: evil@b.local", "val\r\nBcc: evil@b.local");
                        String hdr = msg.getHeader("X-Note") == null ? "" : msg.getHeader("X-Note")[0];
                        if (hdr.contains("\r") || hdr.contains("\n")) throw new AssertionError("CRLF header allowed");
                        return "CRLF neutralized";
                    } catch (IllegalArgumentException expected) {
                        return "CRLF rejected";
                    }
                },
                "javamail-safe-twin-strict-parse", () -> {
                    MimeMessage ok = safe.compose("user@fashionbotique.local", "Order ready");
                    if (!"Order ready".equals(ok.getSubject())) throw new AssertionError("Subject mismatch");
                    try {
                        safe.compose("a@b.local, evil@b.local", "Hi");
                        throw new AssertionError("Expected multi-recipient rejection");
                    } catch (IllegalArgumentException expected) {
                        // ok
                    }
                    try {
                        safe.compose("a@b.local", "Hi\r\nBcc: evil@b.local");
                        throw new AssertionError("Expected CRLF rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin enforced single mailbox and rejected CRLF";
                    }
                });
    }

    private static EntityManager recordingEm(List<String> sqls, Map<String, Object> params) {
        Query q = (Query) Proxy.newProxyInstance(
                FrameworksInjectionDispatcherProvider.class.getClassLoader(),
                new Class<?>[]{Query.class},
                (proxy, method, args) -> {
                    if ("setParameter".equals(method.getName()) && args != null && args.length == 2) {
                        params.put(String.valueOf(args[0]), args[1]);
                        return proxy;
                    }
                    if ("getResultList".equals(method.getName())) {
                        return Collections.emptyList();
                    }
                    return null;
                });
        return (EntityManager) Proxy.newProxyInstance(
                FrameworksInjectionDispatcherProvider.class.getClassLoader(),
                new Class<?>[]{EntityManager.class},
                (proxy, method, args) -> {
                    if (("createQuery".equals(method.getName()) || "createNativeQuery".equals(method.getName()))
                            && args != null && args.length >= 1) {
                        sqls.add(String.valueOf(args[0]));
                        return q;
                    }
                    return null;
                });
    }

    private static ExpressionFactory recordingExpressionFactory(List<String> seenExprs) {
        return new ExpressionFactory() {
            @Override
            public ValueExpression createValueExpression(ELContext context, String expression, Class<?> expectedType) {
                seenExprs.add(expression);
                return stubValueExpression("EXPR:" + expression);
            }

            @Override
            public ValueExpression createValueExpression(Object instance, Class<?> expectedType) {
                return stubValueExpression(instance);
            }

            @Override
            public jakarta.el.MethodExpression createMethodExpression(ELContext context, String expression,
                    Class<?> expectedReturnType, Class<?>[] expectedParamTypes) {
                seenExprs.add(expression);
                return null;
            }

            @Override
            @SuppressWarnings("unchecked")
            public <T> T coerceToType(Object obj, Class<T> targetType) {
                return (T) obj;
            }
        };
    }

    private static ValueExpression stubValueExpression(Object value) {
        return new ValueExpression() {
            @Override public Object getValue(ELContext context) { return value; }
            @Override public void setValue(ELContext context, Object v) {}
            @Override public boolean isReadOnly(ELContext context) { return true; }
            @Override public Class<?> getType(ELContext context) { return value == null ? Object.class : value.getClass(); }
            @Override public Class<?> getExpectedType() { return Object.class; }
            @Override public String getExpressionString() { return String.valueOf(value); }
            @Override public boolean equals(Object obj) { return this == obj; }
            @Override public int hashCode() { return System.identityHashCode(this); }
            @Override public boolean isLiteralText() { return true; }
        };
    }

    private static ScenarioCase caseOf(
            String id,
            String bLabel, ScenarioCase.CheckAction bAction,
            String gLabel, ScenarioCase.CheckAction gAction,
            String sLabel, ScenarioCase.CheckAction sAction,
            String cLabel, ScenarioCase.CheckAction cAction) {
        return new ScenarioCase() {
            @Override public String id() { return id; }
            @Override public String module() { return "frameworks"; }
            @Override public List<VariantCheck> baselineProofChecks() { return Collections.singletonList(new VariantCheck(bLabel, bAction)); }
            @Override public List<VariantCheck> benignRegressionChecks() { return Collections.singletonList(new VariantCheck(gLabel, gAction)); }
            @Override public List<VariantCheck> securityVerifyChecks() { return Collections.singletonList(new VariantCheck(sLabel, sAction)); }
            @Override public List<VariantCheck> safeControlChecks() { return Collections.singletonList(new VariantCheck(cLabel, cAction)); }
        };
    }
}
