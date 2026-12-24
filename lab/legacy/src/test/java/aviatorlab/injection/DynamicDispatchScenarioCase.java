package aviatorlab.injection;

import aviatorlab.LegacyScenarioDispatcher;
import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.doubles.FakeServletDispatcherDouble;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

public final class DynamicDispatchScenarioCase implements ScenarioCase {
    private final LegacyScenarioDispatcher dispatcher = new LegacyScenarioDispatcher();

    @Override public String id() { return "INJ-019"; }
    @Override public String module() { return "legacy"; }

    @Override
    public List<VariantCheck> baselineProofChecks() {
        return Collections.singletonList(
                new VariantCheck("web-inf-forward-allowed", () -> {
                    FakeServletDispatcherDouble req = new FakeServletDispatcherDouble();
                    dispatcher.dispatchForward(false, req.asRequest(), req.asResponse(), "/WEB-INF/web.xml", "USER");
                    String path = req.dispatches().get(0).path;
                    if (!"/WEB-INF/web.xml".equals(path)) {
                        throw new AssertionError("Expected vulnerable forward to /WEB-INF/web.xml, got " + path);
                    }
                    return "vulnerable forward reached " + path;
                })
        );
    }

    @Override
    public List<VariantCheck> benignRegressionChecks() {
        return Collections.singletonList(
                new VariantCheck("catalog-view-forward", () -> {
                    FakeServletDispatcherDouble req = new FakeServletDispatcherDouble();
                    dispatcher.dispatchForward(false, req.asRequest(), req.asResponse(), "/WEB-INF/views/catalog.jsp", "USER");
                    if (req.dispatches().size() != 1) throw new AssertionError("Expected 1 dispatch");
                    return "forward executed";
                })
        );
    }

    @Override
    public List<VariantCheck> securityVerifyChecks() {
        return Arrays.asList(
                checkBlocked("forward-web-inf-xml", true, "/WEB-INF/web.xml", "USER"),
                checkBlocked("forward-encoded-traversal", true, "/%2e%2e/WEB-INF/web.xml", "USER"),
                checkBlocked("include-web-inf-xml", false, "/WEB-INF/web.xml", "USER")
        );
    }

    @Override
    public List<VariantCheck> safeControlChecks() {
        return Arrays.asList(
                new VariantCheck("safe-twin-allows-catalog-route", () -> {
                    FakeServletDispatcherDouble req = new FakeServletDispatcherDouble();
                    dispatcher.dispatchForward(true, req.asRequest(), req.asResponse(), "catalog", "USER");
                    if (!"/WEB-INF/views/catalog.jsp".equals(req.dispatches().get(0).path)) {
                        throw new AssertionError("Unexpected route target");
                    }
                    return "allowlisted route mapped cleanly";
                }),
                new VariantCheck("safe-twin-blocks-admin-for-user", () -> {
                    FakeServletDispatcherDouble req = new FakeServletDispatcherDouble();
                    try {
                        dispatcher.dispatchForward(true, req.asRequest(), req.asResponse(), "admin-home", "USER");
                        throw new AssertionError("Expected SecurityException for non-admin");
                    } catch (SecurityException expected) {
                        return "non-admin rejected from admin-home";
                    }
                }),
                new VariantCheck("safe-twin-rejects-arbitrary-path", () -> {
                    FakeServletDispatcherDouble req = new FakeServletDispatcherDouble();
                    try {
                        dispatcher.dispatchInclude(true, req.asRequest(), req.asResponse(), "/WEB-INF/web.xml");
                        throw new AssertionError("Expected arbitrary include to be rejected");
                    } catch (IllegalArgumentException expected) {
                        return "arbitrary include rejected";
                    }
                })
        );
    }

    private VariantCheck checkBlocked(String label, boolean forward, String target, String role) {
        return new VariantCheck(label, () -> {
            FakeServletDispatcherDouble req = new FakeServletDispatcherDouble();
            try {
                if (forward) {
                    dispatcher.dispatchForward(false, req.asRequest(), req.asResponse(), target, role);
                } else {
                    dispatcher.dispatchInclude(false, req.asRequest(), req.asResponse(), target);
                }
                throw new AssertionError("Unsafe dispatch allowed target: " + target);
            } catch (IllegalArgumentException | SecurityException expected) {
                return label + " blocked";
            }
        });
    }
}
