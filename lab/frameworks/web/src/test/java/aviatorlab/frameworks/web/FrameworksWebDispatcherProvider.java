package aviatorlab.frameworks.web;

import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.ScenarioDispatcher;
import aviatorlab.harness.ScenarioDispatcherProvider;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Exposes WEB-005 four-mode ScenarioCase to HarnessCli via ServiceLoader.
 */
public final class FrameworksWebDispatcherProvider implements ScenarioDispatcherProvider {
    @Override
    public ScenarioDispatcher create() {
        return new ScenarioDispatcher("frameworks")
                .register(web005Sanitizer());
    }

    private static ScenarioCase web005Sanitizer() {
        RichTextSanitizerService vuln = new RichTextSanitizerService();
        RichTextSanitizerService.RichTextSanitizerSafeControl safe =
                new RichTextSanitizerService.RichTextSanitizerSafeControl();
        return new ScenarioCase() {
            @Override public String id() { return "WEB-005"; }
            @Override public String module() { return "frameworks"; }

            @Override
            public List<VariantCheck> baselineProofChecks() {
                return Collections.singletonList(new VariantCheck("naive-blacklist-allows-svg-onload", () -> {
                    String out = vuln.sanitizeNaive("<svg/onload=marker()>hi");
                    if (!out.toLowerCase().contains("onload")) throw new AssertionError("Expected bypass, got " + out);
                    return "naive sanitizer retained active svg/onload: " + out;
                }));
            }

            @Override
            public List<VariantCheck> benignRegressionChecks() {
                return Collections.singletonList(new VariantCheck("allows-basic-formatting", () -> {
                    String out = vuln.sanitizeNaive("<p><b>Silk</b> dress</p>");
                    if (!out.contains("<b>Silk</b>")) throw new AssertionError("Formatting lost: " + out);
                    return "formatting preserved";
                }));
            }

            @Override
            public List<VariantCheck> securityVerifyChecks() {
                return Arrays.asList(
                        new VariantCheck("svg-onload-stripped", () -> {
                            String out = vuln.sanitizeNaive("<svg/onload=marker()>hi");
                            if (out.toLowerCase().contains("onload") || out.toLowerCase().contains("<svg")) {
                                throw new AssertionError("Unsafe svg/onload survived: " + out);
                            }
                            return "svg/onload stripped";
                        }),
                        new VariantCheck("nested-script-mutation-stripped", () -> {
                            String out = vuln.sanitizeNaive("<scr<script>ipt>marker()</scr</script>ipt>");
                            if (out.toLowerCase().contains("<script") || out.toLowerCase().contains("marker()")) {
                                throw new AssertionError("Nested script mutation survived: " + out);
                            }
                            return "nested script stripped";
                        })
                );
            }

            @Override
            public List<VariantCheck> safeControlChecks() {
                return Arrays.asList(
                        new VariantCheck("owasp-blocks-svg-and-nested-script", () -> {
                            String s1 = safe.sanitize("<svg/onload=marker()>hi");
                            String s2 = safe.sanitize("<scr<script>ipt>marker()</scr</script>ipt>");
                            String s3 = safe.sanitize("<a href=\"java&#x73;cript:marker()\">click</a>");
                            if (s1.toLowerCase().contains("onload") || s1.toLowerCase().contains("<svg")) {
                                throw new AssertionError("OWASP leaked svg: " + s1);
                            }
                            if (s2.toLowerCase().contains("<script")) {
                                throw new AssertionError("OWASP leaked script: " + s2);
                            }
                            if (s3.toLowerCase().contains("javascript:")) {
                                throw new AssertionError("OWASP leaked javascript href: " + s3);
                            }
                            return "OWASP sanitizer stripped svg, nested script, and entity-encoded javascript URL";
                        }),
                        new VariantCheck("owasp-preserves-safe-formatting-and-https", () -> {
                            String out = safe.sanitize("<p><b>Silk</b> <a href=\"https://example.local/item\">view</a></p>");
                            if (!out.contains("<b>Silk</b>") || !out.contains("https://example.local/item") || !out.contains("nofollow")) {
                                throw new AssertionError("Safe markup lost: " + out);
                            }
                            return "OWASP sanitizer preserved safe formatting and HTTPS link with rel=nofollow";
                        })
                );
            }
        };
    }
}
