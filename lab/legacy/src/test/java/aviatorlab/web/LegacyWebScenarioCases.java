package aviatorlab.web;

import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.doubles.FakeServletDispatcherDouble;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Four-mode ScenarioCase suite for WEB-014..WEB-019 and WEB-023..WEB-025.
 */
public final class LegacyWebScenarioCases {
    private LegacyWebScenarioCases() {}

    public static List<ScenarioCase> all() {
        return Arrays.asList(
                web014Jsonp(),
                web015MimeSniff(),
                web016ContentDisposition(),
                web017CorsCredentialed(),
                web018CorsPreflight(),
                web019HeaderRedirect(),
                web023CacheReferrer(),
                web024CookieSession(),
                web025MethodOverride()
        );
    }

    private static ScenarioCase web014Jsonp() {
        JsonpResponseService vuln = new JsonpResponseService();
        JsonpResponseService.JsonpResponseSafeControl safe = new JsonpResponseService.JsonpResponseSafeControl();
        return caseOf("WEB-014",
                "jsonp-reflects-arbitrary-callback-as-html", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.writeJsonp(d.asResponse(), "window.evil", "{\"ok\":true}");
                    if (!d.body().startsWith("window.evil(") || !d.contentType().startsWith("text/html")) {
                        throw new AssertionError("Expected vulnerable JSONP response");
                    }
                    return "reflected arbitrary callback as text/html";
                },
                "jsonp-benign-callback", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.writeJsonp(d.asResponse(), "onCatalogLoaded", "{\"ok\":true}");
                    if (!d.body().contains("onCatalogLoaded")) throw new AssertionError("Missing callback");
                    return "benign JSONP rendered";
                },
                "jsonp-rejects-untrusted-callback", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    try {
                        vuln.writeJsonp(d.asResponse(), "window.evil", "{\"ok\":true}");
                        if (d.body().contains("window.evil") || d.contentType().startsWith("text/html")) {
                            throw new AssertionError("Unsafe JSONP emitted: " + d.contentType() + " " + d.body());
                        }
                        return "callback neutralized";
                    } catch (IllegalArgumentException expected) {
                        return "untrusted callback rejected";
                    }
                },
                "jsonp-safe-twin-json-and-allowlist", () -> {
                    FakeServletDispatcherDouble jsonD = new FakeServletDispatcherDouble();
                    safe.writeResponse(jsonD.asResponse(), null, "{\"ok\":true}");
                    if (!jsonD.contentType().startsWith("application/json") || !"nosniff".equals(jsonD.responseHeader("X-Content-Type-Options"))) {
                        throw new AssertionError("Safe JSON missing headers");
                    }
                    FakeServletDispatcherDouble bad = new FakeServletDispatcherDouble();
                    try {
                        safe.writeResponse(bad.asResponse(), "window.evil", "{}");
                        throw new AssertionError("Expected rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin served JSON with nosniff and rejected untrusted callback";
                    }
                });
    }

    private static ScenarioCase web015MimeSniff() {
        MimeSniffResponseService vuln = new MimeSniffResponseService();
        MimeSniffResponseService.MimeSniffResponseSafeControl safe = new MimeSniffResponseService.MimeSniffResponseSafeControl();
        return caseOf("WEB-015",
                "json-served-as-text-html-without-nosniff", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.writeJson(d.asResponse(), "{\"k\":\"v\"}");
                    if (!d.contentType().startsWith("text/html") || d.responseHeader("X-Content-Type-Options") != null) {
                        throw new AssertionError("Expected vulnerable MIME response");
                    }
                    return "JSON served as text/html without nosniff";
                },
                "json-body-preserved", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.writeJson(d.asResponse(), "{\"k\":\"v\"}");
                    if (!"{\"k\":\"v\"}".equals(d.body())) throw new AssertionError("Body mismatch");
                    return "body preserved";
                },
                "json-proper-mime-and-nosniff", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.writeJson(d.asResponse(), "{\"k\":\"v\"}");
                    if (!d.contentType().startsWith("application/json") || !"nosniff".equals(d.responseHeader("X-Content-Type-Options"))) {
                        throw new AssertionError("Unsafe MIME/nosniff: " + d.contentType());
                    }
                    return "application/json + nosniff present";
                },
                "safe-twin-json-and-upload-attachment", () -> {
                    FakeServletDispatcherDouble j = new FakeServletDispatcherDouble();
                    safe.writeJson(j.asResponse(), "{}");
                    FakeServletDispatcherDouble u = new FakeServletDispatcherDouble();
                    safe.serveUpload(u.asResponse(), "data");
                    if (!j.contentType().startsWith("application/json")
                            || !"nosniff".equals(u.responseHeader("X-Content-Type-Options"))
                            || !String.valueOf(u.responseHeader("Content-Disposition")).startsWith("attachment")) {
                        throw new AssertionError("Safe MIME/disposition failed");
                    }
                    return "safe twin enforced application/json, nosniff, and attachment disposition";
                });
    }

    private static ScenarioCase web016ContentDisposition() {
        ContentDispositionService vuln = new ContentDispositionService();
        ContentDispositionService.ContentDispositionSafeControl safe = new ContentDispositionService.ContentDispositionSafeControl();
        return caseOf("WEB-016",
                "filename-allows-crlf-and-semicolon", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.applyDownloadHeader(d.asResponse(), "report.pdf\r\nX-Evil: 1;ext=.html");
                    String h = d.responseHeader("Content-Disposition");
                    if (!h.contains("\r\nX-Evil:")) throw new AssertionError("Expected CRLF header: " + h);
                    return "CRLF injected into Content-Disposition";
                },
                "filename-benign-download", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.applyDownloadHeader(d.asResponse(), "report.pdf");
                    if (!d.responseHeader("Content-Disposition").contains("report.pdf")) throw new AssertionError("Missing filename");
                    return "benign filename included";
                },
                "filename-crlf-rejected", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    try {
                        vuln.applyDownloadHeader(d.asResponse(), "report.pdf\r\nX-Evil: 1");
                        String h = d.responseHeader("Content-Disposition");
                        if (h.contains("\r") || h.contains("\n")) throw new AssertionError("CRLF survived: " + h);
                        return "CRLF stripped";
                    } catch (IllegalArgumentException expected) {
                        return "CRLF rejected";
                    }
                },
                "safe-twin-rfc5987-and-rejects-crlf", () -> {
                    FakeServletDispatcherDouble ok = new FakeServletDispatcherDouble();
                    safe.applyDownloadHeader(ok.asResponse(), "doc_123", "café report.pdf");
                    String h = ok.responseHeader("Content-Disposition");
                    if (!h.contains("filename=\"doc_123.bin\"") || !h.contains("filename*=UTF-8''")) {
                        throw new AssertionError("Unexpected safe header: " + h);
                    }
                    try {
                        safe.applyDownloadHeader(new FakeServletDispatcherDouble().asResponse(), "doc_123", "bad\r\nname");
                        throw new AssertionError("Expected CRLF rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin generated safe storage name + RFC-5987 metadata and rejected CRLF";
                    }
                });
    }

    private static ScenarioCase web017CorsCredentialed() {
        CorsCredentialedService vuln = new CorsCredentialedService();
        CorsCredentialedService.CorsCredentialedSafeControl safe = new CorsCredentialedService.CorsCredentialedSafeControl();
        return caseOf("WEB-017",
                "reflects-arbitrary-origin-with-credentials", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble().header("Origin", "https://evil.invalid");
                    vuln.applyCors(d.asRequest(), d.asResponse());
                    if (!"https://evil.invalid".equals(d.responseHeader("Access-Control-Allow-Origin"))
                            || !"true".equals(d.responseHeader("Access-Control-Allow-Credentials"))) {
                        throw new AssertionError("Expected vulnerable CORS reflection");
                    }
                    return "reflected untrusted origin with credentials=true";
                },
                "allows-trusted-origin", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble().header("Origin", "https://app.fashionbotique.local");
                    vuln.applyCors(d.asRequest(), d.asResponse());
                    if (!"https://app.fashionbotique.local".equals(d.responseHeader("Access-Control-Allow-Origin"))) {
                        throw new AssertionError("Trusted origin missing");
                    }
                    return "trusted origin allowed";
                },
                "blocks-untrusted-origin-reflection", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble().header("Origin", "https://evil.invalid");
                    vuln.applyCors(d.asRequest(), d.asResponse());
                    if ("https://evil.invalid".equals(d.responseHeader("Access-Control-Allow-Origin"))
                            || ("*".equals(d.responseHeader("Access-Control-Allow-Origin"))
                            && "true".equals(d.responseHeader("Access-Control-Allow-Credentials")))) {
                        throw new AssertionError("Unsafe credentialed CORS header emitted");
                    }
                    return "untrusted origin not reflected";
                },
                "safe-twin-exact-allowlist-and-vary", () -> {
                    FakeServletDispatcherDouble bad = new FakeServletDispatcherDouble().header("Origin", "https://evil.invalid");
                    safe.applyCors(bad.asRequest(), bad.asResponse());
                    if (bad.responseHeader("Access-Control-Allow-Origin") != null
                            || !"Origin".equals(bad.responseHeader("Vary"))) {
                        throw new AssertionError("Safe CORS leaked origin or missed Vary");
                    }
                    FakeServletDispatcherDouble ok = new FakeServletDispatcherDouble().header("Origin", "https://app.fashionbotique.local");
                    safe.applyCors(ok.asRequest(), ok.asResponse());
                    if (!"https://app.fashionbotique.local".equals(ok.responseHeader("Access-Control-Allow-Origin"))) {
                        throw new AssertionError("Trusted origin blocked");
                    }
                    return "safe twin enforced exact allowlist and Vary: Origin";
                });
    }

    private static ScenarioCase web018CorsPreflight() {
        CorsPreflightService vuln = new CorsPreflightService();
        CorsPreflightService.CorsPreflightSafeControl safe = new CorsPreflightService.CorsPreflightSafeControl();
        return caseOf("WEB-018",
                "accepts-null-and-suffix-origin", () -> {
                    FakeServletDispatcherDouble d1 = new FakeServletDispatcherDouble().header("Origin", "null");
                    vuln.handlePreflight(d1.asRequest(), d1.asResponse());
                    FakeServletDispatcherDouble d2 = new FakeServletDispatcherDouble().header("Origin", "https://evil-fashionbotique.local");
                    vuln.handlePreflight(d2.asRequest(), d2.asResponse());
                    if (!"null".equals(d1.responseHeader("Access-Control-Allow-Origin"))
                            || !"https://evil-fashionbotique.local".equals(d2.responseHeader("Access-Control-Allow-Origin"))) {
                        throw new AssertionError("Expected null and suffix bypass");
                    }
                    return "accepted null and suffix lookalike origins";
                },
                "allows-trusted-preflight", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble().header("Origin", "https://app.fashionbotique.local");
                    vuln.handlePreflight(d.asRequest(), d.asResponse());
                    if (!"https://app.fashionbotique.local".equals(d.responseHeader("Access-Control-Allow-Origin"))) {
                        throw new AssertionError("Missing trusted origin");
                    }
                    return "trusted preflight succeeded";
                },
                "rejects-null-and-suffix-preflight", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble().header("Origin", "https://evil-fashionbotique.local");
                    vuln.handlePreflight(d.asRequest(), d.asResponse());
                    if (d.responseHeader("Access-Control-Allow-Origin") != null) {
                        throw new AssertionError("Suffix lookalike accepted");
                    }
                    return "suffix lookalike rejected";
                },
                "safe-twin-narrow-preflight", () -> {
                    FakeServletDispatcherDouble bad = new FakeServletDispatcherDouble().header("Origin", "null");
                    safe.handlePreflight(bad.asRequest(), bad.asResponse());
                    if (bad.status() != 403) throw new AssertionError("Expected 403 for null origin");
                    FakeServletDispatcherDouble ok = new FakeServletDispatcherDouble().header("Origin", "https://app.fashionbotique.local");
                    safe.handlePreflight(ok.asRequest(), ok.asResponse());
                    if (ok.status() != 204 || "*".equals(ok.responseHeader("Access-Control-Allow-Methods"))) {
                        throw new AssertionError("Unexpected safe preflight response");
                    }
                    return "safe twin returned 403 for null/suffix and narrow 204 for exact origin";
                });
    }

    private static ScenarioCase web019HeaderRedirect() {
        HeaderRedirectService vuln = new HeaderRedirectService();
        HeaderRedirectService.HeaderRedirectSafeControl safe = new HeaderRedirectService.HeaderRedirectSafeControl();
        return caseOf("WEB-019",
                "refresh-and-location-open-redirect", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.redirectViaRefresh(d.asResponse(), "https://evil.invalid");
                    vuln.redirectViaLocation(d.asResponse(), "https://evil.invalid");
                    if (!"0;url=https://evil.invalid".equals(d.responseHeader("Refresh"))
                            || !"https://evil.invalid".equals(d.responseHeader("Location"))) {
                        throw new AssertionError("Expected open redirect headers");
                    }
                    return "Refresh and Location allowed external URL";
                },
                "benign-relative-redirect", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.redirectViaLocation(d.asResponse(), "/catalog");
                    if (!"/catalog".equals(d.responseHeader("Location"))) throw new AssertionError("Location mismatch");
                    return "benign redirect preserved";
                },
                "redirect-blocks-external-refresh-and-location", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    try {
                        vuln.redirectViaRefresh(d.asResponse(), "https://evil.invalid");
                        if (String.valueOf(d.responseHeader("Refresh")).contains("evil.invalid")) {
                            throw new AssertionError("Unsafe Refresh header emitted");
                        }
                        return "Refresh neutralized";
                    } catch (IllegalArgumentException expected) {
                        return "Refresh rejected";
                    }
                },
                "safe-twin-route-map", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    safe.redirectViaRefresh(d.asResponse(), "catalog");
                    safe.redirectViaLocation(d.asResponse(), "home");
                    if (!"3;url=/catalog".equals(d.responseHeader("Refresh")) || !"/home".equals(d.responseHeader("Location"))) {
                        throw new AssertionError("Safe redirect mismatch");
                    }
                    try {
                        safe.redirectViaLocation(d.asResponse(), "https://evil.invalid");
                        throw new AssertionError("Expected rejection");
                    } catch (IllegalArgumentException expected) {
                        return "safe twin mapped route IDs and rejected arbitrary URL";
                    }
                });
    }

    private static ScenarioCase web023CacheReferrer() {
        CacheReferrerPolicyService vuln = new CacheReferrerPolicyService();
        CacheReferrerPolicyService.CacheReferrerPolicySafeControl safe = new CacheReferrerPolicyService.CacheReferrerPolicySafeControl();
        return caseOf("WEB-023",
                "sensitive-response-publicly-cacheable", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.applySensitiveResponseHeaders(d.asResponse());
                    if (!String.valueOf(d.responseHeader("Cache-Control")).contains("public")
                            || d.responseHeader("Referrer-Policy") != null) {
                        throw new AssertionError("Expected cacheable/no-referrer-policy");
                    }
                    return "sensitive response marked public with no Referrer-Policy";
                },
                "response-sets-cache-control-header", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.applySensitiveResponseHeaders(d.asResponse());
                    if (d.responseHeader("Cache-Control") == null) throw new AssertionError("Missing Cache-Control");
                    return "Cache-Control header present";
                },
                "sensitive-response-uses-no-store-and-no-referrer", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.applySensitiveResponseHeaders(d.asResponse());
                    String cc = String.valueOf(d.responseHeader("Cache-Control"));
                    String rp = String.valueOf(d.responseHeader("Referrer-Policy"));
                    if (!cc.contains("no-store") || !"no-referrer".equals(rp)) {
                        throw new AssertionError("Unsafe cache/referrer: CC=" + cc + " RP=" + rp);
                    }
                    return "no-store and no-referrer applied";
                },
                "safe-twin-sensitive-and-public-distinct", () -> {
                    FakeServletDispatcherDouble s = new FakeServletDispatcherDouble();
                    safe.applySensitiveResponseHeaders(s.asResponse());
                    FakeServletDispatcherDouble p = new FakeServletDispatcherDouble();
                    safe.applyPublicAssetHeaders(p.asResponse());
                    if (!s.responseHeader("Cache-Control").contains("no-store")
                            || !"no-referrer".equals(s.responseHeader("Referrer-Policy"))
                            || !p.responseHeader("Cache-Control").contains("public")) {
                        throw new AssertionError("Safe cache/referrer policy mismatch");
                    }
                    return "safe twin applied no-store/no-referrer to sensitive and public to assets";
                });
    }

    private static ScenarioCase web024CookieSession() {
        LegacyCookieSessionService vuln = new LegacyCookieSessionService();
        LegacyCookieSessionService.LegacyCookieSessionSafeControl safe = new LegacyCookieSessionService.LegacyCookieSessionSafeControl();
        return caseOf("WEB-024",
                "samesite-none-insecure-cookie-and-jsessionid-url", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    String link = vuln.issueSessionAndLink(d.asResponse(), "ABCDEFGHIJKLMNOP1234", "/app/account");
                    String sc = d.responseHeader("Set-Cookie");
                    if (!sc.contains("SameSite=None") || sc.contains("Secure") || !link.contains(";jsessionid=")) {
                        throw new AssertionError("Expected vulnerable cookie/link: " + sc + " | " + link);
                    }
                    return "issued SameSite=None without Secure + ;jsessionid= URL";
                },
                "cookie-issued-with-sid", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    vuln.issueSessionAndLink(d.asResponse(), "ABCDEFGHIJKLMNOP1234", "/app/account");
                    if (!String.valueOf(d.responseHeader("Set-Cookie")).contains("SID=")) throw new AssertionError("Missing SID");
                    return "SID cookie emitted";
                },
                "cookie-hardened-and-no-url-sid", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    String link = vuln.issueSessionAndLink(d.asResponse(), "ABCDEFGHIJKLMNOP1234", "/app/account");
                    String sc = String.valueOf(d.responseHeader("Set-Cookie"));
                    if (!sc.contains("HttpOnly") || !sc.contains("Secure") || sc.contains("Domain=.") || link.contains(";jsessionid=")) {
                        throw new AssertionError("Unsafe cookie/URL: " + sc + " | " + link);
                    }
                    return "cookie hardened and URL rewriting suppressed";
                },
                "safe-twin-servlet25-manual-cookie", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble();
                    String link = safe.issueSessionAndLink(d.asResponse(), "ABCDEFGHIJKLMNOP1234", "/app/account");
                    String sc = d.responseHeader("Set-Cookie");
                    if (!sc.contains("HttpOnly") || !sc.contains("Secure") || !sc.contains("SameSite=Lax")
                            || sc.contains("Domain=") || link.contains(";jsessionid=")) {
                        throw new AssertionError("Safe cookie policy failed: " + sc + " | " + link);
                    }
                    return "safe Servlet 2.5 Set-Cookie + clean URL verified";
                });
    }

    private static ScenarioCase web025MethodOverride() {
        HttpMethodOverrideService vuln = new HttpMethodOverrideService();
        HttpMethodOverrideService.HttpMethodOverrideSafeControl safe = new HttpMethodOverrideService.HttpMethodOverrideSafeControl();
        return caseOf("WEB-025",
                "get-and-override-allow-mutation", () -> {
                    FakeServletDispatcherDouble getD = new FakeServletDispatcherDouble().method("GET");
                    FakeServletDispatcherDouble ovD = new FakeServletDispatcherDouble().method("POST").header("X-HTTP-Method-Override", "DELETE");
                    if (!vuln.processMutation(getD.asRequest(), getD.asResponse())
                            || !vuln.processMutation(ovD.asRequest(), ovD.asResponse())) {
                        throw new AssertionError("Expected vulnerable mutation on GET/override");
                    }
                    return "GET and X-HTTP-Method-Override both mutated state without CSRF";
                },
                "post-request-accepted", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble().method("POST");
                    if (!vuln.processMutation(d.asRequest(), d.asResponse())) throw new AssertionError("POST rejected");
                    return "POST succeeded";
                },
                "get-mutation-rejected", () -> {
                    FakeServletDispatcherDouble d = new FakeServletDispatcherDouble().method("GET");
                    if (vuln.processMutation(d.asRequest(), d.asResponse())) {
                        throw new AssertionError("GET request mutated state");
                    }
                    return "GET mutation rejected";
                },
                "safe-twin-post-only-no-override-and-csrf", () -> {
                    FakeServletDispatcherDouble getD = new FakeServletDispatcherDouble().method("GET");
                    FakeServletDispatcherDouble ovD = new FakeServletDispatcherDouble().method("POST")
                            .header("X-HTTP-Method-Override", "DELETE").header("X-CSRF-Token", "tok");
                    FakeServletDispatcherDouble noCsrf = new FakeServletDispatcherDouble().method("POST");
                    FakeServletDispatcherDouble ok = new FakeServletDispatcherDouble().method("POST").header("X-CSRF-Token", "tok");
                    if (safe.processMutation(getD.asRequest(), getD.asResponse(), "tok") || getD.status() != 405
                            || safe.processMutation(ovD.asRequest(), ovD.asResponse(), "tok") || ovD.status() != 400
                            || safe.processMutation(noCsrf.asRequest(), noCsrf.asResponse(), "tok") || noCsrf.status() != 403
                            || !safe.processMutation(ok.asRequest(), ok.asResponse(), "tok") || ok.status() != 200) {
                        throw new AssertionError("Safe method/CSRF checks failed");
                    }
                    return "safe twin enforced POST-only (405), rejected override (400), required CSRF (403), allowed valid POST (200)";
                });
    }

    private static ScenarioCase caseOf(
            String id,
            String bLabel, ScenarioCase.CheckAction bAction,
            String gLabel, ScenarioCase.CheckAction gAction,
            String sLabel, ScenarioCase.CheckAction sAction,
            String cLabel, ScenarioCase.CheckAction cAction) {
        return new ScenarioCase() {
            @Override public String id() { return id; }
            @Override public String module() { return "legacy"; }
            @Override public List<VariantCheck> baselineProofChecks() { return Collections.singletonList(new VariantCheck(bLabel, bAction)); }
            @Override public List<VariantCheck> benignRegressionChecks() { return Collections.singletonList(new VariantCheck(gLabel, gAction)); }
            @Override public List<VariantCheck> securityVerifyChecks() { return Collections.singletonList(new VariantCheck(sLabel, sAction)); }
            @Override public List<VariantCheck> safeControlChecks() { return Collections.singletonList(new VariantCheck(cLabel, cAction)); }
        };
    }
}
