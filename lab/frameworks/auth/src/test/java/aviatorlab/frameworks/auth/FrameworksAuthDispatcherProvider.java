package aviatorlab.frameworks.auth;

import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.ScenarioDispatcher;
import aviatorlab.harness.ScenarioDispatcherProvider;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.NumericDate;
import org.jose4j.keys.HmacKey;

/**
 * Registers all 9 JWT / OAuth / SAML scenarios (AUTH-016..AUTH-024) using locally generated keys.
 */
public final class FrameworksAuthDispatcherProvider implements ScenarioDispatcherProvider {
    private static final Instant T0 = Instant.parse("2026-01-01T00:00:00Z");
    private static final KeyPair RSA_KEYS = generateRsa();

    private static KeyPair generateRsa() {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            return gen.generateKeyPair();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String signRs256(JwtClaims claims) throws Exception {
        JsonWebSignature jws = new JsonWebSignature();
        jws.setPayload(claims.toJson());
        jws.setKey(RSA_KEYS.getPrivate());
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.RSA_USING_SHA256);
        return jws.getCompactSerialization();
    }

    private static String unsignedJwt() {
        String hdr = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));
        String pay = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"sub\":\"admin\"}".getBytes(StandardCharsets.UTF_8));
        return hdr + "." + pay + ".";
    }

    private static String hsConfusedJwt() throws Exception {
        JsonWebSignature jws = new JsonWebSignature();
        jws.setPayload("{\"sub\":\"admin\"}");
        jws.setKey(new HmacKey(RSA_KEYS.getPublic().getEncoded()));
        jws.setAlgorithmHeaderValue(AlgorithmIdentifiers.HMAC_SHA256);
        jws.setDoKeyValidation(false);
        return jws.getCompactSerialization();
    }

    @Override
    public ScenarioDispatcher create() {
        return new ScenarioDispatcher("frameworks")
                .register(auth016())
                .register(auth017())
                .register(auth018())
                .register(auth019())
                .register(auth020())
                .register(auth021())
                .register(auth022())
                .register(auth023())
                .register(auth024());
    }

    private static ScenarioCase auth016() {
        return c("AUTH-016",
                () -> { req(JwtSecurityServices.verifyAlgVulnerable(unsignedJwt(), null), "expected alg:none accept"); return "alg:none accepted"; },
                () -> { JwtClaims cl = new JwtClaims(); cl.setSubject("alice"); req(JwtSecurityServices.verifyAlgSafe(signRs256(cl), RSA_KEYS.getPublic()), "RS256 failed"); return "ok"; },
                () -> { req(!JwtSecurityServices.verifyAlgVulnerable(unsignedJwt(), RSA_KEYS.getPublic()), "alg:none accepted"); return "blocked"; },
                () -> {
                    boolean rejected = false;
                    try { rejected = !JwtSecurityServices.verifyAlgSafe(unsignedJwt(), RSA_KEYS.getPublic()); }
                    catch (Exception expected) { rejected = true; }
                    JwtClaims cl = new JwtClaims(); cl.setSubject("alice");
                    req(rejected && JwtSecurityServices.verifyAlgSafe(signRs256(cl), RSA_KEYS.getPublic()), "safe alg pinning failed");
                    return "pinned RS256 rejected alg:none and verified valid RS256";
                });
    }

    private static ScenarioCase auth017() {
        return c("AUTH-017",
                () -> { req(JwtSecurityServices.verifyKeyConfusionVulnerable(hsConfusedJwt(), RSA_KEYS.getPublic()), "expected HS/RS confusion"); return "HS256 signed with RSA public key accepted"; },
                () -> { JwtClaims cl = new JwtClaims(); cl.setSubject("alice"); req(JwtSecurityServices.verifyKeyConfusionSafe(signRs256(cl), RSA_KEYS.getPublic()), "RS256 failed"); return "ok"; },
                () -> { req(!JwtSecurityServices.verifyKeyConfusionVulnerable(hsConfusedJwt(), RSA_KEYS.getPublic()), "HS/RS confusion accepted"); return "blocked"; },
                () -> {
                    boolean rejected = false;
                    try { rejected = !JwtSecurityServices.verifyKeyConfusionSafe(hsConfusedJwt(), RSA_KEYS.getPublic()); }
                    catch (Exception expected) { rejected = true; }
                    req(rejected, "safe twin allowed HS256 with RSA key");
                    return "safe twin rejected HS256 key confusion";
                });
    }

    private static ScenarioCase auth018() {
        return c("AUTH-018",
                () -> { req(JwtSecurityServices.resolveKidVulnerable("../../etc/passwd").contains(".."), "expected traversal path"); return "kid traversal resolved"; },
                () -> { req(JwtSecurityServices.resolveKidVulnerable("key1").endsWith("key1.pem"), "benign failed"); return "ok"; },
                () -> { req(!JwtSecurityServices.resolveKidVulnerable("../../etc/passwd").contains(".."), "traversal allowed"); return "safe"; },
                () -> {
                    Map<String, Key> map = Map.of("key-2026", RSA_KEYS.getPublic());
                    req(JwtSecurityServices.resolveKidSafe("key-2026", map) == RSA_KEYS.getPublic(), "valid kid failed");
                    try { JwtSecurityServices.resolveKidSafe("../../etc/passwd", map); throw new AssertionError("traversal allowed"); }
                    catch (IllegalArgumentException expected) { return "strict kid grammar + allowlist map enforced"; }
                });
    }

    private static ScenarioCase auth019() {
        return c("AUTH-019",
                () -> {
                    AtomicInteger calls = new AtomicInteger();
                    JwtSecurityServices.fetchJkuVulnerable("https://attacker.invalid/jwks.json", u -> { calls.incrementAndGet(); return "{}"; });
                    req(calls.get() == 1, "expected remote fetch");
                    return "outbound jku fetch triggered";
                },
                () -> { req("ok".equals(JwtSecurityServices.fetchJkuVulnerable("local", u -> "ok")), "failed"); return "ok"; },
                () -> {
                    AtomicInteger calls = new AtomicInteger();
                    JwtSecurityServices.fetchJkuVulnerable("https://attacker.invalid/jwks.json", u -> { calls.incrementAndGet(); return "{}"; });
                    req(calls.get() == 0, "untrusted remote jku fetched");
                    return "blocked";
                },
                () -> {
                    AtomicInteger calls = new AtomicInteger();
                    try {
                        JwtSecurityServices.resolveJkuSafe("https://attacker.invalid/jwks.json", u -> { calls.incrementAndGet(); return "{}"; }, RSA_KEYS.getPublic());
                        throw new AssertionError("should reject");
                    } catch (SecurityException expected) {
                        req(calls.get() == 0, "fetcher invoked");
                        return "disabled remote jku/x5u retrieval (0 fetch calls)";
                    }
                });
    }

    private static ScenarioCase auth020() {
        return c("AUTH-020",
                () -> {
                    JwtClaims cl = new JwtClaims();
                    cl.setIssuer("https://evil.invalid");
                    cl.setAudience("other-app");
                    cl.setExpirationTime(NumericDate.fromSeconds(T0.minusSeconds(3600).getEpochSecond()));
                    JwtClaims parsed = JwtSecurityServices.parseClaimsVulnerable(signRs256(cl), RSA_KEYS.getPublic());
                    req("https://evil.invalid".equals(parsed.getIssuer()), "expected expired/wrong-iss accepted");
                    return "accepted expired wrong-issuer/wrong-audience JWT";
                },
                () -> {
                    JwtClaims cl = new JwtClaims(); cl.setSubject("alice");
                    req("alice".equals(JwtSecurityServices.parseClaimsVulnerable(signRs256(cl), RSA_KEYS.getPublic()).getSubject()), "failed");
                    return "ok";
                },
                () -> {
                    JwtClaims cl = new JwtClaims();
                    cl.setIssuer("https://evil.invalid");
                    cl.setExpirationTime(NumericDate.fromSeconds(T0.minusSeconds(3600).getEpochSecond()));
                    try {
                        JwtSecurityServices.parseClaimsVulnerable(signRs256(cl), RSA_KEYS.getPublic());
                        throw new AssertionError("expired wrong-issuer JWT accepted");
                    } catch (Exception expected) { return "validated"; }
                },
                () -> {
                    JwtClaims ok = new JwtClaims();
                    ok.setSubject("alice"); ok.setIssuer("https://idp.fb.local"); ok.setAudience("fb-api");
                    ok.setExpirationTime(NumericDate.fromSeconds(T0.plusSeconds(300).getEpochSecond()));
                    JwtClaims parsed = JwtSecurityServices.parseClaimsSafe(signRs256(ok), RSA_KEYS.getPublic(), "https://idp.fb.local", "fb-api", T0);
                    req("alice".equals(parsed.getSubject()), "valid token rejected");
                    JwtClaims bad = new JwtClaims();
                    bad.setSubject("alice"); bad.setIssuer("https://evil.invalid"); bad.setAudience("fb-api");
                    bad.setExpirationTime(NumericDate.fromSeconds(T0.plusSeconds(300).getEpochSecond()));
                    boolean failed = false;
                    try { JwtSecurityServices.parseClaimsSafe(signRs256(bad), RSA_KEYS.getPublic(), "https://idp.fb.local", "fb-api", T0); }
                    catch (Exception expected) { failed = true; }
                    req(failed, "wrong issuer accepted");
                    return "strict exp/sub/iss/aud validation verified";
                });
    }

    private static ScenarioCase auth021() {
        return c("AUTH-021",
                () -> { req("tok1".equals(JwtSecurityServices.extractAndCheckVulnerable(null, "tok1")), "expected query token accept"); return "query bearer accepted"; },
                () -> { req("tok1".equals(JwtSecurityServices.extractAndCheckVulnerable("Bearer tok1", null)), "header failed"); return "ok"; },
                () -> {
                    try { JwtSecurityServices.extractAndCheckVulnerable(null, "tok1"); throw new AssertionError("query bearer accepted"); }
                    catch (SecurityException expected) { return "rejected"; }
                },
                () -> {
                    req("tok1".equals(JwtSecurityServices.extractAndCheckSafe("Bearer tok1", null, 2, 2)), "valid header failed");
                    boolean qFail = false, vFail = false;
                    try { JwtSecurityServices.extractAndCheckSafe(null, "tok1", 2, 2); } catch (SecurityException e) { qFail = true; }
                    try { JwtSecurityServices.extractAndCheckSafe("Bearer tok1", null, 1, 2); } catch (SecurityException e) { vFail = true; }
                    req(qFail && vFail, "safe check failed");
                    return "header-only transport and tokenVersion revocation enforced";
                });
    }

    private static ScenarioCase auth022() {
        return c("AUTH-022",
                () -> { req(FederationFlowServices.acceptCallbackVulnerable("s1", "wrong", "c1", "v1"), "expected missing state/PKCE"); return "accepted mismatched state and PKCE"; },
                () -> { req(FederationFlowServices.acceptCallbackVulnerable("s1", "s1", "c1", "v1"), "benign failed"); return "ok"; },
                () -> { req(!FederationFlowServices.acceptCallbackVulnerable("s1", "wrong", "c1", "v1"), "mismatched state accepted"); return "bound"; },
                () -> {
                    String verifier = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH";
                    String challenge = Base64.getUrlEncoder().withoutPadding().encodeToString(
                            MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
                    req(FederationFlowServices.acceptCallbackSafe("st1", "st1", challenge, verifier), "valid PKCE failed");
                    req(!FederationFlowServices.acceptCallbackSafe("st1", "bad", challenge, verifier), "bad state allowed");
                    req(!FederationFlowServices.acceptCallbackSafe("st1", "st1", challenge, "wrong_verifier_123456789012345678901234567890"), "bad verifier allowed");
                    return "state and S256 PKCE binding verified";
                });
    }

    private static ScenarioCase auth023() {
        return c("AUTH-023",
                () -> { req(FederationFlowServices.allowRedirectVulnerable("https://app.fb.local/cb", "https://app.fb.local/cb.evil.invalid"), "expected prefix bypass"); return "redirect prefix bypass accepted"; },
                () -> { req(FederationFlowServices.allowRedirectVulnerable("https://app.fb.local/cb", "https://app.fb.local/cb"), "benign failed"); return "ok"; },
                () -> { req(!FederationFlowServices.allowRedirectVulnerable("https://app.fb.local/cb", "https://app.fb.local/cb.evil.invalid"), "prefix bypass allowed"); return "exact"; },
                () -> {
                    var s = new FederationFlowServices.OAuthCodeSafeStore(Set.of("https://app.fb.local/cb"));
                    req(!s.isExactRedirectAllowed("https://app.fb.local/cb.evil.invalid"), "suffix allowed");
                    s.issueCode("c1", "cli1", "https://app.fb.local/cb");
                    req(s.redeemCode("c1", "cli1", "https://app.fb.local/cb"), "valid code failed");
                    req(!s.redeemCode("c1", "cli1", "https://app.fb.local/cb"), "code replayed");
                    return "exact redirect match + atomic single-use code verified";
                });
    }

    private static ScenarioCase auth024() {
        var unsigned = new FederationFlowServices.SamlAssertion("a1", false, "evil", "evil", T0.minusSeconds(10), T0.plusSeconds(10));
        return c("AUTH-024",
                () -> { req(FederationFlowServices.acceptSamlVulnerable(unsigned), "expected unsigned accept"); return "unsigned/wrong-audience SAML accepted (OpenSAML boundary)"; },
                () -> {
                    var valid = new FederationFlowServices.SamlAssertion("a2", true, "fb", "https://fb.local/acs", T0.minusSeconds(10), T0.plusSeconds(10));
                    req(FederationFlowServices.acceptSamlVulnerable(valid), "valid failed");
                    return "ok";
                },
                () -> { req(!FederationFlowServices.acceptSamlVulnerable(unsigned), "unsigned SAML accepted"); return "validated"; },
                () -> {
                    var policy = new FederationFlowServices.SamlSafePolicy();
                    var valid = new FederationFlowServices.SamlAssertion("a2", true, "fb", "https://fb.local/acs", T0.minusSeconds(10), T0.plusSeconds(10));
                    req(!policy.accept(unsigned, "fb", "https://fb.local/acs", T0), "unsigned accepted");
                    req(policy.accept(valid, "fb", "https://fb.local/acs", T0), "valid rejected");
                    req(!policy.accept(valid, "fb", "https://fb.local/acs", T0), "replay accepted");
                    return "SAML policy contract blocked unsigned/wrong-aud/replay";
                });
    }

    private static void req(boolean ok, String msg) {
        if (!ok) throw new AssertionError(msg);
    }

    private static ScenarioCase c(
            String id,
            ScenarioCase.CheckAction base,
            ScenarioCase.CheckAction benign,
            ScenarioCase.CheckAction sec,
            ScenarioCase.CheckAction safe) {
        return new ScenarioCase() {
            @Override public String id() { return id; }
            @Override public String module() { return "frameworks"; }
            @Override public List<VariantCheck> baselineProofChecks() { return Collections.singletonList(new VariantCheck("baseline", base)); }
            @Override public List<VariantCheck> benignRegressionChecks() { return Collections.singletonList(new VariantCheck("benign", benign)); }
            @Override public List<VariantCheck> securityVerifyChecks() { return Collections.singletonList(new VariantCheck("security", sec)); }
            @Override public List<VariantCheck> safeControlChecks() { return Collections.singletonList(new VariantCheck("safe-twin", safe)); }
        };
    }
}
