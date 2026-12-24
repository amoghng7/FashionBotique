package aviatorlab.frameworks.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * AUTH-022 (OAuth/OIDC state/nonce/PKCE), AUTH-023 (redirect URI + code replay),
 * and AUTH-024 (SAML assertion policy contract; OpenSAML JAR boundary recorded explicitly).
 */
public final class FederationFlowServices {
    private FederationFlowServices() {}

    // AUTH-022: OAuth state + PKCE
    public static boolean acceptCallbackVulnerable(String expectedState, String actualState, String challenge, String verifier) {
        return true; // Vulnerable: ignores state and PKCE binding.
    }

    public static boolean acceptCallbackSafe(String expectedState, String actualState, String expectedChallengeS256, String verifier) throws Exception {
        if (expectedState == null || !expectedState.equals(actualState)) {
            return false;
        }
        if (verifier == null || verifier.length() < 43) {
            return false;
        }
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
        String computed = Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        return MessageDigest.isEqual(computed.getBytes(StandardCharsets.US_ASCII), expectedChallengeS256.getBytes(StandardCharsets.US_ASCII));
    }

    // AUTH-023: redirect substring match & replayable code
    public static boolean allowRedirectVulnerable(String registeredBase, String requested) {
        return requested != null && requested.startsWith(registeredBase);
    }

    public static final class OAuthCodeSafeStore {
        private record CodeEntry(String clientId, String redirectUri, boolean used) {}
        private final Set<String> exactRedirects;
        private final Map<String, CodeEntry> codes = new ConcurrentHashMap<>();

        public OAuthCodeSafeStore(Set<String> exactRedirects) {
            this.exactRedirects = exactRedirects;
        }

        public boolean isExactRedirectAllowed(String requested) {
            return requested != null && exactRedirects.contains(requested);
        }

        public void issueCode(String code, String clientId, String redirectUri) {
            if (!isExactRedirectAllowed(redirectUri)) {
                throw new IllegalArgumentException("Unregistered redirect URI");
            }
            codes.put(code, new CodeEntry(clientId, redirectUri, false));
        }

        public boolean redeemCode(String code, String clientId, String redirectUri) {
            final boolean[] ok = {false};
            codes.computeIfPresent(code, (k, rec) -> {
                if (!rec.used() && rec.clientId().equals(clientId) && rec.redirectUri().equals(redirectUri)) {
                    ok[0] = true;
                    return new CodeEntry(rec.clientId(), rec.redirectUri(), true);
                }
                return rec;
            });
            return ok[0];
        }
    }

    // AUTH-024: SAML assertion contract double (OpenSAML JAR absent in apt; marked BOUNDARY in registry)
    public record SamlAssertion(String id, boolean signatureValid, String audience, String recipient, Instant notBefore, Instant notOnOrAfter) {}

    public static boolean acceptSamlVulnerable(SamlAssertion assertion) {
        return assertion != null; // Vulnerable: ignores signature, audience, recipient, time, and replay.
    }

    public static final class SamlSafePolicy {
        private final Set<String> seenAssertionIds = ConcurrentHashMap.newKeySet();

        public boolean accept(SamlAssertion a, String expectedAudience, String expectedRecipient, Instant now) {
            if (a == null || !a.signatureValid()) return false;
            if (!expectedAudience.equals(a.audience()) || !expectedRecipient.equals(a.recipient())) return false;
            if (now.isBefore(a.notBefore()) || !now.isBefore(a.notOnOrAfter())) return false;
            return seenAssertionIds.add(a.id());
        }
    }
}
