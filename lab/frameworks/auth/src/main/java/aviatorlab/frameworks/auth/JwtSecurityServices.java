package aviatorlab.frameworks.auth;

import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.jose4j.jwa.AlgorithmConstraints;
import org.jose4j.jwa.AlgorithmConstraints.ConstraintType;
import org.jose4j.jws.AlgorithmIdentifiers;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwt.JwtClaims;
import org.jose4j.jwt.NumericDate;
import org.jose4j.jwt.consumer.JwtConsumer;
import org.jose4j.jwt.consumer.JwtConsumerBuilder;
import org.jose4j.keys.HmacKey;

/**
 * AUTH-016..AUTH-021 backed by jose4j (established JOSE/JWT library; no custom JWT parser).
 */
public final class JwtSecurityServices {
    private JwtSecurityServices() {}

    // AUTH-016: unsigned / alg:none acceptance vs pinned algorithm constraint
    public static boolean verifyAlgVulnerable(String compactJwt, Key key) throws Exception {
        JsonWebSignature jws = new JsonWebSignature();
        jws.setCompactSerialization(compactJwt);
        jws.setAlgorithmConstraints(AlgorithmConstraints.NO_CONSTRAINTS);
        jws.setKey(key);
        return jws.verifySignature();
    }

    public static boolean verifyAlgSafe(String compactJwt, Key rsaPublicKey) throws Exception {
        JsonWebSignature jws = new JsonWebSignature();
        jws.setCompactSerialization(compactJwt);
        jws.setAlgorithmConstraints(new AlgorithmConstraints(ConstraintType.PERMIT, AlgorithmIdentifiers.RSA_USING_SHA256));
        jws.setKey(rsaPublicKey);
        return jws.verifySignature();
    }

    // AUTH-017: RSA public key reused as HMAC secret vs algorithm-bound key resolver
    public static boolean verifyKeyConfusionVulnerable(String compactJwt, PublicKey rsaPub) throws Exception {
        JsonWebSignature jws = new JsonWebSignature();
        jws.setCompactSerialization(compactJwt);
        String alg = jws.getAlgorithmHeaderValue();
        jws.setKey(AlgorithmIdentifiers.HMAC_SHA256.equals(alg) ? new HmacKey(rsaPub.getEncoded()) : rsaPub);
        return jws.verifySignature();
    }

    public static boolean verifyKeyConfusionSafe(String compactJwt, PublicKey rsaPub) throws Exception {
        return verifyAlgSafe(compactJwt, rsaPub);
    }

    // AUTH-018: untrusted kid path/query vs strict grammar + fixed map
    public static String resolveKidVulnerable(String kidHeader) {
        return "/opt/keys/" + kidHeader + ".pem";
    }

    public static Key resolveKidSafe(String kidHeader, Map<String, Key> allowlistedKeys) {
        if (kidHeader == null || !kidHeader.matches("[A-Za-z0-9_-]{1,32}")) {
            throw new IllegalArgumentException("Invalid kid syntax");
        }
        Key k = allowlistedKeys.get(kidHeader);
        if (k == null) {
            throw new SecurityException("Unknown key ID: " + kidHeader);
        }
        return k;
    }

    // AUTH-019: jku/x5u remote URL fetch vs disabled remote retrieval
    public interface RemoteKeyFetcher { String fetch(String url); }

    public static String fetchJkuVulnerable(String jkuUrl, RemoteKeyFetcher fetcher) {
        return fetcher.fetch(jkuUrl);
    }

    public static Key resolveJkuSafe(String jkuUrl, RemoteKeyFetcher fetcher, Key pinnedLocalKey) {
        if (jkuUrl != null && !jkuUrl.isBlank()) {
            throw new SecurityException("Untrusted remote jku/x5u key retrieval disabled");
        }
        return pinnedLocalKey;
    }

    // AUTH-020: signature-only vs required exp/iss/aud/sub claims
    public static JwtClaims parseClaimsVulnerable(String compactJwt, PublicKey rsaPub) throws Exception {
        JwtConsumer consumer = new JwtConsumerBuilder()
                .setSkipAllValidators()
                .setVerificationKey(rsaPub)
                .build();
        return consumer.processToClaims(compactJwt);
    }

    public static JwtClaims parseClaimsSafe(String compactJwt, PublicKey rsaPub, String expectedIss, String expectedAud, Instant now) throws Exception {
        JwtConsumer consumer = new JwtConsumerBuilder()
                .setRequireExpirationTime()
                .setRequireSubject()
                .setExpectedIssuer(expectedIss)
                .setExpectedAudience(expectedAud)
                .setEvaluationTime(NumericDate.fromSeconds(now.getEpochSecond()))
                .setAllowedClockSkewInSeconds(30)
                .setJwsAlgorithmConstraints(ConstraintType.PERMIT, AlgorithmIdentifiers.RSA_USING_SHA256)
                .setVerificationKey(rsaPub)
                .build();
        return consumer.processToClaims(compactJwt);
    }

    // AUTH-021: query-param token without revocation check vs header-only + tokenVersion
    public static String extractAndCheckVulnerable(String authHeader, String queryToken) {
        return (authHeader != null && authHeader.startsWith("Bearer ")) ? authHeader.substring(7) : queryToken;
    }

    public static String extractAndCheckSafe(String authHeader, String queryToken, int tokenVersion, int currentUserVersion) {
        if (queryToken != null && !queryToken.isBlank()) {
            throw new SecurityException("Bearer tokens in URL query strings are forbidden");
        }
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            throw new SecurityException("Missing Authorization Bearer header");
        }
        if (tokenVersion != currentUserVersion) {
            throw new SecurityException("Token revoked by version bump");
        }
        return authHeader.substring(7);
    }

    public static String sha256(String value) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(d);
    }
}
