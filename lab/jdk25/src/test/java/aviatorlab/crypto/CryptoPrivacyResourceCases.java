package aviatorlab.crypto;

import aviatorlab.harness.ScenarioCase;
import aviatorlab.harness.doubles.FakeClock;
import aviatorlab.privacy.ClientSecretStorageService;
import aviatorlab.privacy.QuerySecretExposureService;
import aviatorlab.privacy.ResponseDtoMinimizationService;
import aviatorlab.privacy.SecurityAuditEventService;
import aviatorlab.privacy.StructuredLogMaskingService;
import aviatorlab.resource.BoundedCacheGovernanceService;
import aviatorlab.resource.BoundedExecutorService;
import aviatorlab.resource.BoundedPaginationExportService;
import aviatorlab.resource.CheckedAllocationService;
import aviatorlab.resource.RegexSafetyService;
import aviatorlab.resource.StreamingBodyLimitService;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import javax.net.ssl.SSLEngine;

/** Four-mode ScenarioCase suite for all 25 Plan 06 scenarios (CRY-001..014, PRIV-015..019, DOS-020..025). */
public final class CryptoPrivacyResourceCases {
    private static final byte[] AES_KEY_32 = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MAC_KEY_32 = "fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SAMPLE_PT = "fashion-lab-synthetic-payload".getBytes(StandardCharsets.UTF_8);
    private static final KeyPair RSA_2048 = generateRsa2048();

    private CryptoPrivacyResourceCases() {}

    private static KeyPair generateRsa2048() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(2048);
            return kpg.generateKeyPair();
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to generate lab RSA-2048 keypair", ex);
        }
    }

    public static List<ScenarioCase> all() {
        return List.of(
                cry001(), cry002(), cry003(), cry004(), cry005(), cry006(), cry007(),
                cry008(), cry009(), cry010(), cry011(), cry012(), cry013(), cry014(),
                priv015(), priv016(), priv017(), priv018(), priv019(),
                dos020(), dos021(), dos022(), dos023(), dos024(), dos025()
        );
    }

    private static ScenarioCase cry001() {
        var v = new WeakCiphersService();
        var s = new WeakCiphersService.SafeControl();
        return c("CRY-001",
                () -> {
                    req(v.encryptDes(SAMPLE_PT).length > 0, "DES failed");
                    req(v.encryptTripleDes(SAMPLE_PT).length > 0, "3DES failed");
                    req(v.encryptRc4(SAMPLE_PT).length > 0, "RC4 failed");
                    req(Arrays.equals(v.encryptNullCipher(SAMPLE_PT), SAMPLE_PT), "NullCipher failed");
                    return "DES, 3DES, RC4, and NullCipher all active";
                },
                () -> { req(Arrays.equals(s.decryptAesGcm(AES_KEY_32, s.encryptAesGcm(AES_KEY_32, SAMPLE_PT)), SAMPLE_PT), "ok"); return "ok"; },
                () -> {
                    reqThrows(() -> v.encryptDes(SAMPLE_PT));
                    reqThrows(() -> v.encryptTripleDes(SAMPLE_PT));
                    reqThrows(() -> v.encryptRc4(SAMPLE_PT));
                    reqThrows(() -> v.encryptNullCipher(SAMPLE_PT));
                    return "blocked";
                },
                () -> {
                    byte[] ct = s.encryptAesGcm(AES_KEY_32, SAMPLE_PT);
                    req(Arrays.equals(s.decryptAesGcm(AES_KEY_32, ct), SAMPLE_PT), "GCM roundtrip failed");
                    ct[ct.length - 1] ^= 1;
                    reqThrows(() -> s.decryptAesGcm(AES_KEY_32, ct));
                    req(s.nonSecurityChecksumHex(SAMPLE_PT).length() == 8, "checksum twin broken");
                    return "AES-256-GCM authenticated roundtrip + non-security CRC32 checksum twin intact";
                });
    }

    private static ScenarioCase cry002() {
        var v = new RsaPkcs1EncryptionService();
        var s = new RsaPkcs1EncryptionService.SafeControl();
        return c("CRY-002",
                () -> {
                    req(v.algorithmVulnerable().contains("PKCS1Padding"), "expected PKCS1Padding");
                    byte[] ct = v.encryptPkcs1(RSA_2048.getPublic(), SAMPLE_PT);
                    req(Arrays.equals(v.decryptPkcs1(RSA_2048.getPrivate(), ct), SAMPLE_PT), "PKCS1 roundtrip failed");
                    return "RSA/ECB/PKCS1Padding used";
                },
                () -> { req(v.encryptPkcs1(RSA_2048.getPublic(), SAMPLE_PT).length == 256, "ok"); return "ok"; },
                () -> { req(!v.algorithmVulnerable().contains("PKCS1Padding"), "still PKCS1Padding"); return "oaep"; },
                () -> {
                    byte[] ct = s.encryptOaep(RSA_2048.getPublic(), SAMPLE_PT);
                    req(Arrays.equals(s.decryptOaep(RSA_2048.getPrivate(), ct), SAMPLE_PT), "OAEP roundtrip failed");
                    ct[0] ^= 0x01;
                    reqThrows(() -> s.decryptOaep(RSA_2048.getPrivate(), ct));
                    return "explicit OAEP-SHA256 roundtrip and tamper rejection verified";
                });
    }

    private static ScenarioCase cry003() {
        var v = new RsaOaepParamsService();
        var s = new RsaOaepParamsService.SafeControl();
        return c("CRY-003",
                () -> {
                    byte[] ct = s.encryptExplicit(RSA_2048.getPublic(), SAMPLE_PT, "order-ctx");
                    reqThrows(() -> v.decryptWithProviderDefault(RSA_2048.getPrivate(), ct));
                    byte[] defCt = v.encryptWithProviderDefault(RSA_2048.getPublic(), SAMPLE_PT);
                    req(Arrays.equals(v.decryptWithProviderDefault(RSA_2048.getPrivate(), defCt), SAMPLE_PT), "default mismatch");
                    return "provider-default OAEP MGF1-SHA1 diverged from explicit SHA-256/label";
                },
                () -> { req(v.decryptWithProviderDefault(RSA_2048.getPrivate(), v.encryptWithProviderDefault(RSA_2048.getPublic(), SAMPLE_PT)).length == SAMPLE_PT.length, "ok"); return "ok"; },
                () -> {
                    byte[] ct = s.encryptExplicit(RSA_2048.getPublic(), SAMPLE_PT, "");
                    req(Arrays.equals(v.decryptWithProviderDefault(RSA_2048.getPrivate(), ct), SAMPLE_PT), "default still mismatched MGF1");
                    return "aligned";
                },
                () -> {
                    byte[] ct = s.encryptExplicit(RSA_2048.getPublic(), SAMPLE_PT, "order-ctx");
                    req(Arrays.equals(s.decryptExplicit(RSA_2048.getPrivate(), ct, "order-ctx"), SAMPLE_PT), "explicit roundtrip failed");
                    reqThrows(() -> s.decryptExplicit(RSA_2048.getPrivate(), ct, "other-ctx"));
                    return "explicit OAEP digest/MGF1/label enforced";
                });
    }

    private static ScenarioCase cry004() {
        var v = new WeakKeySizeService();
        var s = new WeakKeySizeService.SafeControl();
        return c("CRY-004",
                () -> {
                    KeyPair weakRsa = v.generateRsaVulnerable(1024);
                    KeyPair weakDsa = v.generateDsaVulnerable(1024);
                    req(v.acceptKeyUnchecked(weakRsa.getPublic()) && v.acceptKeyUnchecked(weakDsa.getPublic()), "expected weak keys accepted");
                    return "accepted RSA-1024 and DSA-1024 keys";
                },
                () -> { req(v.acceptKeyUnchecked(RSA_2048.getPublic()), "ok"); return "ok"; },
                () -> { reqThrows(() -> v.generateRsaVulnerable(1024)); return "enforced"; },
                () -> {
                    s.validateKey(RSA_2048.getPublic());
                    reqThrows(() -> s.requireStrongPolicy("RSA", 2047));
                    reqThrows(() -> s.requireStrongPolicy("DH", 1024));
                    reqThrows(() -> s.generateStrongRsa(1024));
                    req(s.generateStrongEc(256).getPublic() != null, "EC-256 failed");
                    return "enforced RSA>=2048, DH>=2048, EC>=256, and rejected legacy DSA";
                });
    }

    private static ScenarioCase cry005() {
        var v = new WeakSignatureService();
        var s = new WeakSignatureService.SafeControl();
        return c("CRY-005",
                () -> {
                    byte[] md5 = v.signWithAlgorithm("MD5withRSA", RSA_2048.getPrivate(), SAMPLE_PT);
                    byte[] sha1 = v.signWithAlgorithm("SHA1withRSA", RSA_2048.getPrivate(), SAMPLE_PT);
                    req(v.verifyWithAlgorithm("MD5withRSA", RSA_2048.getPublic(), SAMPLE_PT, md5)
                            && v.verifyWithAlgorithm("SHA1withRSA", RSA_2048.getPublic(), SAMPLE_PT, sha1), "expected weak sigs accepted");
                    return "MD5withRSA and SHA1withRSA accepted";
                },
                () -> { req(v.verifyWithAlgorithm("SHA256withRSA", RSA_2048.getPublic(), SAMPLE_PT, v.signWithAlgorithm("SHA256withRSA", RSA_2048.getPrivate(), SAMPLE_PT)), "ok"); return "ok"; },
                () -> { reqThrows(() -> v.signWithAlgorithm("SHA1withRSA", RSA_2048.getPrivate(), SAMPLE_PT)); return "blocked"; },
                () -> {
                    byte[] sig = s.signStrong("SHA256withRSA", RSA_2048.getPrivate(), SAMPLE_PT);
                    req(s.verifyStrong("SHA256withRSA", RSA_2048.getPublic(), SAMPLE_PT, sig), "valid sig failed");
                    reqThrows(() -> s.verifyStrong("SHA1withRSA", RSA_2048.getPublic(), SAMPLE_PT, sig));
                    byte[] tampered = SAMPLE_PT.clone();
                    tampered[0] ^= 1;
                    req(!s.verifyStrong("SHA256withRSA", RSA_2048.getPublic(), tampered, sig), "tampered accepted");
                    return "SHA256withRSA allowlist and tamper checks passed";
                });
    }

    private static ScenarioCase cry006() {
        var v = new PbeMigrationService();
        var s = new PbeMigrationService.SafeControl();
        char[] pw = "synthetic-lab-passphrase".toCharArray();
        return c("CRY-006",
                () -> {
                    String a = v.encryptLegacyV1(pw, SAMPLE_PT);
                    String b = v.encryptLegacyV1(pw, SAMPLE_PT);
                    req(a.equals(b) && a.startsWith("v1:"), "expected deterministic static-salt PBEv1");
                    return "PBEWithMD5AndDES static salt produced identical ciphertexts";
                },
                () -> { req(Arrays.equals(v.decryptLegacyV1(pw, v.encryptLegacyV1(pw, SAMPLE_PT)), SAMPLE_PT), "ok"); return "ok"; },
                () -> { req(!v.encryptLegacyV1(pw, SAMPLE_PT).equals(v.encryptLegacyV1(pw, SAMPLE_PT)), "static salt still used"); return "migrated"; },
                () -> {
                    String v1 = v.encryptLegacyV1(pw, SAMPLE_PT);
                    String v2 = s.migrateIfLegacy(v1, pw, v);
                    String v2b = s.encryptV2(pw, SAMPLE_PT);
                    req(v2.startsWith("v2:") && !v2.equals(v2b), "expected unique salted v2 records");
                    req(Arrays.equals(s.decryptV2(pw, v2), SAMPLE_PT), "migrated decrypt failed");
                    String bad = v2.substring(0, v2.length() - 2) + (v2.endsWith("AA") ? "BB" : "AA");
                    reqThrows(() -> s.decryptV2(pw, bad));
                    return "migrated v1 PBE to versioned unique-salt PBKDF2+AES-GCM";
                });
    }

    private static ScenarioCase cry007() {
        var v = new PasswordHashingService();
        var s = new PasswordHashingService.SafeControl();
        return c("CRY-007",
                () -> {
                    String h1 = v.hashFastSha256("lab-pw");
                    String h2 = v.hashStaticSaltPbkdf2("lab-pw");
                    req(h1.equals(v.hashFastSha256("lab-pw")) && h2.equals(v.hashStaticSaltPbkdf2("lab-pw")), "expected deterministic weak hashes");
                    return "unsalted SHA-256 and 1-iter static-salt PBKDF2 used";
                },
                () -> { req(v.hashFastSha256("lab-pw").startsWith("v0-"), "ok"); return "ok"; },
                () -> { req(!v.hashFastSha256("lab-pw").equals(v.hashFastSha256("lab-pw")), "weak deterministic hash remains"); return "kdf"; },
                () -> {
                    String a = s.hashPassword("lab-pw".toCharArray());
                    String b = s.hashPassword("lab-pw".toCharArray());
                    req(!a.equals(b) && a.startsWith("$pbkdf2-sha256$210000$"), "expected unique salted cost header");
                    req(s.verifyPassword("lab-pw".toCharArray(), a), "valid password rejected");
                    req(!s.verifyPassword("wrong".toCharArray(), a), "wrong password accepted");
                    req(!s.verifyPassword("lab-pw".toCharArray(), "$pbkdf2-sha256$1$bad"), "malformed encoding accepted");
                    req(s.needsRehash(v.hashFastSha256("lab-pw")) && !s.needsRehash(a), "rehash check failed");
                    return "PBKDF2-SHA256 210k unique-salt cost header, verify, and rehash-on-login passed";
                });
    }

    private static ScenarioCase cry008() {
        var v = new GcmNonceReuseService();
        var s = new GcmNonceReuseService.SafeControl(new AtomicLong(10L));
        return c("CRY-008",
                () -> {
                    byte[] a = v.encryptReusedNonce(AES_KEY_32, SAMPLE_PT);
                    byte[] b = v.encryptReusedNonce(AES_KEY_32, SAMPLE_PT);
                    byte[] r1 = v.encryptVolatileCounter(AES_KEY_32, SAMPLE_PT);
                    v.simulateRestart();
                    byte[] r2 = v.encryptVolatileCounter(AES_KEY_32, SAMPLE_PT);
                    req(Arrays.equals(a, b) && Arrays.equals(r1, r2), "expected nonce reuse");
                    return "GCM reused fixed IV and repeated counter after restart";
                },
                () -> { req(v.encryptReusedNonce(AES_KEY_32, SAMPLE_PT).length > SAMPLE_PT.length, "ok"); return "ok"; },
                () -> { req(!Arrays.equals(v.encryptReusedNonce(AES_KEY_32, SAMPLE_PT), v.encryptReusedNonce(AES_KEY_32, SAMPLE_PT)), "nonce reused"); return "unique"; },
                () -> {
                    byte[] a = s.encryptUniqueNonce(AES_KEY_32, SAMPLE_PT);
                    byte[] b = s.encryptUniqueNonce(AES_KEY_32, SAMPLE_PT);
                    req(!Arrays.equals(Arrays.copyOf(a, 12), Arrays.copyOf(b, 12)), "IV collided");
                    req(Arrays.equals(s.decryptUniqueNonce(AES_KEY_32, a), SAMPLE_PT), "decrypt failed");
                    return "distinct CSPRNG+persisted-counter GCM nonces verified";
                });
    }

    private static ScenarioCase cry009() {
        var v = new GcmTagAndAadService();
        var s = new GcmTagAndAadService.SafeControl();
        return c("CRY-009",
                () -> {
                    byte[] ct = v.encryptWithoutAad(AES_KEY_32, SAMPLE_PT, 96);
                    req(Arrays.equals(v.decryptWithoutAad(AES_KEY_32, ct, 96), SAMPLE_PT), "expected short tag/no-AAD accepted");
                    return "96-bit tag without AAD accepted";
                },
                () -> { req(Arrays.equals(s.decryptWithAad(AES_KEY_32, s.encryptWithAad(AES_KEY_32, SAMPLE_PT, "o1", "u1"), 128, "o1", "u1"), SAMPLE_PT), "ok"); return "ok"; },
                () -> {
                    byte[] ct = v.encryptWithoutAad(AES_KEY_32, SAMPLE_PT, 96);
                    reqThrows(() -> v.decryptWithoutAad(AES_KEY_32, ct, 96));
                    return "enforced";
                },
                () -> {
                    byte[] ct = s.encryptWithAad(AES_KEY_32, SAMPLE_PT, "o1", "u1");
                    req(Arrays.equals(s.decryptWithAad(AES_KEY_32, ct, 128, "o1", "u1"), SAMPLE_PT), "valid failed");
                    reqThrows(() -> s.decryptWithAad(AES_KEY_32, ct, 64, "o1", "u1"));
                    reqThrows(() -> s.decryptWithAad(AES_KEY_32, ct, 128, "o2", "u1"));
                    byte[] flipped = ct.clone();
                    flipped[flipped.length - 1] ^= 1;
                    reqThrows(() -> s.decryptWithAad(AES_KEY_32, flipped, 128, "o1", "u1"));
                    return "128-bit GCM tag, AAD binding, and bit-flip rejection passed";
                });
    }

    private static ScenarioCase cry010() {
        var v = new CbcPaddingOracleService();
        var s = new CbcPaddingOracleService.SafeControl();
        return c("CRY-010",
                () -> {
                    byte[] ct = v.encryptUnauthenticated(AES_KEY_32, SAMPLE_PT);
                    byte[] badPad = ct.clone();
                    badPad[badPad.length - 1] ^= 1;
                    byte[] badLen = Arrays.copyOf(ct, ct.length - 1);
                    String r1 = v.decryptOracleResult(AES_KEY_32, badPad);
                    String r2 = v.decryptOracleResult(AES_KEY_32, badLen);
                    req(!r1.equals(r2) && "BAD_PADDING".equals(r1), "expected distinguishable padding oracle");
                    return "distinguishable errors leaked: " + r1 + " vs " + r2;
                },
                () -> { req("OK".equals(v.decryptOracleResult(AES_KEY_32, v.encryptUnauthenticated(AES_KEY_32, SAMPLE_PT))), "ok"); return "ok"; },
                () -> {
                    byte[] ct = v.encryptUnauthenticated(AES_KEY_32, SAMPLE_PT);
                    byte[] badPad = ct.clone();
                    badPad[badPad.length - 1] ^= 1;
                    req(!"BAD_PADDING".equals(v.decryptOracleResult(AES_KEY_32, badPad)), "padding oracle remains");
                    return "uniform";
                },
                () -> {
                    byte[] packed = s.encryptThenMac(AES_KEY_32, MAC_KEY_32, SAMPLE_PT);
                    byte[] tampered = packed.clone();
                    tampered[18] ^= 1;
                    s.decryptCalls.set(0);
                    String msg1 = catchMessage(() -> s.decryptVerified(AES_KEY_32, MAC_KEY_32, tampered));
                    String msg2 = catchMessage(() -> s.decryptVerified(AES_KEY_32, MAC_KEY_32, new byte[]{1, 2}));
                    req(s.decryptCalls.get() == 0, "unauthenticated ciphertext reached Cipher.doFinal()");
                    req("Decryption failed".equals(msg1) && msg1.equals(msg2), "errors not uniform");
                    req(Arrays.equals(s.decryptVerified(AES_KEY_32, MAC_KEY_32, packed), SAMPLE_PT), "valid EtM failed");
                    return "EtM rejected tampered data before Cipher.doFinal() with uniform error";
                });
    }

    private static ScenarioCase cry011() {
        var v = new KeyDerivationService();
        var s = new KeyDerivationService.SafeControl();
        byte[] salt = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
        return c("CRY-011",
                () -> {
                    req(v.encryptPasswordAsKeyAndIv("short", SAMPLE_PT).length > 0, "expected raw password key/IV");
                    return "raw password bytes used directly as AES key and IV";
                },
                () -> { req(v.encryptPasswordAsKeyAndIv("lab-master-secret-1234", SAMPLE_PT).length > 0, "ok"); return "ok"; },
                () -> { reqThrows(() -> v.encryptPasswordAsKeyAndIv("short", SAMPLE_PT)); return "rejected"; },
                () -> {
                    reqThrows(() -> s.deriveSubkey("short", salt, "enc-v1"));
                    reqThrows(() -> s.deriveSubkey("", salt, "enc-v1"));
                    byte[] enc = s.deriveSubkey("lab-master-secret-1234", salt, "enc-v1");
                    byte[] mac = s.deriveSubkey("lab-master-secret-1234", salt, "mac-v1");
                    req(!MessageDigest.isEqual(enc, mac), "purpose separation failed");
                    byte[] ct = s.encryptWithDerivedKey("lab-master-secret-1234", salt, SAMPLE_PT);
                    req(Arrays.equals(s.decryptWithDerivedKey("lab-master-secret-1234", salt, ct), SAMPLE_PT), "roundtrip failed");
                    return "HKDF purpose-separated keys + short secret rejection verified";
                });
    }

    private static ScenarioCase cry012() {
        var v = new TlsPolicyService();
        var s = new TlsPolicyService.SafeControl();
        return c("CRY-012",
                () -> {
                    SSLEngine cli = v.createLegacyClientEngine();
                    SSLEngine srv = v.createLegacyServerSibling();
                    req(Arrays.asList(cli.getEnabledProtocols()).contains("TLSv1")
                            && Arrays.asList(srv.getEnabledProtocols()).contains("TLSv1"), "expected TLSv1 enabled");
                    return "client and server siblings enabled legacy TLSv1";
                },
                () -> { req(Arrays.asList(v.createLegacyClientEngine().getEnabledProtocols()).contains("TLSv1.2"), "ok"); return "ok"; },
                () -> {
                    req(!Arrays.asList(v.createLegacyClientEngine().getEnabledProtocols()).contains("TLSv1"), "TLSv1 still enabled");
                    return "hardened";
                },
                () -> {
                    for (boolean mode : new boolean[]{true, false}) {
                        SSLEngine e = s.createHardenedEngine(mode);
                        List<String> protos = Arrays.asList(e.getEnabledProtocols());
                        req(!protos.contains("TLSv1") && !protos.contains("TLSv1.1") && !protos.contains("SSLv3"), "legacy TLS allowed");
                        req(protos.contains("TLSv1.2") || protos.contains("TLSv1.3"), "modern TLS missing");
                        req(Arrays.stream(e.getEnabledCipherSuites()).allMatch(c -> c.contains("GCM")), "non-AEAD suite allowed");
                    }
                    return "client and server SSLEngines restricted to TLS 1.2/1.3 AEAD suites";
                });
    }

    private static ScenarioCase cry013() {
        var v = new SecretManagementService();
        var s = new SecretManagementService.SafeControl();
        return c("CRY-013",
                () -> {
                    String api = v.getApiKeyWithFallback(Map.of());
                    String kp = v.getKeystorePasswordFallback(Map.of());
                    req(api.contains("DO-NOT-USE") && kp.contains("NOT-REAL"), "expected fallback secret");
                    return "hardcoded synthetic fallback returned when env missing";
                },
                () -> { req("runtime-injected-secret-0001".equals(v.getApiKeyWithFallback(Map.of("APP_API_KEY", "runtime-injected-secret-0001"))), "ok"); return "ok"; },
                () -> { reqThrows(() -> v.getApiKeyWithFallback(Map.of())); return "fail-closed"; },
                () -> {
                    reqThrows(() -> s.resolveRequiredSecret(Map.of(), "APP_API_KEY"));
                    reqThrows(() -> s.resolveRequiredSecret(Map.of("APP_API_KEY", "${ENV:APP_API_KEY}"), "APP_API_KEY"));
                    Map<String, String> store = new HashMap<>(Map.of("APP_API_KEY", "rotated-synth-key-v1-xxxx"));
                    req("rotated-synth-key-v2-yyyy".equals(s.rotateSecret(store, "APP_API_KEY", "rotated-synth-key-v2-yyyy")), "rotation failed");
                    req("in-west".equals(s.getPublicCatalogRegion()), "public identifier altered");
                    return "centralized fail-closed resolver, rotation, and public region safe twin passed";
                });
    }

    private static ScenarioCase cry014() {
        var v = new TokenRandomnessService();
        var s = new TokenRandomnessService.SafeControl();
        var shuffle = new TokenRandomnessService.DeterministicShuffleControl();
        return c("CRY-014",
                () -> {
                    req(v.generateWeakSessionToken(42L).equals(v.generateWeakSessionToken(42L)), "expected predictable token");
                    return "seeded java.util.Random produced identical session tokens";
                },
                () -> { req(v.generateWeakSessionToken(1L).length() >= 16, "ok"); return "ok"; },
                () -> { req(!v.generateWeakSessionToken(42L).equals(v.generateWeakSessionToken(42L)), "still predictable"); return "csprng"; },
                () -> {
                    String t1 = s.generateSecureSessionToken();
                    String t2 = s.generateSecureSessionToken();
                    req(!t1.equals(t2) && t1.length() >= 43, "weak CSPRNG token");
                    List<String> items = List.of("a", "b", "c", "d", "e");
                    req(shuffle.shuffleCatalogDisplay(items, 7L).equals(shuffle.shuffleCatalogDisplay(items, 7L)), "deterministic shuffle broken");
                    return "SecureRandom 256-bit tokens + deterministic catalog shuffle twin intact";
                });
    }

    private static ScenarioCase priv015() {
        var v = new QuerySecretExposureService();
        var s = new QuerySecretExposureService.SafeControl();
        String tok = "SYNTH_RESET_TOK_999";
        return c("PRIV-015",
                () -> {
                    List<String> logs = new ArrayList<>();
                    var res = v.handleQueryVulnerable("GET", "/reset", Map.of("token", tok), logs);
                    req(res.accessLog().contains(tok) && res.generatedLink().contains(tok), "expected query secret leak");
                    return "GET query token leaked into access log and generated link";
                },
                () -> { req(s.handleProtected("POST", "/reset", Map.of(), Map.of("token", tok), new ArrayList<>()).secretUsed().equals(tok), "ok"); return "ok"; },
                () -> {
                    List<String> logs = new ArrayList<>();
                    var res = v.handleQueryVulnerable("GET", "/reset", Map.of("token", tok), logs);
                    req(!res.accessLog().contains(tok) && !res.generatedLink().contains(tok), "secret still leaked");
                    return "protected";
                },
                () -> {
                    List<String> logs = new ArrayList<>();
                    reqThrows(() -> s.handleProtected("GET", "/reset", Map.of("token", tok), Map.of(), logs));
                    reqThrows(() -> s.handleProtected("POST", "/reset", Map.of("token", tok), Map.of("token", tok), logs));
                    var ok = s.handleProtected("POST", "/reset", Map.of(), Map.of("token", tok), logs);
                    req(!ok.accessLog().contains(tok) && !ok.generatedLink().contains(tok), "secret leaked");
                    return "POST body-only secret enforced with clean logs and links";
                });
    }

    private static ScenarioCase priv016() {
        var v = new ClientSecretStorageService();
        var s = new ClientSecretStorageService.SafeControl();
        String tok = "SYNTH_SESS_TOK_888";
        return c("PRIV-016",
                () -> {
                    var res = v.renderVulnerable("u1", tok);
                    req(res.html().contains(tok) && res.localStorage().containsValue(tok)
                            && res.headers().get("Cache-Control").contains("public"), "expected client secret leak");
                    return "token exposed in HTML comment, localStorage, and public cache";
                },
                () -> { req(s.renderMinimalNoStore("u1", "ref1", "classic").localStorage().get("ui_theme").equals("classic"), "ok"); return "ok"; },
                () -> {
                    var res = v.renderVulnerable("u1", tok);
                    req(!res.html().contains(tok) && !res.localStorage().containsValue(tok), "secret still exposed");
                    return "cleaned";
                },
                () -> {
                    var res = s.renderMinimalNoStore("u1", "ref1", "classic");
                    req(!res.html().contains("ref1") && res.headers().get("Cache-Control").contains("no-store")
                            && "classic".equals(res.localStorage().get("ui_theme")), "safe render failed");
                    return "no-store minimal response preserved non-sensitive ui_theme";
                });
    }

    private static ScenarioCase priv017() {
        var v = new StructuredLogMaskingService();
        var s = new StructuredLogMaskingService.SafeControl();
        String pan = "4111-1111-1111-1234";
        String tok = "tok_synth_secret_777";
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("event", "checkout");
        fields.put("card", pan);
        fields.put("token", tok);
        Exception ex = new RuntimeException("err\r\n" + pan + " " + tok);
        return c("PRIV-017",
                () -> {
                    var out = v.logVulnerable("cid-1", fields, ex);
                    req(out.sibling().get(0).contains(pan) && out.mdc().get(0).contains(tok), "expected sibling/MDC leak");
                    return "sibling logger, exception, and MDC leaked raw PAN/token";
                },
                () -> { req(s.logSafe("cid-1", fields, ex).primary().get(0).contains("cid=cid-1"), "ok"); return "ok"; },
                () -> {
                    var out = v.logVulnerable("cid-1", fields, ex);
                    req(!out.sibling().get(0).contains(pan) && !out.mdc().get(0).contains(tok), "still leaking");
                    return "masked";
                },
                () -> {
                    var out = s.logSafe("cid-42\r\ninject", fields, ex);
                    String joined = String.join("|", out.primary()) + String.join("|", out.sibling()) + String.join("|", out.mdc());
                    req(!joined.contains(pan) && !joined.contains(tok) && !joined.contains("\n") && !joined.contains("\r"), "leak or CRLF");
                    req(joined.contains("cid=cid-42__inject") && joined.contains("event=checkout"), "correlationId/allowlist lost");
                    return "allowlisted masking + CRLF stripping applied across primary, sibling, and MDC";
                });
    }

    private static ScenarioCase priv018() {
        var v = new ResponseDtoMinimizationService();
        var s = new ResponseDtoMinimizationService.SafeControl();
        var entity = new ResponseDtoMinimizationService.AccountEntity(
                "u1", "Maya", "USER", "ACTIVE", "$pbkdf2$synth", "9999", 3, "internal-beta");
        return c("PRIV-018",
                () -> {
                    Map<String, Object> out = v.serializeEntityVulnerable(entity);
                    req(out.containsKey("passwordHash") && out.containsKey("ssnLast4"), "expected over-exposure");
                    return "response leaked passwordHash, ssnLast4, tokenVersion, internalFlags";
                },
                () -> { req("Maya".equals(s.publicProfileDto(entity).get("displayName")), "ok"); return "ok"; },
                () -> {
                    Map<String, Object> out = v.serializeEntityVulnerable(entity);
                    req(!out.containsKey("passwordHash") && !out.containsKey("ssnLast4"), "still over-exposed");
                    return "minimized";
                },
                () -> {
                    req(s.publicProfileDto(entity).keySet().equals(Set.of("userId", "displayName")), "public DTO schema wrong");
                    req(s.adminSummaryDto(entity).keySet().equals(Set.of("userId", "displayName", "role", "status")), "admin DTO schema wrong");
                    return "exact role-scoped DTO projections verified";
                });
    }

    private static ScenarioCase priv019() {
        var v = new SecurityAuditEventService();
        var s = new SecurityAuditEventService.SafeControl();
        return c("PRIV-019",
                () -> {
                    v.recordSilent("admin", "ROLE_CHANGE", "u2", "pw-synth");
                    v.recordVerboseLeak("admin", "REFUND", "ord-1", "pw-synth");
                    req(!v.rawLogs.isEmpty() && v.rawLogs.get(0).contains("pw-synth"), "expected audit leak");
                    return "silent audit omission and verbose secret-leaking sibling observed";
                },
                () -> { req(s.emit(Instant.parse("2026-01-01T00:00:00Z"), "u1", "LOGIN", "u1", "OK", "cid-1") != null, "ok"); return "ok"; },
                () -> {
                    v.recordVerboseLeak("admin", "REFUND", "ord-1", "pw-synth");
                    req(v.rawLogs.stream().noneMatch(l -> l.contains("pw-synth")), "secret logged");
                    return "audited";
                },
                () -> {
                    s.emit(Instant.parse("2026-01-01T00:00:00Z"), "u1", "LOGIN", "u1", "OK", "cid-1");
                    s.emit(Instant.parse("2026-01-01T00:01:00Z"), "admin\r\nx", "ROLE_CHANGE", "u2", "DENY", "cid-2");
                    req(s.verifyChain() && s.events().size() == 2, "hash chain invalid");
                    req(!s.events().get(1).actor().contains("\r"), "CRLF not stripped");
                    return "hash-chained tamper-evident audit events verified without secrets";
                });
    }

    private static ScenarioCase dos020() {
        var v = new RegexSafetyService();
        var s = new RegexSafetyService.SafeControl();
        String smallNested = "(a+)+$";
        String tinyCandidate = "a".repeat(12) + "!";
        return c("DOS-020",
                () -> {
                    v.matchUserRegex(smallNested, tinyCandidate);
                    req(v.compileCount.get() == 1, "expected raw regex compile");
                    return "compiled attacker-supplied nested-quantifier regex";
                },
                () -> { req(s.matchNamedPattern("sku", "AB-1234"), "ok"); return "ok"; },
                () -> { reqThrows(() -> v.matchUserRegex(smallNested, tinyCandidate)); return "blocked"; },
                () -> {
                    req(s.matchNamedPattern("sku", "DR-402") && !s.matchNamedPattern("postal", "abc"), "fixed pattern failed");
                    reqThrows(() -> s.matchNamedPattern("(a+)+$", tinyCandidate));
                    reqThrows(() -> s.matchNamedPattern("sku", "A".repeat(129)));
                    req(s.compileCount.get() == 0, "user path must never compile regex");
                    return "fixed precompiled patterns with length cap and zero user compilation";
                });
    }

    private static ScenarioCase dos021() {
        var v = new StreamingBodyLimitService();
        var s = new StreamingBodyLimitService.SafeControl();
        byte[] over = new byte[300];
        byte[] maxOk = new byte[256];
        return c("DOS-021",
                () -> {
                    req(v.readAllUnbounded(new ByteArrayInputStream(over), 10).length == 300, "expected unbounded read");
                    return "read 300 bytes despite declared Content-Length=10";
                },
                () -> { req(s.readBounded(new ByteArrayInputStream(maxOk), 256L, 256).length == 256, "ok"); return "ok"; },
                () -> { reqThrows(() -> v.readAllUnbounded(new ByteArrayInputStream(over), 10)); return "bounded"; },
                () -> {
                    req(s.readBounded(new ByteArrayInputStream(maxOk), null, 256).length == 256, "max valid body failed");
                    reqThrows(() -> s.readBounded(new ByteArrayInputStream(over), null, 256));
                    reqThrows(() -> s.readBounded(new ByteArrayInputStream(maxOk), 300L, 256));
                    reqThrows(() -> s.readBounded(new ByteArrayInputStream(maxOk), -1L, 256));
                    return "streaming byte cap aborted overflow and accepted exact max valid body";
                });
    }

    private static ScenarioCase dos022() {
        var v = new BoundedExecutorService();
        return c("DOS-022",
                () -> {
                    req(v.acceptUnbounded(1000, 60_000) && v.spawnedThreads.get() == 1000, "expected unbounded accept");
                    return "accepted 1000 unbounded threads and 60s wait";
                },
                () -> {
                    try (var s = new BoundedExecutorService.SafeControl(2, 2, 100)) {
                        req("ok".equals(s.submitBounded(() -> "ok", 50)), "ok");
                    }
                    return "ok";
                },
                () -> { req(!v.acceptUnbounded(1000, 60_000), "still unbounded"); return "bounded"; },
                () -> {
                    try (var s = new BoundedExecutorService.SafeControl(1, 1, 50)) {
                        CountDownLatch gate = new CountDownLatch(1);
                        var futures = s.fillSaturation(5, gate);
                        req(s.rejected.get() == 3, "expected 3 saturation rejections, got " + s.rejected.get());
                        gate.countDown();
                        for (var f : futures) {
                            f.get(1, java.util.concurrent.TimeUnit.SECONDS);
                        }
                        reqThrows(() -> s.submitBounded(() -> "slow", 500));
                        req("done".equals(s.submitBounded(() -> "done", 40)), "valid task failed");
                    }
                    return "bounded pool/queue rejected saturation and enforced deadline";
                });
    }

    private static ScenarioCase dos023() {
        var v = new CheckedAllocationService();
        var s = new CheckedAllocationService.SafeControl();
        return c("DOS-023",
                () -> {
                    int wrapped = v.computeUncheckedSize(Integer.MAX_VALUE, 2);
                    req(wrapped < 0, "expected silent int overflow");
                    return "unchecked multiplication overflowed to " + wrapped;
                },
                () -> { req(s.allocateChecked(32, 32).length == 1024, "ok"); return "ok"; },
                () -> { reqThrows(() -> v.computeUncheckedSize(Integer.MAX_VALUE, 2)); return "checked"; },
                () -> {
                    req(s.allocateChecked(16, 64).length == 1024, "exact max valid allocation failed");
                    reqThrows(() -> s.allocateChecked(0, 10));
                    reqThrows(() -> s.allocateChecked(-1, 10));
                    reqThrows(() -> s.allocateChecked(Integer.MAX_VALUE, 2));
                    reqThrows(() -> s.allocateChecked(33, 32));
                    return "checked arithmetic rejected zero/negative/overflow/over-cap before allocation";
                });
    }

    private static ScenarioCase dos024() {
        var v = new BoundedPaginationExportService();
        var s = new BoundedPaginationExportService.SafeControl();
        List<String> rows = new ArrayList<>();
        for (int i = 0; i < 25; i++) rows.add("row-" + i);
        return c("DOS-024",
                () -> {
                    req(v.exportUnbounded(rows, 0).size() == 25 && v.exportUnbounded(rows, Integer.MAX_VALUE).size() == 25, "expected unbounded export");
                    return "limit=0 and MAX_VALUE dumped all 25 rows";
                },
                () -> {
                    List<String> out = new ArrayList<>();
                    req(s.streamBounded(rows, 10, new AtomicBoolean(false), out::add, () -> {}) == 10, "ok");
                    return "ok";
                },
                () -> { reqThrows(() -> v.exportUnbounded(rows, 0)); return "capped"; },
                () -> {
                    AtomicBoolean cleaned = new AtomicBoolean(false);
                    List<String> out = new ArrayList<>();
                    reqThrows(() -> s.streamBounded(rows, 0, null, out::add, () -> cleaned.set(true)));
                    req(cleaned.get(), "cleanup skipped on invalid limit");
                    reqThrows(() -> s.streamBounded(rows, 11, null, out::add, null));
                    AtomicBoolean aborted = new AtomicBoolean(true);
                    req(s.streamBounded(rows, 10, aborted, out::add, () -> {}) == 0, "abort ignored");
                    req(s.streamBounded(rows, 10, new AtomicBoolean(false), out::add, () -> {}) == 10, "max page failed");
                    return "positive page cap, streaming abort, and cleanup verified";
                });
    }

    private static ScenarioCase dos025() {
        var v = new BoundedCacheGovernanceService();
        return c("DOS-025",
                () -> {
                    for (int i = 0; i < 20; i++) v.putUnbounded("u1", "k" + i, "v" + i);
                    req(v.unboundedCache.size() == 20, "expected unbounded growth");
                    return "unbounded ConcurrentHashMap grew without eviction or quota";
                },
                () -> {
                    var c = new BoundedCacheGovernanceService.SafeControl(4, 2, 60_000L, FakeClock.defaultEpoch());
                    c.put("u1", "k1", "v1");
                    req("v1".equals(c.get("u1", "k1")), "ok");
                    return "ok";
                },
                () -> {
                    for (int i = 0; i < 20; i++) v.putUnbounded("u1", "k" + i, "v" + i);
                    req(v.unboundedCache.size() <= 4, "still unbounded");
                    return "bounded";
                },
                () -> {
                    FakeClock clock = FakeClock.defaultEpoch();
                    var cache = new BoundedCacheGovernanceService.SafeControl(4, 2, 60_000L, clock);
                    cache.put("u1", "k1", "v1");
                    cache.put("u1", "k2", "v2");
                    cache.put("u1", "k3", "v3"); // evicts u1:k1 (perPrincipalMax=2)
                    req(cache.get("u1", "k1") == null && "v3".equals(cache.get("u1", "k3")), "per-principal quota failed");
                    cache.put("u2", "a", "1");
                    cache.put("u2", "b", "2");
                    cache.put("u3", "c", "3"); // global maxEntries=4
                    req(cache.size() <= 4, "global maxEntries exceeded");
                    clock.advance(Duration.ofSeconds(61));
                    req(cache.size() == 0, "TTL expiry failed");
                    return "LRU eviction, per-principal quota, and FakeClock TTL expiry verified";
                });
    }

    private static String catchMessage(ThrowingRunnable r) {
        try { r.run(); } catch (Exception ex) { return ex.getMessage(); }
        throw new AssertionError("Expected exception");
    }

    @FunctionalInterface private interface ThrowingRunnable { void run() throws Exception; }
    private static void req(boolean ok, String msg) { if (!ok) throw new AssertionError(msg); }
    private static void reqThrows(ThrowingRunnable r) {
        try { r.run(); } catch (Exception expected) { return; }
        throw new AssertionError("Expected exception but succeeded");
    }

    private static ScenarioCase c(String id, ScenarioCase.CheckAction b, ScenarioCase.CheckAction g, ScenarioCase.CheckAction s, ScenarioCase.CheckAction k) {
        return new ScenarioCase() {
            @Override public String id() { return id; }
            @Override public String module() { return "jdk25"; }
            @Override public List<VariantCheck> baselineProofChecks() { return Collections.singletonList(new VariantCheck("baseline", b)); }
            @Override public List<VariantCheck> benignRegressionChecks() { return Collections.singletonList(new VariantCheck("benign", g)); }
            @Override public List<VariantCheck> securityVerifyChecks() { return Collections.singletonList(new VariantCheck("security", s)); }
            @Override public List<VariantCheck> safeControlChecks() { return Collections.singletonList(new VariantCheck("safe-twin", k)); }
        };
    }
}
