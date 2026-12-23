package aviatordemo;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InvalidClassException;
import java.io.ObjectOutputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure-JDK, JUnit-free verification runner for FashionBotique's edge-case suite.
 * Placed under test/ (outside src/java/) so SAST source scans are unaffected.
 *
 * Confirms:
 * 1. Vulnerable helpers exhibit their documented remediation-bypass behaviors.
 * 2. Calibration controls accept legitimate inputs and reject malicious inputs.
 *
 * Strictly Java 1.5 compatible. Run after compiling src/java/aviatordemo/*.java
 * and test/aviatordemo/*.java with lib/* on the classpath.
 */
public final class EdgeCaseVerificationRunner {
    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) throws Exception {
        testPathSiblingPrefixBypass();
        testDecodeAfterCheckBypass();
        testNaiveSsrfBlocklistBypasses();
        testRedirectBackslashBypass();
        testPartialCrlfSanitizer();
        testPartialJndiFilterBypasses();
        testFailOpenAuth();
        testPasswordHashAndTokenEdgeCases();
        testCalibrationControls();

        System.out.println("SUMMARY: passed=" + passed + " failed=" + failed);
        if (failed > 0) {
            System.exit(1);
        }
    }

    private static EdgeCaseContext emptyCtxWith(
            String fileName, String headerValue, String destination, String jndiName) {
        return new EdgeCaseContext(
                "user1", "USER", "1,2", "product_archive_2025", "dress", "10", "0",
                "Alice", "OPEN", fileName, "a.zip", "pic.jpg", "image/jpeg",
                "http://example.com", destination, "<root/>", null, null,
                "csv", "out.csv", "", jndiName, "bad", "secret123",
                "ord-1", "10", "view", "a@b.com", "hi", "red", "#top",
                "=SUM(1,1)", headerValue, "4111-1111", "tok", "name");
    }

    private static void check(String name, boolean condition, String detail) {
        if (condition) {
            passed++;
            System.out.println("[PASS] " + name);
        } else {
            failed++;
            System.out.println("[FAIL] " + name + " -> " + detail);
        }
    }

    private static void testPathSiblingPrefixBypass() throws IOException {
        File tmpRoot = createTempDir("fb-edge-path-");
        File baseDir = new File(tmpRoot, "exports");
        File siblingDir = new File(tmpRoot, "exports-evil");
        baseDir.mkdirs();
        siblingDir.mkdirs();
        File secretFile = new File(siblingDir, "secret.txt");
        writeText(secretFile, "SENSITIVE");

        EdgeCaseContext ctx = emptyCtxWith("../exports-evil/secret.txt", null, null, null);
        check("vuln: sibling-prefix bypass accepted",
                ctx.hasSafePrefixNaive(baseDir, secretFile),
                "expected naive startsWith check to allow sibling directory");

        deleteRecursively(tmpRoot);
    }

    private static void testDecodeAfterCheckBypass() throws IOException {
        File tmpRoot = createTempDir("fb-edge-decode-");
        File baseDir = new File(tmpRoot, "exports");
        baseDir.mkdirs();
        File outside = new File(tmpRoot, "outside.txt");
        writeText(outside, "OUTSIDE_CONTENT");

        String encoded = "%2e%2e%2foutside.txt";
        EdgeCaseContext ctx = emptyCtxWith(encoded, null, null, null);
        PathAndArchiveEdgeCaseService svc = new PathAndArchiveEdgeCaseService();
        String read = svc.readWithDecodeAfterCheck(ctx, baseDir);
        check("vuln: decode-after-check reads outside file",
                "OUTSIDE_CONTENT".equals(read),
                "expected encoded traversal to bypass check");

        deleteRecursively(tmpRoot);
    }

    private static void testNaiveSsrfBlocklistBypasses() {
        EdgeCaseContext ctx = emptyCtxWith(null, null, null, null);
        check("vuln: naive SSRF allows decimal IP",
                ctx.isAllowedHostNaive("2130706433"), "decimal loopback should bypass");
        check("vuln: naive SSRF allows IPv6 loopback",
                ctx.isAllowedHostNaive("[::1]"), "IPv6 loopback should bypass");
        check("vuln: naive SSRF allows IPv4-mapped IPv6",
                ctx.isAllowedHostNaive("[::ffff:127.0.0.1]"), "IPv4-mapped IPv6 should bypass");
        check("vuln: naive SSRF allows metadata IP",
                ctx.isAllowedHostNaive("169.254.169.254"), "link-local metadata should bypass");
        check("vuln: naive SSRF blocks literal localhost",
                !ctx.isAllowedHostNaive("localhost"), "localhost should be blocked");
    }

    private static void testRedirectBackslashBypass() {
        EdgeCaseContext ctx = emptyCtxWith(null, null, "/\\evil.com", null);
        check("vuln: naive redirect allows /\\evil.com",
                ctx.isSafeRedirectNaive("/\\evil.com"), "backslash redirect should bypass");
        check("vuln: naive redirect blocks //evil.com",
                !ctx.isSafeRedirectNaive("//evil.com"), "protocol-relative should be blocked");
    }

    private static void testPartialCrlfSanitizer() {
        EdgeCaseContext ctx = emptyCtxWith(null, "a\r\nSet-Cookie: evil=1", null, null);
        String out = ctx.stripNewlinesOnly(ctx.getHeaderValue());
        check("vuln: partial CRLF keeps CR character",
                out.indexOf('\r') >= 0, "CR should survive LF-only replacement");
    }

    private static void testPartialJndiFilterBypasses() {
        EdgeCaseContext ctx = emptyCtxWith(null, null, null, null);
        check("vuln: partial JNDI allows uppercase LDAP://",
                ctx.isSafeJndiNameNaive("LDAP://attacker/obj"), "uppercase LDAP should bypass");
        check("vuln: partial JNDI allows rmi://",
                ctx.isSafeJndiNameNaive("rmi://attacker/obj"), "rmi:// should bypass");
        check("vuln: partial JNDI blocks lowercase ldap://",
                !ctx.isSafeJndiNameNaive("ldap://attacker/obj"), "lowercase ldap should be blocked");
    }

    private static void testFailOpenAuth() {
        CryptoAuthConcurrencyService svc = new CryptoAuthConcurrencyService();
        check("vuln: fail-open returns true on malformed hex",
                svc.verifySignedHeaderFailOpen("deadbeef", "NOT_HEX!"),
                "malformed input should trigger fail-open true");
    }

    private static void testPasswordHashAndTokenEdgeCases() throws Exception {
        CryptoAuthConcurrencyService svc = new CryptoAuthConcurrencyService();
        String h1 = svc.hashPasswordWeakSha256("pw");
        String h2 = svc.hashPasswordWeakSha256("pw");
        check("vuln: unsalted SHA-256 is deterministic",
                h1.equals(h2) && h1.length() == 64, "unsalted hashes match identically");
        check("vuln: token compare accepts exact match",
                svc.verifyApiTokenNonConstantTime("abc", "abc"), "exact token match");
    }

    private static void testCalibrationControls() throws Exception {
        AviatorCalibrationControls controls = new AviatorCalibrationControls();

        // 1. Safe path control
        File tmpRoot = createTempDir("fb-edge-safe-");
        File baseDir = new File(tmpRoot, "exports");
        File siblingDir = new File(tmpRoot, "exports-evil");
        baseDir.mkdirs();
        siblingDir.mkdirs();
        writeText(new File(baseDir, "ok.txt"), "HELLO");
        writeText(new File(siblingDir, "secret.txt"), "SECRET");
        check("control: safe path reads legitimate file",
                "HELLO".equals(controls.safeReadCatalogFile("ok.txt", baseDir)),
                "legitimate file should succeed");
        boolean escaped = false;
        try {
            controls.safeReadCatalogFile("../exports-evil/secret.txt", baseDir);
        } catch (SecurityException expected) {
            escaped = true;
        }
        check("control: safe path blocks sibling escape", escaped, "sibling escape must throw");
        deleteRecursively(tmpRoot);

        // 2. Safe XML control
        check("control: safe XML parses benign doc",
                "catalog".equals(controls.safeParseXml("<catalog><item/></catalog>")),
                "benign XML should parse");
        boolean xxeBlocked = false;
        try {
            controls.safeParseXml("<!DOCTYPE x [<!ENTITY e 'v'>]><x>&e;</x>");
        } catch (Exception expected) {
            xxeBlocked = true;
        }
        check("control: safe XML rejects DOCTYPE", xxeBlocked, "DOCTYPE must be rejected");

        // 3. Safe deserialization control (String allowed, Proxy blocked)
        byte[] strBytes = serializeObject("safe-string");
        check("control: safe deser allows String",
                "safe-string".equals(controls.safeDeserializeStringOnly(strBytes)),
                "String should deserialize");
        Object proxy = Proxy.newProxyInstance(
                EdgeCaseVerificationRunner.class.getClassLoader(),
                new Class<?>[] { Runnable.class },
                new SerializableNoopHandler());
        boolean proxyBlocked = false;
        try {
            controls.safeDeserializeStringOnly(serializeObject(proxy));
        } catch (InvalidClassException expected) {
            proxyBlocked = true;
        }
        check("control: safe deser blocks dynamic Proxy", proxyBlocked, "Proxy must be rejected");

        // 4. Safe HMAC constant-time control
        byte[] key = "k".getBytes("UTF-8");
        byte[] msg = "m".getBytes("UTF-8");
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        byte[] tag = mac.doFinal(msg);
        check("control: safe HMAC accepts valid tag",
                controls.safeVerifyHmacConstantTime(key, msg, tag), "valid HMAC must pass");
        tag[0] ^= 1;
        check("control: safe HMAC rejects tampered tag",
                !controls.safeVerifyHmacConstantTime(key, msg, tag), "tampered HMAC must fail");
    }

    private static byte[] serializeObject(Object obj) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(baos);
        oos.writeObject(obj);
        oos.close();
        return baos.toByteArray();
    }

    private static File createTempDir(String prefix) throws IOException {
        File tmp = File.createTempFile(prefix, "");
        if (!tmp.delete() || !tmp.mkdirs()) {
            throw new IOException("Could not create temp dir: " + tmp);
        }
        return tmp;
    }

    private static void writeText(File file, String content) throws IOException {
        FileOutputStream fos = new FileOutputStream(file);
        try {
            fos.write(content.getBytes("UTF-8"));
        } finally {
            fos.close();
        }
    }

    private static void deleteRecursively(File target) {
        if (target.isDirectory()) {
            File[] children = target.listFiles();
            if (children != null) {
                for (int i = 0; i < children.length; i++) {
                    deleteRecursively(children[i]);
                }
            }
        }
        target.delete();
    }

    private static final class SerializableNoopHandler
            implements InvocationHandler, java.io.Serializable {
        private static final long serialVersionUID = 1L;

        public Object invoke(Object proxy, Method method, Object[] args) {
            return null;
        }
    }
}
