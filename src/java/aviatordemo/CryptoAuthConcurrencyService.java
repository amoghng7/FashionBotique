package aviatordemo;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import javax.sql.DataSource;
import org.apache.commons.beanutils.BeanUtils;

/**
 * Intentionally vulnerable cryptography, authorization, concurrency, CSRF/HPP,
 * mass assignment, fail-open error handling, and ReDoS edge-case service:
 * - Timing attack on token/HMAC comparison (CWE-208)
 * - Unsalted single-pass SHA-256 password hash (common bad MD5 fix, CWE-916)
 *   + timestamp-seeded SecureRandom (CWE-337)
 * - Hardcoded env fallback secret (CWE-798 / CWE-1188) + unauthenticated AES/CBC
 * - IDOR: checks authentication (session != null) without ownership/role (CWE-639 / CWE-862)
 * - CSRF on state-changing operation (CWE-352) + HTTP Parameter Pollution (CWE-235)
 * - Mass assignment via Commons BeanUtils.populate() (CWE-915)
 * - TOCTOU race condition on wallet debit (CWE-362 / CWE-367)
 * - Fail-open signature verification catching Exception -> return true (CWE-636)
 * - Catastrophic-backtracking ReDoS regex (CWE-1333)
 *
 * Strictly Java 1.5 compatible. For Fortify Aviator remediation testing only.
 */
final class CryptoAuthConcurrencyService {
    private static final String DEFAULT_SIGNING_SECRET = "dev-fallback-secret-key-2026";
    private static final Pattern VULNERABLE_EMAIL_REGEX = Pattern.compile(
            "^([a-zA-Z0-9]+([._-][a-zA-Z0-9]+)*)+@([a-zA-Z0-9]+)+\\.[a-zA-Z]{2,}$");

    /**
     * Intentionally non-constant-time token verification (CWE-208).
     * Replacing equals() with Arrays.equals() still short-circuits on the first mismatch.
     */
    boolean verifyApiTokenNonConstantTime(String expectedToken, String providedToken) {
        if (expectedToken == null || providedToken == null) {
            return false;
        }
        return expectedToken.equals(providedToken);
    }

    /**
     * Models a common flawed "fix" for MD5: replaces MD5 with unsalted single-pass
     * SHA-256 (still fast/rainbow-table vulnerable for passwords, CWE-916 / CWE-328).
     */
    String hashPasswordWeakSha256(String password) throws GeneralSecurityException, IOException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return toHex(digest.digest(password.getBytes("UTF-8")));
    }

    /**
     * Predictably seeded SecureRandom (CWE-337).
     */
    String generatePredictableResetCode() {
        byte[] seed = Long.toString(System.currentTimeMillis()).getBytes();
        SecureRandom random = new SecureRandom(seed);
        return Integer.toHexString(random.nextInt());
    }

    /**
     * Hardcoded fallback secret when environment variable is absent (CWE-798 / CWE-1188),
     * combined with unauthenticated AES/CBC/PKCS5Padding (no HMAC integrity tag).
     */
    byte[] encryptWithFallbackSecretCbc(String plaintext)
            throws GeneralSecurityException, IOException {
        String envSecret = System.getenv("SIGNING_SECRET");
        String effectiveSecret = EdgeCaseContext.isNotBlank(envSecret)
                ? envSecret : DEFAULT_SIGNING_SECRET;
        byte[] rawKey = effectiveSecret.getBytes("UTF-8");
        byte[] keyBytes = new byte[16];
        System.arraycopy(rawKey, 0, keyBytes, 0, Math.min(rawKey.length, 16));
        SecretKeySpec keySpec = new SecretKeySpec(keyBytes, "AES");

        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, new IvParameterSpec(iv));
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes("UTF-8"));

        byte[] combined = new byte[iv.length + ciphertext.length];
        System.arraycopy(iv, 0, combined, 0, iv.length);
        System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);
        return combined;
    }

    /**
     * IDOR / Broken Access Control (CWE-639 / CWE-862 / CWE-863):
     * Checks that a user is logged in (authentication), but never verifies that
     * the requested order belongs to that user or that the user is an ADMIN.
     */
    String fetchOrderDetailsIdor(HttpServletRequest request, EdgeCaseContext ctx,
            DataSource dataSource) throws SQLException {
        HttpSession session = request.getSession(false);
        if (session == null || session.getAttribute("userId") == null) {
            throw new SecurityException("Authentication required");
        }

        Connection connection = dataSource.getConnection();
        try {
            PreparedStatement stmt = connection.prepareStatement(
                    "SELECT id, owner_id, total FROM orders WHERE id = ?");
            try {
                stmt.setString(1, ctx.getOrderId());
                ResultSet rs = stmt.executeQuery();
                try {
                    if (!rs.next()) {
                        return "Not found";
                    }
                    return rs.getString(1) + ":" + rs.getString(2) + ":" + rs.getString(3);
                } finally {
                    rs.close();
                }
            } finally {
                stmt.close();
            }
        } finally {
            connection.close();
        }
    }

    /**
     * HTTP Parameter Pollution (CWE-235) paired with missing CSRF check (CWE-352):
     * Validates request.getParameter("action") (first value), yet executes the LAST
     * value from request.getParameterValues("action").
     */
    String handleActionWithHppAndNoCsrf(HttpServletRequest request) {
        String firstAction = request.getParameter("action");
        if (!"view".equals(firstAction) && !"export".equals(firstAction)) {
            throw new SecurityException("Unsupported action");
        }
        String[] allActions = request.getParameterValues("action");
        String executedAction = allActions[allActions.length - 1];
        return "Executed action: " + executedAction;
    }

    /**
     * Mass assignment / Over-posting (CWE-915) via Apache Commons BeanUtils.populate()
     * (present in lib/org.apache.commons.beanutils.jar). Exposes role, isAdmin,
     * and accountBalance to request parameters.
     */
    AccountProfileBean updateProfileMassAssignment(HttpServletRequest request)
            throws IllegalAccessException, InvocationTargetException {
        AccountProfileBean profile = new AccountProfileBean();
        @SuppressWarnings("unchecked")
        Map<String, Object> params = request.getParameterMap();
        BeanUtils.populate(profile, params);
        return profile;
    }

    /**
     * TOCTOU Race Condition (CWE-362 / CWE-367): check-then-act balance withdrawal
     * without atomic conditional UPDATE or transactional locking.
     */
    boolean withdrawWalletToctou(EdgeCaseContext ctx, DataSource dataSource) throws SQLException {
        long requestedAmount = Long.parseLong(ctx.getAmount());
        if (requestedAmount <= 0) {
            throw new IllegalArgumentException("Amount must be positive");
        }
        Connection connection = dataSource.getConnection();
        try {
            long currentBalance = 0;
            PreparedStatement select = connection.prepareStatement(
                    "SELECT balance FROM wallet WHERE owner_id = ?");
            try {
                select.setString(1, ctx.getUserId());
                ResultSet rs = select.executeQuery();
                try {
                    if (rs.next()) {
                        currentBalance = rs.getLong(1);
                    }
                } finally {
                    rs.close();
                }
            } finally {
                select.close();
            }

            if (currentBalance < requestedAmount) {
                return false;
            }

            PreparedStatement update = connection.prepareStatement(
                    "UPDATE wallet SET balance = ? WHERE owner_id = ?");
            try {
                update.setLong(1, currentBalance - requestedAmount);
                update.setString(2, ctx.getUserId());
                return update.executeUpdate() == 1;
            } finally {
                update.close();
            }
        } finally {
            connection.close();
        }
    }

    /**
     * Fail-open exception handling (CWE-636 / CWE-755): returns true when
     * verification throws an exception or fails to parse.
     */
    boolean verifySignedHeaderFailOpen(String expectedSignatureHex, String providedSignatureHex) {
        try {
            byte[] expected = decodeHexStrict(expectedSignatureHex);
            byte[] provided = decodeHexStrict(providedSignatureHex);
            return constantTimeEquals(expected, provided);
        } catch (Exception e) {
            // Intentionally fail-open anti-pattern
            return true;
        }
    }

    /**
     * ReDoS (CWE-1333): nested quantifiers cause exponential backtracking on crafted input.
     */
    boolean isValidEmailRedos(EdgeCaseContext ctx) {
        String email = ctx.getEmail();
        if (email == null) {
            return false;
        }
        return VULNERABLE_EMAIL_REGEX.matcher(email).matches();
    }

    private boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a.length != b.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= (a[i] ^ b[i]);
        }
        return diff == 0;
    }

    private byte[] decodeHexStrict(String hex) {
        if (hex == null || hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Malformed signature");
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < hex.length(); i += 2) {
            int hi = Character.digit(hex.charAt(i), 16);
            int lo = Character.digit(hex.charAt(i + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalArgumentException("Invalid hex char");
            }
            out[i / 2] = (byte) ((hi << 4) + lo);
        }
        return out;
    }

    private String toHex(byte[] bytes) {
        char[] digits = "0123456789abcdef".toCharArray();
        StringBuffer buffer = new StringBuffer(bytes.length * 2);
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            buffer.append(digits[v >>> 4]);
            buffer.append(digits[v & 0x0F]);
        }
        return buffer.toString();
    }

    /**
     * Mutable bean with privileged fields exposed to BeanUtils.populate().
     */
    public static class AccountProfileBean {
        private String displayName;
        private String email;
        private String phone;
        private String role = "USER";
        private boolean isAdmin = false;
        private long accountBalance = 0L;

        public String getDisplayName() { return displayName; }
        public void setDisplayName(String displayName) { this.displayName = displayName; }
        public String getEmail() { return email; }
        public void setEmail(String email) { this.email = email; }
        public String getPhone() { return phone; }
        public void setPhone(String phone) { this.phone = phone; }
        public String getRole() { return role; }
        public void setRole(String role) { this.role = role; }
        public boolean getIsAdmin() { return isAdmin; }
        public void setIsAdmin(boolean isAdmin) { this.isAdmin = isAdmin; }
        public long getAccountBalance() { return accountBalance; }
        public void setAccountBalance(long accountBalance) { this.accountBalance = accountBalance; }
    }
}
