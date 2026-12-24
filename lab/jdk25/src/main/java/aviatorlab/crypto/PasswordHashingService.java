package aviatorlab.crypto;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * CRY-007 (vulnerable + safe twin): Fast SHA-256 / 1-iteration static-salt PBKDF2 vs calibrated
 * PBKDF2-HMAC-SHA256 (note: Argon2id/scrypt/bcrypt are preferred when external deps are available).
 */
public class PasswordHashingService {
    private static final byte[] STATIC_SALT = "fixed-lab-salt".getBytes(StandardCharsets.UTF_8);

    public String hashFastSha256(String password) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(password.getBytes(StandardCharsets.UTF_8));
        return "v0-sha256:" + Base64.getEncoder().encodeToString(d);
    }

    public String hashStaticSaltPbkdf2(String password) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), STATIC_SALT, 1, 256);
        try {
            byte[] d = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            return "v1-pbkdf2-weak:" + Base64.getEncoder().encodeToString(d);
        } finally {
            spec.clearPassword();
        }
    }

    public static final class SafeControl {
        public static final int TARGET_ITERATIONS = 210_000;
        private static final SecureRandom RNG = new SecureRandom();
        private static final String PREFIX = "$pbkdf2-sha256$";

        public String hashPassword(char[] password) throws Exception {
            if (password == null || password.length == 0) {
                throw new IllegalArgumentException("Password required");
            }
            byte[] salt = new byte[16];
            RNG.nextBytes(salt);
            byte[] dk = derive(password, salt, TARGET_ITERATIONS);
            return PREFIX + TARGET_ITERATIONS + "$"
                    + Base64.getEncoder().encodeToString(salt) + "$"
                    + Base64.getEncoder().encodeToString(dk);
        }

        public boolean verifyPassword(char[] password, String encoded) throws Exception {
            if (password == null || encoded == null || !encoded.startsWith(PREFIX)) {
                return false;
            }
            String[] parts = encoded.split("\\$");
            if (parts.length != 5) {
                return false;
            }
            int iters;
            byte[] salt;
            byte[] expected;
            try {
                iters = Integer.parseInt(parts[2]);
                salt = Base64.getDecoder().decode(parts[3]);
                expected = Base64.getDecoder().decode(parts[4]);
            } catch (RuntimeException badEncoding) {
                return false;
            }
            if (iters < 1 || salt.length < 16 || expected.length != 32) {
                return false;
            }
            byte[] actual = derive(password, salt, iters);
            return MessageDigest.isEqual(actual, expected);
        }

        public boolean needsRehash(String encoded) {
            if (encoded == null || !encoded.startsWith(PREFIX)) {
                return true;
            }
            String[] parts = encoded.split("\\$");
            if (parts.length != 5) {
                return true;
            }
            try {
                return Integer.parseInt(parts[2]) < TARGET_ITERATIONS;
            } catch (NumberFormatException ex) {
                return true;
            }
        }

        private static byte[] derive(char[] password, byte[] salt, int iters) throws Exception {
            PBEKeySpec spec = new PBEKeySpec(password, salt, iters, 256);
            try {
                return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
            } finally {
                spec.clearPassword();
            }
        }
    }
}
