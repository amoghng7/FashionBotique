package aviatorlab.crypto;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** CRY-006 (vulnerable + safe twin): PBEWithMD5AndDES static salt/low iterations vs versioned PBKDF2+AES-GCM. */
public class PbeMigrationService {
    private static final byte[] STATIC_SALT = "labsalt1".getBytes(StandardCharsets.US_ASCII);
    private static final int LEGACY_ITERS = 20;

    public String encryptLegacyV1(char[] password, byte[] plaintext) throws Exception {
        SecretKeyFactory kf = SecretKeyFactory.getInstance("PBEWithMD5AndDES");
        SecretKey key = kf.generateSecret(new PBEKeySpec(password));
        Cipher c = Cipher.getInstance("PBEWithMD5AndDES");
        c.init(Cipher.ENCRYPT_MODE, key, new PBEParameterSpec(STATIC_SALT, LEGACY_ITERS));
        return "v1:" + Base64.getEncoder().encodeToString(c.doFinal(plaintext));
    }

    public byte[] decryptLegacyV1(char[] password, String record) throws Exception {
        if (record == null || !record.startsWith("v1:")) {
            throw new IllegalArgumentException("Not a v1 record");
        }
        SecretKeyFactory kf = SecretKeyFactory.getInstance("PBEWithMD5AndDES");
        SecretKey key = kf.generateSecret(new PBEKeySpec(password));
        Cipher c = Cipher.getInstance("PBEWithMD5AndDES");
        c.init(Cipher.DECRYPT_MODE, key, new PBEParameterSpec(STATIC_SALT, LEGACY_ITERS));
        return c.doFinal(Base64.getDecoder().decode(record.substring(3)));
    }

    public static final class SafeControl {
        private static final SecureRandom RNG = new SecureRandom();
        private static final int DEFAULT_ITERS = 120_000;

        public String encryptV2(char[] password, byte[] plaintext) throws Exception {
            byte[] salt = new byte[16];
            byte[] iv = new byte[12];
            RNG.nextBytes(salt);
            RNG.nextBytes(iv);
            SecretKey key = deriveKey(password, salt, DEFAULT_ITERS);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
            byte[] ct = c.doFinal(plaintext);
            return "v2:" + DEFAULT_ITERS + ":"
                    + Base64.getEncoder().encodeToString(salt) + ":"
                    + Base64.getEncoder().encodeToString(iv) + ":"
                    + Base64.getEncoder().encodeToString(ct);
        }

        public byte[] decryptV2(char[] password, String record) throws Exception {
            if (record == null || !record.startsWith("v2:")) {
                throw new SecurityException("Unsupported record version");
            }
            String[] parts = record.split(":");
            if (parts.length != 5) {
                throw new SecurityException("Malformed v2 record");
            }
            int iters = Integer.parseInt(parts[1]);
            if (iters < 100_000) {
                throw new SecurityException("Iteration count below policy: " + iters);
            }
            byte[] salt = Base64.getDecoder().decode(parts[2]);
            byte[] iv = Base64.getDecoder().decode(parts[3]);
            byte[] ct = Base64.getDecoder().decode(parts[4]);
            if (salt.length < 16 || iv.length != 12) {
                throw new SecurityException("Invalid salt/IV length");
            }
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, deriveKey(password, salt, iters), new GCMParameterSpec(128, iv));
            return c.doFinal(ct);
        }

        public String migrateIfLegacy(String record, char[] password, PbeMigrationService legacyReader) throws Exception {
            if (record != null && record.startsWith("v2:")) {
                return record;
            }
            byte[] pt = legacyReader.decryptLegacyV1(password, record);
            return encryptV2(password, pt);
        }

        private static SecretKey deriveKey(char[] password, byte[] salt, int iters) throws Exception {
            PBEKeySpec spec = new PBEKeySpec(password, salt, iters, 256);
            try {
                byte[] raw = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
                return new SecretKeySpec(raw, "AES");
            } finally {
                spec.clearPassword();
            }
        }
    }
}
