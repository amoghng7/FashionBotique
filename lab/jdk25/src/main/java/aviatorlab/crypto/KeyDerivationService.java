package aviatorlab.crypto;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** CRY-011 (vulnerable + safe twin): Password bytes used directly as AES key & IV vs HKDF purpose-separated keys. */
public class KeyDerivationService {
    public byte[] encryptPasswordAsKeyAndIv(String password, byte[] plaintext) throws Exception {
        byte[] keyIv = Arrays.copyOf(password.getBytes(StandardCharsets.UTF_8), 16);
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyIv, "AES"), new IvParameterSpec(keyIv));
        return c.doFinal(plaintext);
    }

    public static final class SafeControl {
        private static final SecureRandom RNG = new SecureRandom();

        public byte[] deriveSubkey(String masterSecret, byte[] salt, String purpose) throws Exception {
            if (masterSecret == null || masterSecret.isBlank() || masterSecret.length() < 16) {
                throw new SecurityException("Master secret missing or too short (<16 chars)");
            }
            if (salt == null || salt.length < 16 || purpose == null || purpose.isBlank()) {
                throw new SecurityException("Salt and purpose required");
            }
            // HKDF-SHA256 Extract + Expand (single 32-byte block)
            Mac extract = Mac.getInstance("HmacSHA256");
            extract.init(new SecretKeySpec(salt, "HmacSHA256"));
            byte[] prk = extract.doFinal(masterSecret.getBytes(StandardCharsets.UTF_8));

            Mac expand = Mac.getInstance("HmacSHA256");
            expand.init(new SecretKeySpec(prk, "HmacSHA256"));
            expand.update(purpose.getBytes(StandardCharsets.UTF_8));
            expand.update((byte) 0x01);
            return expand.doFinal();
        }

        public byte[] encryptWithDerivedKey(String masterSecret, byte[] salt, byte[] plaintext) throws Exception {
            byte[] encKey = deriveSubkey(masterSecret, salt, "enc-v1");
            byte[] iv = new byte[12];
            RNG.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, "AES"), new GCMParameterSpec(128, iv));
            byte[] ct = c.doFinal(plaintext);
            byte[] out = new byte[12 + ct.length];
            System.arraycopy(iv, 0, out, 0, 12);
            System.arraycopy(ct, 0, out, 12, ct.length);
            return out;
        }

        public byte[] decryptWithDerivedKey(String masterSecret, byte[] salt, byte[] packed) throws Exception {
            byte[] encKey = deriveSubkey(masterSecret, salt, "enc-v1");
            byte[] iv = Arrays.copyOfRange(packed, 0, 12);
            byte[] ct = Arrays.copyOfRange(packed, 12, packed.length);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encKey, "AES"), new GCMParameterSpec(128, iv));
            return c.doFinal(ct);
        }
    }
}
