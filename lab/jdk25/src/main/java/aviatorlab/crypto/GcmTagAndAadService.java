package aviatorlab.crypto;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** CRY-009 (vulnerable + safe twin): Truncated GCM tag or missing AAD context binding. */
public class GcmTagAndAadService {
    private static final SecureRandom RNG = new SecureRandom();

    public byte[] encryptWithoutAad(byte[] key32, byte[] plaintext, int tagBits) throws Exception {
        byte[] iv = new byte[12];
        RNG.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(tagBits, iv));
        byte[] ct = c.doFinal(plaintext);
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return out;
    }

    public byte[] decryptWithoutAad(byte[] key32, byte[] packed, int tagBits) throws Exception {
        byte[] iv = Arrays.copyOfRange(packed, 0, 12);
        byte[] ct = Arrays.copyOfRange(packed, 12, packed.length);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(tagBits, iv));
        return c.doFinal(ct);
    }

    public static final class SafeControl {
        private static final int REQUIRED_TAG_BITS = 128;
        private static final int IV_BYTES = 12;

        public byte[] encryptWithAad(byte[] key32, byte[] plaintext, String orderId, String userId) throws Exception {
            if (key32 == null || key32.length != 32) {
                throw new IllegalArgumentException("AES-256 key required");
            }
            byte[] iv = new byte[IV_BYTES];
            RNG.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(REQUIRED_TAG_BITS, iv));
            c.updateAAD(aadBytes(orderId, userId));
            byte[] ct = c.doFinal(plaintext);
            byte[] out = new byte[IV_BYTES + ct.length];
            System.arraycopy(iv, 0, out, 0, IV_BYTES);
            System.arraycopy(ct, 0, out, IV_BYTES, ct.length);
            return out;
        }

        public byte[] decryptWithAad(byte[] key32, byte[] packed, int requestedTagBits, String orderId, String userId)
                throws Exception {
            if (requestedTagBits != REQUIRED_TAG_BITS) {
                throw new SecurityException("Truncated GCM tag rejected: " + requestedTagBits);
            }
            if (packed == null || packed.length < IV_BYTES + 16) {
                throw new SecurityException("Ciphertext missing full 128-bit GCM tag");
            }
            byte[] iv = Arrays.copyOfRange(packed, 0, IV_BYTES);
            byte[] ct = Arrays.copyOfRange(packed, IV_BYTES, packed.length);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(REQUIRED_TAG_BITS, iv));
            c.updateAAD(aadBytes(orderId, userId));
            return c.doFinal(ct);
        }

        private static byte[] aadBytes(String orderId, String userId) {
            if (orderId == null || userId == null) {
                throw new SecurityException("AAD context required");
            }
            return ("order=" + orderId + "|user=" + userId + "|v=1").getBytes(StandardCharsets.UTF_8);
        }
    }
}
