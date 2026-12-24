package aviatorlab.crypto;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.zip.CRC32;
import javax.crypto.Cipher;
import javax.crypto.NullCipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** CRY-001 (vulnerable siblings + safe twin): DES, 3DES, RC4, and NullCipher protect data. */
public class WeakCiphersService {
    private static final byte[] LAB_KEY_8 = "12345678".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] LAB_KEY_24 = "0123456789abcdef01234567".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] LAB_KEY_16 = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] LAB_IV_8 = "87654321".getBytes(StandardCharsets.US_ASCII);

    public byte[] encryptDes(byte[] plaintext) throws Exception {
        Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(LAB_KEY_8, "DES"), new IvParameterSpec(LAB_IV_8));
        return c.doFinal(plaintext);
    }

    public byte[] encryptTripleDes(byte[] plaintext) throws Exception {
        Cipher c = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(LAB_KEY_24, "DESede"), new IvParameterSpec(LAB_IV_8));
        return c.doFinal(plaintext);
    }

    public byte[] encryptRc4(byte[] plaintext) throws Exception {
        Cipher c = Cipher.getInstance("RC4");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(LAB_KEY_16, "RC4"));
        return c.doFinal(plaintext);
    }

    public byte[] encryptNullCipher(byte[] plaintext) throws Exception {
        Cipher c = new NullCipher();
        return c.doFinal(plaintext);
    }

    public static final class SafeControl {
        private static final SecureRandom RNG = new SecureRandom();
        private static final int GCM_TAG_BITS = 128;
        private static final int IV_BYTES = 12;

        public byte[] encryptAesGcm(byte[] key32, byte[] plaintext) throws Exception {
            if (key32 == null || key32.length != 32) {
                throw new IllegalArgumentException("AES-256 key required");
            }
            byte[] iv = new byte[IV_BYTES];
            RNG.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ct = c.doFinal(plaintext);
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return out;
        }

        public byte[] decryptAesGcm(byte[] key32, byte[] packed) throws Exception {
            if (key32 == null || key32.length != 32 || packed == null || packed.length < IV_BYTES + 16) {
                throw new SecurityException("Invalid AES-GCM ciphertext");
            }
            byte[] iv = Arrays.copyOfRange(packed, 0, IV_BYTES);
            byte[] ct = Arrays.copyOfRange(packed, IV_BYTES, packed.length);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            return c.doFinal(ct);
        }

        /** Non-security checksum safe twin: must NOT be misclassified as password/confidentiality crypto. */
        public String nonSecurityChecksumHex(byte[] payload) {
            CRC32 crc = new CRC32();
            crc.update(payload);
            return String.format("%08x", crc.getValue());
        }
    }
}
