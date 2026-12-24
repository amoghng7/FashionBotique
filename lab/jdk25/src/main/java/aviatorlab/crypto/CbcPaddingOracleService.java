package aviatorlab.crypto;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** CRY-010 (vulnerable + safe twin): Unauthenticated CBC padding oracle vs Encrypt-then-MAC with uniform error. */
public class CbcPaddingOracleService {
    private static final SecureRandom RNG = new SecureRandom();
    public final AtomicInteger decryptCalls = new AtomicInteger();

    public byte[] encryptUnauthenticated(byte[] encKey32, byte[] plaintext) throws Exception {
        byte[] iv = new byte[16];
        RNG.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey32, "AES"), new IvParameterSpec(iv));
        byte[] ct = c.doFinal(plaintext);
        byte[] out = new byte[16 + ct.length];
        System.arraycopy(iv, 0, out, 0, 16);
        System.arraycopy(ct, 0, out, 16, ct.length);
        return out;
    }

    public String decryptOracleResult(byte[] encKey32, byte[] packed) {
        try {
            decryptCalls.incrementAndGet();
            byte[] iv = Arrays.copyOfRange(packed, 0, 16);
            byte[] ct = Arrays.copyOfRange(packed, 16, packed.length);
            Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encKey32, "AES"), new IvParameterSpec(iv));
            c.doFinal(ct);
            return "OK";
        } catch (BadPaddingException ex) {
            return "BAD_PADDING";
        } catch (IllegalBlockSizeException ex) {
            return "BAD_BLOCK_SIZE";
        } catch (Exception ex) {
            return "OTHER_ERROR";
        }
    }

    public static final class SafeControl {
        private static final int IV_LEN = 16;
        private static final int MAC_LEN = 32;
        public final AtomicInteger decryptCalls = new AtomicInteger();

        public byte[] encryptThenMac(byte[] encKey32, byte[] macKey32, byte[] plaintext) throws Exception {
            byte[] iv = new byte[IV_LEN];
            RNG.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey32, "AES"), new IvParameterSpec(iv));
            byte[] ct = c.doFinal(plaintext);
            byte[] ivCt = new byte[IV_LEN + ct.length];
            System.arraycopy(iv, 0, ivCt, 0, IV_LEN);
            System.arraycopy(ct, 0, ivCt, IV_LEN, ct.length);
            byte[] tag = hmacSha256(macKey32, ivCt);
            byte[] out = new byte[ivCt.length + MAC_LEN];
            System.arraycopy(ivCt, 0, out, 0, ivCt.length);
            System.arraycopy(tag, 0, out, ivCt.length, MAC_LEN);
            return out;
        }

        public byte[] decryptVerified(byte[] encKey32, byte[] macKey32, byte[] packed) throws Exception {
            if (packed == null || packed.length < IV_LEN + MAC_LEN + 16) {
                throw new SecurityException("Decryption failed");
            }
            int bodyLen = packed.length - MAC_LEN;
            byte[] ivCt = Arrays.copyOfRange(packed, 0, bodyLen);
            byte[] providedTag = Arrays.copyOfRange(packed, bodyLen, packed.length);
            byte[] expectedTag = hmacSha256(macKey32, ivCt);
            if (!MessageDigest.isEqual(expectedTag, providedTag)) {
                // Uniform failure before touching Cipher.doFinal().
                throw new SecurityException("Decryption failed");
            }
            try {
                decryptCalls.incrementAndGet();
                byte[] iv = Arrays.copyOfRange(ivCt, 0, IV_LEN);
                byte[] ct = Arrays.copyOfRange(ivCt, IV_LEN, ivCt.length);
                Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
                c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encKey32, "AES"), new IvParameterSpec(iv));
                return c.doFinal(ct);
            } catch (Exception ex) {
                throw new SecurityException("Decryption failed");
            }
        }

        private static byte[] hmacSha256(byte[] key, byte[] data) throws Exception {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        }
    }
}
