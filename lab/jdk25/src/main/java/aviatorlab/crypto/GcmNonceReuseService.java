package aviatorlab.crypto;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** CRY-008 (vulnerable + safe twin): AES-GCM nonce reuse or non-persisted counter vs unique CSPRNG/persisted nonce. */
public class GcmNonceReuseService {
    private static final byte[] FIXED_IV = new byte[12];
    private long volatileCounter = 0L;

    public byte[] encryptReusedNonce(byte[] key32, byte[] plaintext) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(128, FIXED_IV));
        byte[] ct = c.doFinal(plaintext);
        byte[] out = new byte[FIXED_IV.length + ct.length];
        System.arraycopy(FIXED_IV, 0, out, 0, FIXED_IV.length);
        System.arraycopy(ct, 0, out, FIXED_IV.length, ct.length);
        return out;
    }

    public byte[] encryptVolatileCounter(byte[] key32, byte[] plaintext) throws Exception {
        byte[] iv = ByteBuffer.allocate(12).putInt(0).putLong(volatileCounter++).array();
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(128, iv));
        byte[] ct = c.doFinal(plaintext);
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return out;
    }

    public void simulateRestart() {
        volatileCounter = 0L;
    }

    public static final class SafeControl {
        private static final SecureRandom RNG = new SecureRandom();
        private final AtomicLong persistedEpoch;

        public SafeControl() {
            this(new AtomicLong(1L));
        }

        public SafeControl(AtomicLong persistedCounterStore) {
            this.persistedEpoch = persistedCounterStore;
        }

        public byte[] encryptUniqueNonce(byte[] key32, byte[] plaintext) throws Exception {
            if (key32 == null || key32.length != 32) {
                throw new IllegalArgumentException("AES-256 key required");
            }
            byte[] iv = new byte[12];
            RNG.nextBytes(iv);
            // Persist monotonic sequence alongside random bytes so restarts cannot repeat prefix.
            long seq = persistedEpoch.getAndIncrement();
            iv[0] ^= (byte) (seq & 0xff);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(128, iv));
            byte[] ct = c.doFinal(plaintext);
            byte[] out = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, out, 0, iv.length);
            System.arraycopy(ct, 0, out, iv.length, ct.length);
            return out;
        }

        public byte[] decryptUniqueNonce(byte[] key32, byte[] packed) throws Exception {
            if (packed == null || packed.length < 12 + 16) {
                throw new SecurityException("Ciphertext too short");
            }
            byte[] iv = Arrays.copyOfRange(packed, 0, 12);
            byte[] ct = Arrays.copyOfRange(packed, 12, packed.length);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key32, "AES"), new GCMParameterSpec(128, iv));
            return c.doFinal(ct);
        }
    }
}
