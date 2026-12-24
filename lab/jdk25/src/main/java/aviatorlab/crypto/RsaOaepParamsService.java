package aviatorlab.crypto;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/** CRY-003 (vulnerable + safe twin): OAEP relying on provider default MGF1-SHA1 vs explicit matching specs. */
public class RsaOaepParamsService {
    /** Trap: naming OAEPWithSHA-256AndMGF1Padding leaves MGF1 defaulting to SHA-1 in SunJCE. */
    public byte[] decryptWithProviderDefault(PrivateKey priv, byte[] ciphertext) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.DECRYPT_MODE, priv);
        return c.doFinal(ciphertext);
    }

    public byte[] encryptWithProviderDefault(PublicKey pub, byte[] plaintext) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        c.init(Cipher.ENCRYPT_MODE, pub);
        return c.doFinal(plaintext);
    }

    public static final class SafeControl {
        private static OAEPParameterSpec specFor(String label) {
            byte[] labelBytes = (label == null ? "" : label).getBytes(StandardCharsets.UTF_8);
            return new OAEPParameterSpec(
                    "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, new PSource.PSpecified(labelBytes));
        }

        public byte[] encryptExplicit(PublicKey pub, byte[] plaintext, String label) throws Exception {
            Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
            c.init(Cipher.ENCRYPT_MODE, pub, specFor(label));
            return c.doFinal(plaintext);
        }

        public byte[] decryptExplicit(PrivateKey priv, byte[] ciphertext, String label) throws Exception {
            Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
            c.init(Cipher.DECRYPT_MODE, priv, specFor(label));
            return c.doFinal(ciphertext);
        }
    }
}
