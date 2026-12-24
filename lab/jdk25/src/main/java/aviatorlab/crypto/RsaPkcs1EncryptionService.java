package aviatorlab.crypto;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/** CRY-002 (vulnerable + safe twin): RSA/ECB/PKCS1Padding encryption vs explicit RSA-OAEP-SHA256. */
public class RsaPkcs1EncryptionService {
    public String algorithmVulnerable() {
        return "RSA/ECB/PKCS1Padding";
    }

    public byte[] encryptPkcs1(PublicKey pub, byte[] plaintext) throws Exception {
        Cipher c = Cipher.getInstance(algorithmVulnerable());
        c.init(Cipher.ENCRYPT_MODE, pub);
        return c.doFinal(plaintext);
    }

    public byte[] decryptPkcs1(PrivateKey priv, byte[] ciphertext) throws Exception {
        Cipher c = Cipher.getInstance(algorithmVulnerable());
        c.init(Cipher.DECRYPT_MODE, priv);
        return c.doFinal(ciphertext);
    }

    public static final class SafeControl {
        private static final OAEPParameterSpec OAEP_SHA256 = new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

        public byte[] encryptOaep(PublicKey pub, byte[] plaintext) throws Exception {
            Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
            c.init(Cipher.ENCRYPT_MODE, pub, OAEP_SHA256);
            return c.doFinal(plaintext);
        }

        public byte[] decryptOaep(PrivateKey priv, byte[] ciphertext) throws Exception {
            Cipher c = Cipher.getInstance("RSA/ECB/OAEPPadding");
            c.init(Cipher.DECRYPT_MODE, priv, OAEP_SHA256);
            return c.doFinal(ciphertext);
        }
    }
}
