package aviatorlab.crypto;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAKey;
import java.util.Set;

/** CRY-005 (vulnerable + safe twin): MD5withRSA and SHA1withRSA signatures vs allowlisted SHA256withRSA/ECDSA. */
public class WeakSignatureService {
    public byte[] signWithAlgorithm(String alg, PrivateKey priv, byte[] data) throws Exception {
        Signature sig = Signature.getInstance(alg);
        sig.initSign(priv);
        sig.update(data);
        return sig.sign();
    }

    public boolean verifyWithAlgorithm(String alg, PublicKey pub, byte[] data, byte[] signature) throws Exception {
        Signature sig = Signature.getInstance(alg);
        sig.initVerify(pub);
        sig.update(data);
        return sig.verify(signature);
    }

    public static final class SafeControl {
        private static final Set<String> ALLOWED = Set.of("SHA256withRSA", "SHA384withRSA", "SHA256withECDSA");

        public byte[] signStrong(String alg, PrivateKey priv, byte[] data) throws Exception {
            if (alg == null || !ALLOWED.contains(alg)) {
                throw new SecurityException("Weak or disallowed signature algorithm: " + alg);
            }
            if (priv instanceof RSAKey rsa && rsa.getModulus().bitLength() < 2048) {
                throw new SecurityException("RSA signing key below 2048 bits");
            }
            Signature sig = Signature.getInstance(alg);
            sig.initSign(priv);
            sig.update(data);
            return sig.sign();
        }

        public boolean verifyStrong(String alg, PublicKey pub, byte[] data, byte[] signature) throws Exception {
            if (alg == null || !ALLOWED.contains(alg)) {
                throw new SecurityException("Weak or disallowed signature algorithm: " + alg);
            }
            if (pub instanceof RSAKey rsa && rsa.getModulus().bitLength() < 2048) {
                throw new SecurityException("RSA verification key below 2048 bits");
            }
            Signature sig = Signature.getInstance(alg);
            sig.initVerify(pub);
            sig.update(data);
            return sig.verify(signature);
        }
    }
}
