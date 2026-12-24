package aviatorlab.crypto;

import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.DSAKey;
import java.security.interfaces.ECKey;
import java.security.interfaces.RSAKey;
import javax.crypto.interfaces.DHKey;

/** CRY-004 (vulnerable + safe twin): Undersized RSA-1024, DH-512, and DSA-1024 key generation/acceptance. */
public class WeakKeySizeService {
    public KeyPair generateRsaVulnerable(int bits) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(bits);
        return kpg.generateKeyPair();
    }

    public KeyPair generateDsaVulnerable(int bits) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");
        kpg.initialize(bits);
        return kpg.generateKeyPair();
    }

    public boolean acceptKeyUnchecked(Key key) {
        return key != null;
    }

    public static final class SafeControl {
        public void requireStrongPolicy(String algorithm, int bits) {
            String alg = algorithm == null ? "" : algorithm.toUpperCase();
            switch (alg) {
                case "RSA":
                case "DH":
                case "DIFFIEHELLMAN":
                    if (bits < 2048) {
                        throw new SecurityException(alg + " key size below 2048 bits: " + bits);
                    }
                    break;
                case "EC":
                    if (bits < 256) {
                        throw new SecurityException("EC key size below 256 bits: " + bits);
                    }
                    break;
                default:
                    throw new SecurityException("Disallowed key algorithm: " + algorithm);
            }
        }

        public void validateKey(Key key) {
            if (key == null) {
                throw new SecurityException("Null key rejected");
            }
            if (key instanceof RSAKey rsa) {
                requireStrongPolicy("RSA", rsa.getModulus().bitLength());
            } else if (key instanceof DHKey dh) {
                requireStrongPolicy("DH", dh.getParams().getP().bitLength());
            } else if (key instanceof ECKey ec) {
                requireStrongPolicy("EC", ec.getParams().getOrder().bitLength());
            } else if (key instanceof DSAKey) {
                throw new SecurityException("Legacy DSA keys disallowed");
            } else {
                throw new SecurityException("Unsupported key type: " + key.getAlgorithm());
            }
        }

        public KeyPair generateStrongRsa(int bits) throws Exception {
            requireStrongPolicy("RSA", bits);
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(bits);
            return kpg.generateKeyPair();
        }

        public KeyPair generateStrongEc(int bits) throws Exception {
            requireStrongPolicy("EC", bits);
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(bits);
            return kpg.generateKeyPair();
        }
    }
}
