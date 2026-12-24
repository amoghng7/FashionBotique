package aviatorlab.crypto;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.List;
import java.util.Random;

/** CRY-014 (vulnerable + safe twin): java.util.Random for session tokens vs unseeded SecureRandom + deterministic shuffle twin. */
public class TokenRandomnessService {
    public String generateWeakSessionToken(long seed) {
        Random rng = new Random(seed);
        byte[] bytes = new byte[16];
        rng.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public static final class SafeControl {
        private static final SecureRandom CSPRNG = new SecureRandom();

        public String generateSecureSessionToken() {
            byte[] bytes = new byte[32];
            CSPRNG.nextBytes(bytes);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        }
    }

    /** Non-security deterministic shuffle safe twin: Random is appropriate and must remain deterministic. */
    public static final class DeterministicShuffleControl {
        public List<String> shuffleCatalogDisplay(List<String> items, long seed) {
            List<String> copy = new ArrayList<>(items);
            Collections.shuffle(copy, new Random(seed));
            return copy;
        }
    }
}
