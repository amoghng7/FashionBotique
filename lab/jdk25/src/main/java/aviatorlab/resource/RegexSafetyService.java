package aviatorlab.resource;

import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;

/** DOS-020 (vulnerable + safe twin): Compiling user-supplied regex vs fixed precompiled pattern keys + length cap. */
public class RegexSafetyService {
    public final AtomicInteger compileCount = new AtomicInteger();

    public boolean matchUserRegex(String userRegex, String candidate) {
        compileCount.incrementAndGet();
        return Pattern.compile(userRegex).matcher(candidate).matches();
    }

    public static final class SafeControl {
        private static final int MAX_INPUT_LEN = 128;
        private static final Map<String, Pattern> FIXED_PATTERNS = Map.of(
                "sku", Pattern.compile("^[A-Z]{2,6}-[0-9]{2,6}$"),
                "slug", Pattern.compile("^[a-z0-9]+(?:-[a-z0-9]+)*$"),
                "postal", Pattern.compile("^[0-9]{5,6}$")
        );
        public final AtomicInteger compileCount = new AtomicInteger();

        public boolean matchNamedPattern(String patternKey, String candidate) {
            if (candidate == null || candidate.length() > MAX_INPUT_LEN) {
                throw new SecurityException("Input exceeds max regex length");
            }
            Pattern fixed = FIXED_PATTERNS.get(patternKey);
            if (fixed == null) {
                throw new SecurityException("Unknown or disallowed pattern key: " + patternKey);
            }
            return fixed.matcher(candidate).matches();
        }
    }
}
