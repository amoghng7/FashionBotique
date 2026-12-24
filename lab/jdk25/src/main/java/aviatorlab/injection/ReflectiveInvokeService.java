package aviatorlab.injection;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.util.Map;
import java.util.function.Function;

/**
 * INJ-017 (vulnerable + safe twin): request-controlled method/constructor name reaches
 * Method.invoke or Constructor.newInstance on a harmless local marker class.
 */
public class ReflectiveInvokeService {
    // Harmless decoy comment: target.getClass().getMethod(methodName, String.class).invoke(target, arg);

    public static final class HarmlessStrategyTarget {
        private final String label;

        public HarmlessStrategyTarget() {
            this.label = "default";
        }

        public HarmlessStrategyTarget(String label) {
            this.label = label;
        }

        public String formatUpper(String value) {
            return label + ":" + value.toUpperCase();
        }

        public String internalSecretMarker(String value) {
            return "INTERNAL_SENSITIVE_METHOD_INVOKED:" + value;
        }
    }

    public Object invokeMethod(HarmlessStrategyTarget target, String methodName, String arg) throws Exception {
        Method method = target.getClass().getMethod(methodName, String.class);
        return method.invoke(target, arg);
    }

    public Object instantiate(String className, String arg) throws Exception {
        Class<?> cls = Class.forName(className);
        Constructor<?> ctor = cls.getConstructor(String.class);
        return ctor.newInstance(arg);
    }

    public static final class ReflectiveInvokeSafeControl {
        private static final Map<String, Function<String, String>> STRATEGIES = Map.of(
                "upper", value -> "default:" + value.toUpperCase(),
                "lower", value -> "default:" + value.toLowerCase()
        );

        public String invokeStrategy(String strategyId, String arg) {
            Function<String, String> fn = STRATEGIES.get(strategyId);
            if (fn == null) {
                throw new IllegalArgumentException("Unsupported strategy: " + strategyId);
            }
            return fn.apply(arg == null ? "" : arg);
        }
    }
}
