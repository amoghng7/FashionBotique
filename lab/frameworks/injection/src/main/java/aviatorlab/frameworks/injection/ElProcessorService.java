package aviatorlab.frameworks.injection;

import jakarta.el.ELProcessor;
import java.util.Map;

/**
 * INJ-012 (vulnerable + safe twin): ELProcessor.eval/getValue on untrusted expression string.
 */
public class ElProcessorService {
    // Harmless decoy comment: processor.eval(userExpression);

    public Object evaluateExpression(ELProcessor processor, String userExpression) {
        return processor.eval(userExpression);
    }

    public static final class ElProcessorSafeControl {
        private static final Map<String, Integer> FIXED_RESULTS = Map.of(
                "TEN_PCT", 10,
                "TWENTY_PCT", 20
        );

        public int evaluateFixed(String operationId, int baseAmount) {
            Integer pct = FIXED_RESULTS.get(operationId);
            if (pct == null) {
                throw new IllegalArgumentException("Unsupported EL operation ID: " + operationId);
            }
            return (baseAmount * pct) / 100;
        }
    }
}
