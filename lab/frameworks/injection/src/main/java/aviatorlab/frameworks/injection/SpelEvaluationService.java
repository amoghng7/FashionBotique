package aviatorlab.frameworks.injection;

import java.util.Map;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;

/**
 * INJ-014 (vulnerable + safe twin): Spring SpEL parsed with full StandardEvaluationContext.
 */
public class SpelEvaluationService {
    // Harmless decoy comment: parser.parseExpression(userExpr).getValue(new StandardEvaluationContext(root));
    private final ExpressionParser parser = new SpelExpressionParser();

    public Object evaluate(String userExpression, Object rootObject) {
        StandardEvaluationContext ctx = new StandardEvaluationContext(rootObject);
        return parser.parseExpression(userExpression).getValue(ctx);
    }

    public static final class SpelEvaluationSafeControl {
        private static final Map<String, String> FIXED_PROPERTIES = Map.of(
                "name", "Silk Dress",
                "category", "dress"
        );

        public String readProperty(String key) {
            String value = FIXED_PROPERTIES.get(key);
            if (value == null) {
                throw new IllegalArgumentException("Disallowed property key: " + key);
            }
            return value;
        }
    }
}
