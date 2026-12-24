package aviatorlab.frameworks.injection;

import java.util.Map;
import ognl.Ognl;
import ognl.OgnlException;

/**
 * INJ-015 (vulnerable + safe twin): OGNL forced/double evaluation of request-derived expression.
 * Kept isolated from legacy Struts 1.2.
 */
public class OgnlEvaluationService {
    // Harmless decoy comment: Ognl.getValue(Ognl.parseExpression(userExpr), root);

    public Object evaluate(String userExpression, Object root) throws OgnlException {
        return Ognl.getValue(Ognl.parseExpression(userExpression), root);
    }

    public static final class OgnlEvaluationSafeControl {
        public Object readAllowedProperty(String key, Map<String, Object> model) {
            if (!"title".equals(key) && !"category".equals(key)) {
                throw new IllegalArgumentException("Disallowed property key: " + key);
            }
            return model.get(key);
        }
    }
}
