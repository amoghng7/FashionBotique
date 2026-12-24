package aviatorlab.frameworks.injection;

import jakarta.el.ELContext;
import jakarta.el.ExpressionFactory;
import jakarta.el.ValueExpression;

/**
 * INJ-013 (vulnerable + safe twin): ExpressionFactory.createValueExpression/createMethodExpression
 * constructed from untrusted expression strings.
 */
public class ExpressionFactoryService {
    // Harmless decoy comment: factory.createValueExpression(ctx, userExpr, Object.class);

    public Object evaluateValue(ExpressionFactory factory, ELContext ctx, String userExpression) {
        ValueExpression ve = factory.createValueExpression(ctx, userExpression, Object.class);
        return ve.getValue(ctx);
    }

    public static final class ExpressionFactorySafeControl {
        public Object evaluateBoundLiteral(ExpressionFactory factory, ELContext ctx, String userValue) {
            // Fixed literal expression; untrusted data is bound only as a plain String value.
            ValueExpression ve = factory.createValueExpression(userValue == null ? "" : userValue, String.class);
            return ve.getValue(ctx);
        }
    }
}
