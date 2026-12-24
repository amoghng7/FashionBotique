package aviatorlab.injection;

import javax.script.Bindings;
import javax.script.ScriptEngine;
import javax.script.ScriptException;
import javax.script.SimpleBindings;

/**
 * INJ-010 (vulnerable + safe twin): untrusted expression passed to ScriptEngine.eval().
 * Uses caller-supplied ScriptEngine (SafeArithmeticScriptEngine in local tests; never touches Runtime).
 */
public class ScriptEvalService {
    // Harmless decoy comment: engine.eval(userExpression, bindings);

    public Object evaluateDiscount(ScriptEngine engine, String userExpression, int price) throws ScriptException {
        Bindings bindings = new SimpleBindings();
        bindings.put("price", price);
        return engine.eval(userExpression, bindings);
    }

    public static final class ScriptEvalSafeControl {
        public int evaluateDiscount(String operationId, int price) {
            if ("HALF".equals(operationId)) {
                return price / 2;
            }
            if ("TEN_OFF".equals(operationId)) {
                return Math.max(0, price - 10);
            }
            if ("DOUBLE".equals(operationId)) {
                return price * 2;
            }
            throw new IllegalArgumentException("Unsupported discount operation: " + operationId);
        }
    }
}
