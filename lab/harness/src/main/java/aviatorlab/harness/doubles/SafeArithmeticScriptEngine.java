package aviatorlab.harness.doubles;

import java.io.Reader;
import java.io.IOException;
import java.util.Collections;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.script.AbstractScriptEngine;
import javax.script.Bindings;
import javax.script.Compilable;
import javax.script.CompiledScript;
import javax.script.ScriptContext;
import javax.script.ScriptEngine;
import javax.script.ScriptEngineFactory;
import javax.script.ScriptException;
import javax.script.SimpleBindings;

/**
 * Harmless, deterministic ScriptEngine + Compilable test double for INJ-010, INJ-011, and INJ-024.
 * Supports ONLY simple integer arithmetic (+, -, *), quoted string literals, and binding lookups.
 * Also recognizes a harmless sentinel marker expression "MARKER()" to simulate unauthorized evaluation
 * without ever touching Runtime, reflection, or classes.
 */
public final class SafeArithmeticScriptEngine extends AbstractScriptEngine implements Compilable {
    private static final Pattern BIN_OP = Pattern.compile("^\\s*([A-Za-z_][A-Za-z0-9_]*|-?[0-9]+)\\s*([+\\-*])\\s*([A-Za-z_][A-Za-z0-9_]*|-?[0-9]+)\\s*$");
    private static final Pattern IDENT = Pattern.compile("^\\s*([A-Za-z_][A-Za-z0-9_]*)\\s*$");
    private static final Pattern INT_LIT = Pattern.compile("^\\s*(-?[0-9]+)\\s*$");
    private static final Pattern STR_LIT = Pattern.compile("^\\s*'([^']*)'\\s*$");

    @Override
    public Object eval(String script, ScriptContext ctx) throws ScriptException {
        if (script == null) {
            throw new ScriptException("Script must not be null");
        }
        String trimmed = script.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        // Harmless sentinel representing an attacker-injected expression/side-effect
        if (trimmed.contains("MARKER(")) {
            return "MARKER_EXECUTED:" + trimmed;
        }
        if (trimmed.contains(";")) {
            String[] parts = trimmed.split(";");
            Object last = null;
            for (String p : parts) {
                if (!p.trim().isEmpty()) {
                    last = evalSingle(p.trim(), ctx);
                }
            }
            return last;
        }
        return evalSingle(trimmed, ctx);
    }

    private Object evalSingle(String expr, ScriptContext ctx) throws ScriptException {
        Matcher mStr = STR_LIT.matcher(expr);
        if (mStr.matches()) {
            return mStr.group(1);
        }
        Matcher mInt = INT_LIT.matcher(expr);
        if (mInt.matches()) {
            return Integer.parseInt(mInt.group(1));
        }
        Matcher mBin = BIN_OP.matcher(expr);
        if (mBin.matches()) {
            int lhs = resolveInt(mBin.group(1), ctx);
            String op = mBin.group(2);
            int rhs = resolveInt(mBin.group(3), ctx);
            switch (op) {
                case "+": return lhs + rhs;
                case "-": return lhs - rhs;
                case "*": return lhs * rhs;
                default: throw new ScriptException("Unsupported operator: " + op);
            }
        }
        Matcher mIdent = IDENT.matcher(expr);
        if (mIdent.matches()) {
            String name = mIdent.group(1);
            if (ctx.getAttributesScope(name) != -1) {
                return ctx.getAttribute(name);
            }
            throw new ScriptException("Unknown binding: " + name);
        }
        throw new ScriptException("Unsupported expression in safe arithmetic engine: " + expr);
    }

    private int resolveInt(String token, ScriptContext ctx) throws ScriptException {
        if (token.matches("-?[0-9]+")) {
            return Integer.parseInt(token);
        }
        Object val = ctx.getAttribute(token);
        if (val instanceof Number) {
            return ((Number) val).intValue();
        }
        if (val instanceof String) {
            try {
                return Integer.parseInt(((String) val).trim());
            } catch (NumberFormatException nfe) {
                throw new ScriptException("Binding is not numeric: " + token + "=" + val);
            }
        }
        throw new ScriptException("Missing numeric binding: " + token);
    }

    @Override
    public Object eval(Reader reader, ScriptContext ctx) throws ScriptException {
        try {
            StringBuilder sb = new StringBuilder();
            char[] buf = new char[256];
            int n;
            while ((n = reader.read(buf)) != -1) {
                sb.append(buf, 0, n);
            }
            return eval(sb.toString(), ctx);
        } catch (IOException e) {
            throw new ScriptException(e);
        }
    }

    @Override
    public CompiledScript compile(String script) {
        final String captured = script;
        final SafeArithmeticScriptEngine engine = this;
        return new CompiledScript() {
            @Override
            public Object eval(ScriptContext context) throws ScriptException {
                return engine.eval(captured, context);
            }

            @Override
            public ScriptEngine getEngine() {
                return engine;
            }
        };
    }

    @Override
    public CompiledScript compile(Reader script) throws ScriptException {
        try {
            StringBuilder sb = new StringBuilder();
            char[] buf = new char[256];
            int n;
            while ((n = script.read(buf)) != -1) {
                sb.append(buf, 0, n);
            }
            return compile(sb.toString());
        } catch (IOException e) {
            throw new ScriptException(e);
        }
    }

    @Override
    public Bindings createBindings() {
        return new SimpleBindings();
    }

    @Override
    public ScriptEngineFactory getFactory() {
        final SafeArithmeticScriptEngine self = this;
        return new ScriptEngineFactory() {
            @Override public String getEngineName() { return "SafeArithmeticDouble"; }
            @Override public String getEngineVersion() { return "1.0"; }
            @Override public List<String> getExtensions() { return Collections.singletonList("arith"); }
            @Override public List<String> getMimeTypes() { return Collections.singletonList("text/x-arith"); }
            @Override public List<String> getNames() { return Collections.singletonList("safe-arith"); }
            @Override public String getLanguageName() { return "safe-arith"; }
            @Override public String getLanguageVersion() { return "1.0"; }
            @Override public Object getParameter(String key) { return null; }
            @Override public String getMethodCallSyntax(String obj, String m, String... args) { return m + "()"; }
            @Override public String getOutputStatement(String toDisplay) { return toDisplay; }
            @Override public String getProgram(String... statements) { return String.join(";", statements); }
            @Override public ScriptEngine getScriptEngine() { return self; }
        };
    }
}
