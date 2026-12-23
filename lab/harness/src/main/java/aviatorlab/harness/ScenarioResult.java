package aviatorlab.harness;

/**
 * Immutable outcome record for a single scenario variant execution.
 */
public final class ScenarioResult {
    private final String scenarioId;
    private final String module;
    private final ScenarioMode mode;
    private final String variantLabel;
    private final boolean passed;
    private final boolean timedOut;
    private final long durationMs;
    private final String detail;
    private final String errorType;

    public ScenarioResult(
            String scenarioId,
            String module,
            ScenarioMode mode,
            String variantLabel,
            boolean passed,
            boolean timedOut,
            long durationMs,
            String detail,
            String errorType) {
        this.scenarioId = scenarioId;
        this.module = module;
        this.mode = mode;
        this.variantLabel = variantLabel;
        this.passed = passed;
        this.timedOut = timedOut;
        this.durationMs = durationMs;
        this.detail = detail == null ? "" : detail;
        this.errorType = errorType == null ? "" : errorType;
    }

    public static ScenarioResult pass(String scenarioId, String module, ScenarioMode mode, String variantLabel, long durationMs, String detail) {
        return new ScenarioResult(scenarioId, module, mode, variantLabel, true, false, durationMs, detail, "");
    }

    public static ScenarioResult fail(String scenarioId, String module, ScenarioMode mode, String variantLabel, long durationMs, String detail, String errorType) {
        return new ScenarioResult(scenarioId, module, mode, variantLabel, false, false, durationMs, detail, errorType);
    }

    public static ScenarioResult timeout(String scenarioId, String module, ScenarioMode mode, String variantLabel, long durationMs, String detail) {
        return new ScenarioResult(scenarioId, module, mode, variantLabel, false, true, durationMs, detail, "TimeoutException");
    }

    public String getScenarioId() { return scenarioId; }
    public String getModule() { return module; }
    public ScenarioMode getMode() { return mode; }
    public String getVariantLabel() { return variantLabel; }
    public boolean isPassed() { return passed; }
    public boolean isTimedOut() { return timedOut; }
    public long getDurationMs() { return durationMs; }
    public String getDetail() { return detail; }
    public String getErrorType() { return errorType; }

    public String toJson() {
        return "{"
                + "\"scenarioId\":" + jsonStr(scenarioId) + ","
                + "\"module\":" + jsonStr(module) + ","
                + "\"mode\":" + jsonStr(mode.cliName()) + ","
                + "\"variantLabel\":" + jsonStr(variantLabel) + ","
                + "\"passed\":" + passed + ","
                + "\"timedOut\":" + timedOut + ","
                + "\"durationMs\":" + durationMs + ","
                + "\"detail\":" + jsonStr(detail) + ","
                + "\"errorType\":" + jsonStr(errorType)
                + "}";
    }

    static String jsonStr(String value) {
        if (value == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder(value.length() + 2);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
